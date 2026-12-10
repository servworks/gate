use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use fips204::{
    ml_dsa_65::{KG, PK_LEN, PrivateKey, PublicKey, SIG_LEN, SK_LEN},
    traits::{KeyGen, SerDes, Signer, Verifier},
};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const SERVWORKS_CLAIMS_KEY: &str = "https://jwt.servworks.dev/v1";

type HmacSha512 = Hmac<Sha512>;
type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenAlg {
    #[serde(rename = "HS512")]
    Hs512,
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    #[serde(rename = "HS256")]
    Hs256,
}

impl TokenAlg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hs512 => "HS512",
            Self::MlDsa65 => "ML-DSA-65",
            Self::Hs256 => "HS256",
        }
    }
}

impl std::str::FromStr for TokenAlg {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "hs512" => Ok(Self::Hs512),
            "mldsa65" | "ml-dsa-65" | "ml_dsa_65" => Ok(Self::MlDsa65),
            "hs256" => Ok(Self::Hs256),
            other => bail!("unsupported token algorithm {other:?} (expected hs512 or mldsa65)"),
        }
    }
}

impl fmt::Display for TokenAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadWriteAdmin {
    #[serde(default)]
    pub read: bool,
    #[serde(default)]
    pub write: bool,
    #[serde(default)]
    pub admin: bool,
}

impl ReadWriteAdmin {
    pub fn merge_or(&mut self, other: &Self) {
        self.read |= other.read;
        self.write |= other.write;
        self.admin |= other.admin;
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BankAccess {
    #[serde(default)]
    pub caches: BTreeMap<String, ReadWriteAdmin>,
}

impl BankAccess {
    pub fn merge_or(&mut self, other: &Self) {
        for (pat, perm) in &other.caches {
            self.caches.entry(pat.clone()).or_default().merge_or(perm);
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CastRepoPermissions {
    #[serde(default)]
    pub read: bool,
    #[serde(default)]
    pub trigger: bool,
    #[serde(default)]
    pub control: bool,
    #[serde(default)]
    pub register: bool,
    #[serde(default)]
    pub exec: bool,
    #[serde(default)]
    pub admin: bool,
}

impl CastRepoPermissions {
    pub fn merge_or(&mut self, other: &Self) {
        self.read |= other.read;
        self.trigger |= other.trigger;
        self.control |= other.control;
        self.register |= other.register;
        self.exec |= other.exec;
        self.admin |= other.admin;
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CastAccess {
    #[serde(default)]
    pub exec: bool,
    #[serde(default)]
    pub repos: BTreeMap<String, CastRepoPermissions>,
}

impl CastAccess {
    pub fn merge_or(&mut self, other: &Self) {
        self.exec |= other.exec;
        for (pat, perm) in &other.repos {
            self.repos.entry(pat.clone()).or_default().merge_or(perm);
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiloBucketPermissions {
    #[serde(default)]
    pub read: bool,
    #[serde(default)]
    pub write: bool,
    #[serde(default)]
    pub delete: bool,
    #[serde(default)]
    pub admin: bool,
}

impl SiloBucketPermissions {
    pub fn merge_or(&mut self, other: &Self) {
        self.read |= other.read;
        self.write |= other.write;
        self.delete |= other.delete;
        self.admin |= other.admin;
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiloPrefixPermissions {
    #[serde(default)]
    pub read: bool,
    #[serde(default)]
    pub write: bool,
    #[serde(default)]
    pub delete: bool,
}

impl SiloPrefixPermissions {
    pub fn merge_or(&mut self, other: &Self) {
        self.read |= other.read;
        self.write |= other.write;
        self.delete |= other.delete;
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiloAccess {
    #[serde(default)]
    pub create_bucket: bool,
    #[serde(default)]
    pub buckets: BTreeMap<String, SiloBucketPermissions>,
    #[serde(default)]
    pub prefixes: BTreeMap<String, SiloPrefixPermissions>,
}

impl SiloAccess {
    pub fn merge_or(&mut self, other: &Self) {
        self.create_bucket |= other.create_bucket;
        for (pat, perm) in &other.buckets {
            self.buckets.entry(pat.clone()).or_default().merge_or(perm);
        }
        for (pat, perm) in &other.prefixes {
            self.prefixes.entry(pat.clone()).or_default().merge_or(perm);
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VecoAccess {
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub repos: BTreeMap<String, ReadWriteAdmin>,
}

impl VecoAccess {
    pub fn merge_or(&mut self, other: &Self) {
        let mut set: BTreeSet<String> = self.scopes.iter().cloned().collect();
        for s in &other.scopes {
            set.insert(s.clone());
        }
        self.scopes = set.into_iter().collect();
        for (pat, perm) in &other.repos {
            self.repos.entry(pat.clone()).or_default().merge_or(perm);
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarpAccess {
    #[serde(default)]
    pub orgs: BTreeMap<String, ReadWriteAdmin>,
    #[serde(default)]
    pub networks: BTreeMap<String, ReadWriteAdmin>,
}

impl WarpAccess {
    pub fn merge_or(&mut self, other: &Self) {
        for (pat, perm) in &other.orgs {
            self.orgs.entry(pat.clone()).or_default().merge_or(perm);
        }
        for (pat, perm) in &other.networks {
            self.networks.entry(pat.clone()).or_default().merge_or(perm);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatePermission {
    UsersRead,
    UsersWrite,
    GroupsRead,
    GroupsWrite,
    PoliciesRead,
    PoliciesWrite,
    TokensRead,
    TokensWrite,
    TokensRevoke,
    Admin,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateAccess {
    #[serde(default)]
    pub users_read: bool,
    #[serde(default)]
    pub users_write: bool,
    #[serde(default)]
    pub groups_read: bool,
    #[serde(default)]
    pub groups_write: bool,
    #[serde(default)]
    pub policies_read: bool,
    #[serde(default)]
    pub policies_write: bool,
    #[serde(default)]
    pub tokens_read: bool,
    #[serde(default)]
    pub tokens_write: bool,
    #[serde(default)]
    pub tokens_revoke: bool,
    #[serde(default)]
    pub admin: bool,
}

impl GateAccess {
    pub fn merge_or(&mut self, other: &Self) {
        self.users_read |= other.users_read;
        self.users_write |= other.users_write;
        self.groups_read |= other.groups_read;
        self.groups_write |= other.groups_write;
        self.policies_read |= other.policies_read;
        self.policies_write |= other.policies_write;
        self.tokens_read |= other.tokens_read;
        self.tokens_write |= other.tokens_write;
        self.tokens_revoke |= other.tokens_revoke;
        self.admin |= other.admin;
    }

    pub fn allows(&self, top_admin: bool, perm: GatePermission) -> bool {
        if top_admin || self.admin {
            return true;
        }
        match perm {
            GatePermission::UsersRead => self.users_read || self.users_write,
            GatePermission::UsersWrite => self.users_write,
            GatePermission::GroupsRead => self.groups_read || self.groups_write,
            GatePermission::GroupsWrite => self.groups_write,
            GatePermission::PoliciesRead => self.policies_read || self.policies_write,
            GatePermission::PoliciesWrite => self.policies_write,
            GatePermission::TokensRead => self.tokens_read || self.tokens_write,
            GatePermission::TokensWrite => self.tokens_write,
            GatePermission::TokensRevoke => self.tokens_revoke || self.tokens_write,
            GatePermission::Admin => false,
        }
    }

    pub fn is_subset_of(&self, caller_admin: bool, requested: &Self) -> bool {
        if caller_admin || self.admin {
            return true;
        }
        (!requested.admin)
            && (!requested.users_read || self.users_read || self.users_write)
            && (!requested.users_write || self.users_write)
            && (!requested.groups_read || self.groups_read || self.groups_write)
            && (!requested.groups_write || self.groups_write)
            && (!requested.policies_read || self.policies_read || self.policies_write)
            && (!requested.policies_write || self.policies_write)
            && (!requested.tokens_read || self.tokens_read || self.tokens_write)
            && (!requested.tokens_write || self.tokens_write)
            && (!requested.tokens_revoke || self.tokens_revoke || self.tokens_write)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServworksClaims {
    #[serde(default)]
    pub admin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bank: Option<BankAccess>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cast: Option<CastAccess>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub silo: Option<SiloAccess>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub veco: Option<VecoAccess>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warp: Option<WarpAccess>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<GateAccess>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl ServworksClaims {
    pub fn merge_or(&mut self, other: &Self) {
        self.admin |= other.admin;
        if let Some(ref b) = other.bank {
            self.bank.get_or_insert_with(Default::default).merge_or(b);
        }
        if let Some(ref c) = other.cast {
            self.cast.get_or_insert_with(Default::default).merge_or(c);
        }
        if let Some(ref s) = other.silo {
            self.silo.get_or_insert_with(Default::default).merge_or(s);
        }
        if let Some(ref v) = other.veco {
            self.veco.get_or_insert_with(Default::default).merge_or(v);
        }
        if let Some(ref w) = other.warp {
            self.warp.get_or_insert_with(Default::default).merge_or(w);
        }
        if let Some(ref g) = other.gate {
            self.gate.get_or_insert_with(Default::default).merge_or(g);
        }
        for (k, v) in &other.extra {
            self.extra.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }

    pub fn gate_access(&self) -> GateAccess {
        self.gate.clone().unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    pub fn contains(&self, expected: &str) -> bool {
        match self {
            Self::One(s) => s == expected,
            Self::Many(list) => list.iter().any(|s| s == expected),
        }
    }

    pub fn to_vec(&self) -> Vec<String> {
        match self {
            Self::One(s) => vec![s.clone()],
            Self::Many(list) => list.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<Audience>,
    pub iat: u64,
    pub nbf: u64,
    pub exp: u64,
    pub jti: String,
    #[serde(rename = "https://jwt.servworks.dev/v1")]
    pub servworks: ServworksClaims,
}

#[derive(Debug, Serialize, Deserialize)]
struct JwsHeader<'a> {
    typ: &'a str,
    alg: &'a str,
}

#[derive(Debug, Deserialize)]
struct RawJwsHeader {
    alg: String,
    #[serde(default)]
    #[allow(dead_code)]
    typ: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawPayload {
    sub: Option<String>,
    iss: Option<String>,
    aud: Option<Audience>,
    iat: Option<u64>,
    nbf: Option<u64>,
    exp: Option<u64>,
    jti: Option<String>,
    #[serde(rename = "https://jwt.servworks.dev/v1")]
    servworks: Option<ServworksClaims>,
}

#[derive(Clone)]
pub struct TokenVerifier {
    hs512: Option<Arc<Zeroizing<Vec<u8>>>>,
    mldsa65_sk: Option<Arc<PrivateKey>>,
    mldsa65_pk: Option<Arc<PublicKey>>,
    hs256: Option<Arc<Zeroizing<Vec<u8>>>>,
    pub issuer: Option<String>,
    pub audience: Option<String>,
}

impl fmt::Debug for TokenVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenVerifier")
            .field("hs512", &self.hs512.is_some())
            .field("mldsa65_sk", &self.mldsa65_sk.is_some())
            .field("mldsa65_pk", &self.mldsa65_pk.is_some())
            .field("hs256", &self.hs256.is_some())
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .finish()
    }
}

impl TokenVerifier {
    pub fn from_materials(
        hs512: Option<Vec<u8>>,
        mldsa65_sk: Option<PrivateKey>,
        mldsa65_pk: Option<PublicKey>,
        hs256: Option<Vec<u8>>,
        issuer: Option<String>,
        audience: Option<String>,
    ) -> Result<Self> {
        if let Some(ref key) = hs512 {
            ensure!(key.len() >= 64, "HS512 secret must be at least 64 bytes");
        }
        if let Some(ref key) = hs256 {
            ensure!(key.len() >= 32, "HS256 secret must be at least 32 bytes");
        }
        let derived_pk = match (mldsa65_pk, &mldsa65_sk) {
            (Some(pk), _) => Some(pk),
            (None, Some(sk)) => Some(sk.get_public_key()),
            (None, None) => None,
        };
        Ok(Self {
            hs512: hs512.map(|k| Arc::new(Zeroizing::new(k))),
            mldsa65_sk: mldsa65_sk.map(Arc::new),
            mldsa65_pk: derived_pk.map(Arc::new),
            hs256: hs256.map(|k| Arc::new(Zeroizing::new(k))),
            issuer,
            audience,
        })
    }

    pub fn has_any_verifier(&self) -> bool {
        self.hs512.is_some() || self.mldsa65_pk.is_some() || self.hs256.is_some()
    }

    pub fn mldsa65_public_key_b64(&self) -> Option<String> {
        self.mldsa65_pk
            .as_ref()
            .map(|pk| URL_SAFE_NO_PAD.encode((**pk).clone().into_bytes()))
    }

    pub fn supported_algs(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.mldsa65_pk.is_some() {
            out.push("ML-DSA-65");
        }
        if self.hs512.is_some() {
            out.push("HS512");
        }
        if self.hs256.is_some() {
            out.push("HS256");
        }
        out
    }

    pub fn default_signing_alg(&self) -> Result<TokenAlg> {
        if self.mldsa65_sk.is_some() {
            Ok(TokenAlg::MlDsa65)
        } else if self.hs512.is_some() {
            Ok(TokenAlg::Hs512)
        } else {
            bail!("no token signing key configured (need mldsa65-secret-file or hs512-secret-file)")
        }
    }

    pub fn issue(
        &self,
        sub: String,
        ttl: Duration,
        audiences: Vec<String>,
        servworks: ServworksClaims,
        alg: Option<TokenAlg>,
    ) -> Result<(String, Claims, TokenAlg)> {
        ensure!(!sub.trim().is_empty(), "token subject must be non-empty");
        let chosen = match alg {
            Some(a) => a,
            None => self.default_signing_alg()?,
        };
        let now = unix_now();
        let exp = now.saturating_add(ttl.as_secs().max(1));
        let jti = Uuid::now_v7().to_string();
        let aud = if audiences.is_empty() {
            self.audience.clone().map(Audience::One)
        } else if audiences.len() == 1 {
            Some(Audience::One(audiences[0].clone()))
        } else {
            Some(Audience::Many(audiences))
        };
        let claims = Claims {
            sub,
            iss: self.issuer.clone(),
            aud,
            iat: now,
            nbf: now,
            exp,
            jti,
            servworks,
        };
        let encoded = self.sign_claims(&claims, chosen)?;
        Ok((encoded, claims, chosen))
    }

    pub fn sign_claims(&self, claims: &Claims, alg: TokenAlg) -> Result<String> {
        let header = JwsHeader {
            typ: "JWT",
            alg: alg.as_str(),
        };
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?);
        let signing_input = format!("{header_b64}.{payload_b64}");

        let signature_bytes: Vec<u8> = match alg {
            TokenAlg::Hs512 => {
                let key = self
                    .hs512
                    .as_ref()
                    .ok_or_else(|| anyhow!("HS512 signing key is not configured"))?;
                let mut mac = HmacSha512::new_from_slice(key.as_slice())?;
                mac.update(signing_input.as_bytes());
                mac.finalize().into_bytes().to_vec()
            }
            TokenAlg::MlDsa65 => {
                let sk = self
                    .mldsa65_sk
                    .as_ref()
                    .ok_or_else(|| anyhow!("ML-DSA-65 signing key is not configured"))?;
                let sig = sk
                    .try_sign(signing_input.as_bytes(), b"")
                    .map_err(|e| anyhow!("ML-DSA-65 signing failed: {e}"))?;
                sig.to_vec()
            }
            TokenAlg::Hs256 => {
                bail!("HS256 is verify-only; mint new tokens with HS512 or ML-DSA-65")
            }
        };

        let sig_b64 = URL_SAFE_NO_PAD.encode(signature_bytes);
        Ok(format!("{signing_input}.{sig_b64}"))
    }

    pub fn verify(&self, token: &str) -> Result<Claims> {
        self.verify_at(token, unix_now())
    }

    pub fn verify_at(&self, token: &str, now: u64) -> Result<Claims> {
        let mut parts = token.split('.');
        let header_b64 = parts.next().ok_or_else(|| anyhow!("malformed JWS"))?;
        let payload_b64 = parts.next().ok_or_else(|| anyhow!("malformed JWS"))?;
        let sig_b64 = parts.next().ok_or_else(|| anyhow!("malformed JWS"))?;
        if parts.next().is_some()
            || header_b64.is_empty()
            || payload_b64.is_empty()
            || sig_b64.is_empty()
        {
            bail!("malformed JWS segment structure");
        }

        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_b64)
            .context("decoding JWS header")?;
        let header: RawJwsHeader =
            serde_json::from_slice(&header_bytes).context("parsing JWS header")?;
        if header.alg.eq_ignore_ascii_case("none") {
            bail!("alg none is forbidden");
        }

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .context("decoding JWS signature")?;
        if sig_bytes.is_empty() {
            bail!("empty JWS signature");
        }
        let signing_input = format!("{header_b64}.{payload_b64}");

        match header.alg.as_str() {
            "HS512" => {
                let key = self
                    .hs512
                    .as_ref()
                    .ok_or_else(|| anyhow!("HS512 verifier not configured"))?;
                let mut mac = HmacSha512::new_from_slice(key.as_slice())?;
                mac.update(signing_input.as_bytes());
                let expected = mac.finalize().into_bytes();
                if sig_bytes.len() != expected.len()
                    || !bool::from(sig_bytes.as_slice().ct_eq(expected.as_slice()))
                {
                    bail!("invalid HS512 signature");
                }
            }
            "ML-DSA-65" => {
                let pk = self
                    .mldsa65_pk
                    .as_ref()
                    .ok_or_else(|| anyhow!("ML-DSA-65 verifier not configured"))?;
                let sig_arr: [u8; SIG_LEN] = sig_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("invalid ML-DSA-65 signature length"))?;
                if !pk.verify(signing_input.as_bytes(), &sig_arr, b"") {
                    bail!("invalid ML-DSA-65 signature");
                }
            }
            "HS256" => {
                let key = self
                    .hs256
                    .as_ref()
                    .ok_or_else(|| anyhow!("HS256 verifier not configured"))?;
                let mut mac = HmacSha256::new_from_slice(key.as_slice())?;
                mac.update(signing_input.as_bytes());
                let expected = mac.finalize().into_bytes();
                if sig_bytes.len() != expected.len()
                    || !bool::from(sig_bytes.as_slice().ct_eq(expected.as_slice()))
                {
                    bail!("invalid HS256 signature");
                }
            }
            other => bail!("unsupported JWS alg {other:?}"),
        }

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .context("decoding JWS payload")?;
        let raw: RawPayload =
            serde_json::from_slice(&payload_bytes).context("parsing JWS payload")?;

        let sub = raw
            .sub
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("missing or empty sub claim"))?;
        let exp = raw.exp.ok_or_else(|| anyhow!("missing exp claim"))?;
        if now >= exp {
            bail!("token expired");
        }
        let nbf = match raw.nbf {
            Some(n) => {
                if n > now {
                    bail!("token not yet valid (nbf in future)");
                }
                n
            }
            None => {
                if raw.servworks.is_some() {
                    bail!("nbf is required on https://jwt.servworks.dev/v1 tokens");
                }
                0
            }
        };

        if let Some(ref expected_iss) = self.issuer
            && raw.iss.as_deref() != Some(expected_iss.as_str())
        {
            bail!("issuer mismatch");
        }
        if let Some(ref expected_aud) = self.audience {
            let ok = raw
                .aud
                .as_ref()
                .is_some_and(|a| a.contains(expected_aud.as_str()));
            if !ok {
                bail!("audience mismatch");
            }
        }

        let jti = raw.jti.unwrap_or_default();
        Ok(Claims {
            sub,
            iss: raw.iss,
            aud: raw.aud,
            iat: raw.iat.unwrap_or(0),
            nbf,
            exp,
            jti,
            servworks: raw.servworks.unwrap_or_default(),
        })
    }
}

pub fn load_hmac_key_file(path: &Path, min_bytes: usize) -> Result<Vec<u8>> {
    let raw = std::fs::read(path)
        .with_context(|| format!("reading HMAC secret file {}", path.display()))?;
    parse_hmac_key_bytes(&raw, min_bytes)
        .with_context(|| format!("parsing HMAC secret file {}", path.display()))
}

pub fn parse_hmac_key_bytes(raw: &[u8], min_bytes: usize) -> Result<Vec<u8>> {
    if raw.len() >= min_bytes
        && !raw
            .iter()
            .all(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
    {
        return Ok(raw.to_vec());
    }
    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim();
        if trimmed.len().is_multiple_of(2)
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
            && let Ok(decoded) = hex::decode(trimmed)
            && decoded.len() >= min_bytes
        {
            return Ok(decoded);
        }
        if let Ok(decoded) = URL_SAFE_NO_PAD.decode(trimmed)
            && decoded.len() >= min_bytes
        {
            return Ok(decoded);
        }
        if let Ok(decoded) = STANDARD.decode(trimmed)
            && decoded.len() >= min_bytes
        {
            return Ok(decoded);
        }
        if trimmed.len() >= min_bytes {
            return Ok(trimmed.as_bytes().to_vec());
        }
    }
    if raw.len() >= min_bytes {
        return Ok(raw.to_vec());
    }
    bail!("HMAC key must be at least {min_bytes} bytes")
}

pub fn load_mldsa65_secret_file(path: &Path) -> Result<PrivateKey> {
    let raw = std::fs::read(path)
        .with_context(|| format!("reading ML-DSA-65 secret {}", path.display()))?;
    parse_mldsa65_secret_bytes(&raw)
        .with_context(|| format!("parsing ML-DSA-65 secret {}", path.display()))
}

pub fn parse_mldsa65_secret_bytes(raw: &[u8]) -> Result<PrivateKey> {
    let bytes = decode_raw_or_b64url(raw, &[32, SK_LEN])?;
    if bytes.len() == 32 {
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow!("invalid seed length"))?;
        let (_pk, sk) = KG::keygen_from_seed(&seed);
        return Ok(sk);
    }
    let arr: [u8; SK_LEN] = bytes
        .try_into()
        .map_err(|_| anyhow!("invalid ML-DSA-65 secret key length"))?;
    PrivateKey::try_from_bytes(arr).map_err(|e| anyhow!("invalid ML-DSA-65 private key: {e}"))
}

pub fn load_mldsa65_pubkey_file(path: &Path) -> Result<PublicKey> {
    let raw = std::fs::read(path)
        .with_context(|| format!("reading ML-DSA-65 pubkey {}", path.display()))?;
    parse_mldsa65_pubkey_bytes(&raw)
        .with_context(|| format!("parsing ML-DSA-65 pubkey {}", path.display()))
}

pub fn parse_mldsa65_pubkey_bytes(raw: &[u8]) -> Result<PublicKey> {
    let bytes = decode_raw_or_b64url(raw, &[PK_LEN])?;
    let arr: [u8; PK_LEN] = bytes
        .try_into()
        .map_err(|_| anyhow!("invalid ML-DSA-65 public key length"))?;
    PublicKey::try_from_bytes(arr).map_err(|e| anyhow!("invalid ML-DSA-65 public key: {e}"))
}

fn decode_raw_or_b64url(raw: &[u8], expected_lens: &[usize]) -> Result<Vec<u8>> {
    if expected_lens.contains(&raw.len()) {
        return Ok(raw.to_vec());
    }
    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim();
        if trimmed.len().is_multiple_of(2)
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
            && let Ok(decoded) = hex::decode(trimmed)
            && expected_lens.contains(&decoded.len())
        {
            return Ok(decoded);
        }
        if let Ok(decoded) = URL_SAFE_NO_PAD.decode(trimmed)
            && expected_lens.contains(&decoded.len())
        {
            return Ok(decoded);
        }
        if let Ok(decoded) = STANDARD.decode(trimmed)
            && expected_lens.contains(&decoded.len())
        {
            return Ok(decoded);
        }
    }
    bail!(
        "key material did not match any expected byte length {:?}",
        expected_lens
    )
}

pub fn generate_hs512_key_b64() -> String {
    let mut buf = [0u8; 64];
    rand::fill(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

pub fn generate_mldsa65_keypair_b64() -> (String, String) {
    let mut seed = [0u8; 32];
    rand::fill(&mut seed);
    let (pk, _sk) = KG::keygen_from_seed(&seed);
    (
        URL_SAFE_NO_PAD.encode(seed),
        URL_SAFE_NO_PAD.encode(pk.into_bytes()),
    )
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOLDEN_HS512_KEY_HEX: &str = "11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3ca";
    const GOLDEN_MLDSA65_SEED_HEX: &str =
        "424f5c697683909daab7c4d1deebf805121f2c394653606d7a8794a1aebbc8d5";
    const GOLDEN_MLDSA65_PK_B64: &str = "VT4FMHm_ozN5FdOdWIGRilravX0LHtLK0MjuL4QSxoPJVdtT-KB7ojMA-o7dDOz9HwXS9Ps2T_sU6jljeyHvTC2PEni23L27lLhKZzZOFmqKDeKMPlW5ysu_m2Kwn3Af7j81fgYPEPg6ZKOi-UnEJJdKcffQzlLl7qWYzY4aWICzEVdegaqoAP10fNTzQwE4n3Q31ETUlijM2g0SRL6m5GWjJoa2-9twVIfSGx7RS4tsdVL8yiLj_nTi3vvWE-vfW2ahk4diDdrQJOos-v392JCzCLRet9rehkLhPvGE2VN3qdfo4f_5-4OMZv5Xoc1iIj80T3L16WQM2omkfoar4wdFMsuGvGjoVFV2Eenm-RjC8Tt9Hb4-lTY6jKg5Goqc6iSd-TtgiZvYzn8waBmZJoXsTwAB-r22CiWVPfJ3xbeTODoEMl5qtzh36r0i762xgKwHB054hFyS0ZDQKjBXJXPKhu4Vpyg_uAu2WIxjdYSxRdfT4y4lAGn9FqWzZVIGgBxL-ymj1R-9rOYLHwbhyIXlk5-5in83nmscO7Hie9JYgxdQEH9Itx1npGX_Z5wRkkpkWKmMrIuLla5ckiMkE4c43GdA3y2LweKOmsW7uUA76KoqxQgGGE72hXIaVP3Ew_J5I3qAXx1LlrI_HS0mH7GMvzZmNoefaxEkgWgIbVU38Orw0CsQ9S9KT22PkndvVRU13wu-s5ZGzPHihHXFXxfruhjvmux3OdSzmWbje3zN2I7v-ibeIgaPfVuBwEs_Eskgf9aAObP9hHk46EzrN0liv5g7qogTGSU04Bv2oDT9OZ1nY85C7bSarZZqOqqA6tgDU75-SEyya7ftqjqfHrK9zVM8tgPgBHUl7r1x3dmvnF7zB_QVgnS6FyrwGv4VK65hEA6vTrO0qOkq-M0qr2KAuCf8uO1wxUEfchf8BkDOow9WTluJJYwd7vqnaN9DLLmlVjrA1nYMSqn1nX9K4eh7CYdjeeCa548nVwX2phLwd93mN2c8l_CH2-_iYZoLLB-DUaRwzLCSsc4pDTUFBG6viVG9h69ykvZrai_LL9XXhw2aMh4uJFkHDHm0D-Vb9FZNNaAjB5CpCi4GyBAk5iMfsn0rNh4L_VLRAr60hkesQK77rqVHzr1l442PrYJEZ5rMDOHS5wPu7jargE9qu27fyCoewEhcd2WzSE5N4fROOsA5cvWYcZHVenGb3Zcaiszf5YECDZUkWnP3Fuf-DWvCPd2RyLXBgjsFSkD8aX46QKQygdGuvNSHufze-ZWaVISUhbb_a9QsSw2aBiM9UGkez069UOYEHMb2QReQ35JSAClh7perjLKnCjs-czXTTApmciFIpmwVO83yXNckwQPGnze-4k1jNy__f3SYpy4Nuk5EGXKLl_Aj19AfU0Ms3dmFhcl32xsB3Gq8EjBOMWDJ5ipbPjvsVr851qerpIIrSt-9pHMcRtW-MhX2xcEd7GCb5zsclgobwFguWqxZ0kpl7x-pmQL74pNgmfgqv3PLMxbT2SI6LaHiFDd4dlLpCiLLUKmuPonI5xckHp_EqFAwxts0p2Y209PRAeTVLhabrSn9N41VEY8UbjH0NikR2EyyqopGys16tH7Odq6Yq1Pc-cbe4139WACZvJGDtjVVwkace_T85OzUqIs59L7kgjPolw-RCwNCMGzrQDX6GS9vCPrvV3RgqT27GlClFzgNDmSDNH1ITUTghKtX4ySJlpFXWEz5ZW7gIV5NfrP9VHAr81ksXal9jiJ4TJo9rW6f7SK6wSi11n2x3qONlneASIxrn0cbLhMvCxDw5YJRLJkEn9DMc7lq4aqZCjE-BvX22YNCFPUvv2HoS8VGxvOPdp-RWEfkWTdTyr1ZsCI7ImOTtsSRT5DF71_VSEnbuE-0YclUo31FN2AASXriTFW3WYtD-ccHpfJ-R3rYouklkhNjZYWzJ0CK9zaWJ6wCH5riANaXuc6kuxv_WO8YtcbVtlQ3ZfY-PZ7aXLrEv43r_uP3nUx_nyV9rFH-Y0BST42zZ6zqxMB44M60VjPGzObjWa0jSPYGI3fUyWgHOrkXI8lA3SgIChwDETOLJMU9GDv7Qd-Odu-51xPXAB18f8puBsDuoUmvq-U127neCQ-qXhN_R9ZMGPNpeDeWZ7Y8OJz4aYDSF23vg3b9I8zO42jJ0TAqyfQQGEkDWGHhd9AP-4P6gkzvcI4kRW1h2_s2V8llkPmiyN09tIt9FxkpI_ioEWf12pyHOC6EiOs8OrfRIwREdLo8KRNOpgHOBivMTwIsOwBDfcCMJylKhcJHMZlugl3Unmm8G56mKE_wAB-niEbNCrFKcdDVnegj-pVJM_sKk1v7pT9ZYcWxR8zmegPYjSKJWhWEqCsqKdwacdAVA_D7eIs0xXVyzvhuKDjpNTdpy6gCfqY8II7f_fYwMs4Sftsk_wXy8JFpwZqnb88fo6JJe_gdKFWMJec9JaGk3DGA5NWAUI3iqNLoSuCbg5tSizfFtSfoB7dkGDfrQgyX_4F2wpH9jqf1hFBLZqu5583zDTd2nmjxChlW1h6U6Ms-gyG2-w245gfn5BietBqS3Wl1aSWewdRyLS5wmfwzlQQ";
    const GOLDEN_HS512_TOKEN: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzUxMiJ9.eyJzdWIiOiJhbGljZSIsImlzcyI6Imh0dHBzOi8vYXV0aC5zZXJ2d29ya3MuZGV2LyIsImF1ZCI6WyJiYW5rIiwiY2FzdCIsInZlY28iLCJ3YXJwIl0sImlhdCI6MTc2MzMwODgwMCwibmJmIjoxNzYzMzA4ODAwLCJleHAiOjQxMDI0NDQ4MDAsImp0aSI6IjAxOTVmM2E0LTAwMDAtNzAwMC04MDAwLTAwMDAwMDAwMDAwMSIsImh0dHBzOi8vand0LnNlcnZ3b3Jrcy5kZXYvdjEiOnsiYWRtaW4iOmZhbHNlLCJiYW5rIjp7ImNhY2hlcyI6eyJwcm9kKiI6eyJyZWFkIjp0cnVlLCJ3cml0ZSI6dHJ1ZSwiYWRtaW4iOmZhbHNlfX19LCJjYXN0Ijp7InJlcG9zIjp7InNlcnZ3b3Jrcy8qIjp7InJlYWQiOnRydWUsInRyaWdnZXIiOnRydWUsImNvbnRyb2wiOnRydWUsInJlZ2lzdGVyIjpmYWxzZSwiYWRtaW4iOmZhbHNlfX19LCJ2ZWNvIjp7InNjb3BlcyI6WyJyZXBvOnJlYWQiLCJyZXBvOndyaXRlIl0sInJlcG9zIjp7InNlcnZ3b3Jrcy8qIjp7InJlYWQiOnRydWUsIndyaXRlIjp0cnVlLCJhZG1pbiI6ZmFsc2V9fX0sIndhcnAiOnsib3JncyI6eyJzZXJ2d29ya3MiOnsicmVhZCI6dHJ1ZSwid3JpdGUiOnRydWUsImFkbWluIjpmYWxzZX19LCJuZXR3b3JrcyI6eyJwcm9kIjp7InJlYWQiOnRydWUsIndyaXRlIjpmYWxzZSwiYWRtaW4iOmZhbHNlfX19fX0.SjFpMswd52lQbmr9_--UDbbP7nsLuCBqaiW6waRDSLHKw5dtFQbekvYBcmcwo36_zJNi1geyRxMipjIi9Uwqkg";
    const GOLDEN_MLDSA65_TOKEN: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJNTC1EU0EtNjUifQ.eyJzdWIiOiJhbGljZSIsImlzcyI6Imh0dHBzOi8vYXV0aC5zZXJ2d29ya3MuZGV2LyIsImF1ZCI6WyJiYW5rIiwiY2FzdCIsInZlY28iLCJ3YXJwIl0sImlhdCI6MTc2MzMwODgwMCwibmJmIjoxNzYzMzA4ODAwLCJleHAiOjQxMDI0NDQ4MDAsImp0aSI6IjAxOTVmM2E0LTAwMDAtNzAwMC04MDAwLTAwMDAwMDAwMDAwMSIsImh0dHBzOi8vand0LnNlcnZ3b3Jrcy5kZXYvdjEiOnsiYWRtaW4iOmZhbHNlLCJiYW5rIjp7ImNhY2hlcyI6eyJwcm9kKiI6eyJyZWFkIjp0cnVlLCJ3cml0ZSI6dHJ1ZSwiYWRtaW4iOmZhbHNlfX19LCJjYXN0Ijp7InJlcG9zIjp7InNlcnZ3b3Jrcy8qIjp7InJlYWQiOnRydWUsInRyaWdnZXIiOnRydWUsImNvbnRyb2wiOnRydWUsInJlZ2lzdGVyIjpmYWxzZSwiYWRtaW4iOmZhbHNlfX19LCJ2ZWNvIjp7InNjb3BlcyI6WyJyZXBvOnJlYWQiLCJyZXBvOndyaXRlIl0sInJlcG9zIjp7InNlcnZ3b3Jrcy8qIjp7InJlYWQiOnRydWUsIndyaXRlIjp0cnVlLCJhZG1pbiI6ZmFsc2V9fX0sIndhcnAiOnsib3JncyI6eyJzZXJ2d29ya3MiOnsicmVhZCI6dHJ1ZSwid3JpdGUiOnRydWUsImFkbWluIjpmYWxzZX19LCJuZXR3b3JrcyI6eyJwcm9kIjp7InJlYWQiOnRydWUsIndyaXRlIjpmYWxzZSwiYWRtaW4iOmZhbHNlfX19fX0.W-WXo_1MtquPiqlqlZf6zQgE8F1YGWvUnZriI6H7j4arMJ_8vpU4BXsQVy5qaA28WJiElGJVBy-cpVsNBcwoMsS1g4T2ZekXdVcuRmlRxRIFP39QpLqiR6ZD4Bq5Ud4obQM7A5knsqAO-psfSq3r5jLuIBncSQ9PO9X6zEw4BaF89WV8PBO2AArpMGIBX99RZKKhHC3MSdnl4iqB8RAd3R8lY1pIA_-qKxET3Z8Hk-K4g39aRkxpyInBBlGCXG3E0iuT0q9Jkt3y1T2c7xTCX0pzGUXlkfOjYk8QB4AWky0ULCGSDhhUY5eEidqYQ6UhCxc8MnjacU0Bq6XsPh8DHgv3lTdG4b2a9_SkyIptDihvf2GLz_PKwFccn3cG4iQpk9LDFFBmXk5Q-JUdjr_oCJ0ct7KiumA8KTCERJEIsg0B5S5ITFqxFNrHxnRhIE9GmeBWtid3jznbVDmxhMjt2gxiEeat7ct_5UqIjZwnVI8Zh4WmcnfY15I3frb7KBy2lUbKyZoV0JGZJfEd0OvhtUjVZGL3BywiYItF65Pf_bIQvnLm8-Crclmwby8y3-rBdr-bdaS6SN_oYlupnYJFzNKUSdEmUiK3wG0Nt5f5xw9an5pYBKATR23V4UdI7Z47uWHWtiQJgjrBtAQct53TFkvprQ4YSo3nY3tisF7iugq3vbMGkgBdmJ1W6jeXKoW0QbQzp_ctvqfNn3-UBhD6W5o6_6OiYc3btt7xpc07Z24rwfR3ZtDAThi6kFOcD2SMt7N6rn5hkFBnMKHaW2vYUMZSp2Ydc2vUn1POtAJqht5bsD9Xpp0KSwU7alE_bCOc1G7DViVSEu3rfie1ujtOxQgPXCYeI4YIxQaWKLPJrZFpV66I3YapUstZ7ayEjB-36esmcuP2pYcRYgCMnk0ZiZzsG2P3ycBMZoq7e3PXo8aIi3m57vLdmUAmEODB0BwHLvCvck3XAfZ6h9jMmMvlboUnrlxovIARYP13_1SDK-trTfAULsCMCYzSp2nCf-e5_qMvW6f9SActmwctXOC31qlpiCyRLxrrp4w3_vZX1u8ui7S2pEsL1-8tnINtM1caWgfElbZX_Tf-uaBzsS7P8-gxZxE7xgm0GPcMBqF-NGcTKZc9V8_ivKfo9RaBTD0WoLf5JRW0g009D-BO9xYgWrLCDJjXVHLHyGRE9J555NcN6x79g_TPZd0yMVonj1LNtlvjtCXTSIxOUUERWKHBUNXyz4TXbnTtBnZp_zdXi8sSA5rkp5KCy7Hlgc3nTF5oMtVEQcRQcq3baKLgpEOUvPEjwvu94BTZEKqc7tKR-Z_QWTmk0EPhXb0cNhtS5hF4F5MVyG9GyVz2sr8gMzdUqfoG--XGMRoU65komTRs59F85EqPHc3BhleP9CCsswezSOHZ-MMs4XdTmKNIc7pGDe09UbN92lMSlDwkn-sV8Fa8MA2L-OaLlZBZMQxOtO_pxXQQ6_sawpIZ98EQNBPDqo1EP0-RtcvvxOrydj0KHmFLdBu6i3KQXvCN1K_mV5TQsDbzNi_2B_eFU_GOONZ1hZQphpA9RCVSZZxEJvJ4VfWw1l_7N2eAq_AMHTGRLEd9D-HtR--tJeTVaiRFRTJQ-t-RVFMbkEwXZSV5I-hejaBPFuiaqqNhnDneo-JSuSkPYoYLLAmAgr8A2itc3SMztAi2DV3AkloNgTC8o4_J_U-7MB7HRtjyWxSiW8RKgb2k7oaam0YK11Euh-ywz0nPE82aDqAgdwUOpjoBHk7LPFrn4C4qExRnJvvRn89bdhWE_958AaYSL9s9eReDpMX6GDkygSW0YyiKpSPAdi36Vnc-arTCTXlb-s2op3eSgNiotSeQxmE5CYle8Hc8uRJ1UkIbpgmjPnHh-8XMVHN1gMRhZbKcJHeDI5g3V4XLAWDb_nLng8tEHIccT-6d5tgletjUVb2XKgqWIvB-Di6YRo8Sp6ozITTPjfrflCOisx8z8JdaJJ9fxgZX-CSBvAK0EEU62fX4a9pwcypJfRxOMLc2QfN6MwO7MDnL1JAV4y_7hsgN4m4zbDvycX2LGNiO6r5Qj1xwqoosUsAfiSXHlW4nbaRwrYeewicNoO5i8LPAtesLf6IVYF0uvS3R1jI6KapnZvUOdJnU37b2-gzyMu8uxRREdsMtPltLzZR-CLJL2KO0JyCxHlP_3l8ifnpqaEfbUbvCTHfTpjkCxLg2OMmMggq5VODJJlCD_9g0Uv7QFTYKKWQ8ZvWIuCv_t9AdvrUp6-UUO6R-270pViZnqQgFVS7ELi8YoEPG9q3CympwZ-nhWZ3_c4Q7cQcirP5wMSp1YvBmhOgZTppQ1K73lXLKMwvCoKP1V0gMa3x62oKmG0-MhS9kSUtIT3CeAK07OSOGB3Pz-cGZD_w-3dleOAgRPPmoq60Rr2c58YoOW-hZL4Nj6eWgJwIU9l1bUUt8Q1-1Yw-92b7_Ua8qPCPzPUtkoLX6QsD5aOi9euzvHYZOGYA7BwxxNGO-hhADD0EcaApeqsp8tgaoVk2eCRIO0KeeU7l4WsH1ASgNRveweAlqyCTCnN05y-0CLXCOQ_ZAqtnWajO_1sYZ-MFibWk2vUeNoXNr08NWYsIL9-WraX_MOu5rCcZVx_ebZTGJGB-IYkuPVBKB2g4Q1XqRkZD-3BPxYE-C8Gt43GUbpACqAAvp6yxkpoQRNuHr49wxnSWd4AYM0DGuOR8LekXsr6W3NZ8MuMcY4RGHASOlZDbD13IV29paZTd5Ovs4gEuM4yhwuC-Amxz-jx9LHUvyffAWzsmwlWl6-lK2ogCyfO7zxqFa2Xdsvw85pJOAmT-maUwp8RSeXMGXP9LBjMY-x9uYHKG5zfEWaILT-4a2j2DjqSV5vOsOJdymwpp355_CwnN5L7DUxXbZ0i0UmadLuGZrF78WJ0Ig1IeHuV3s9exStiZoEcwh2At_pRTCHQTd3_wxrsLzbCJkg0ZvNWPKmWRS4pkHdl8DNJFqV-crKYFbhfn3nTjsnd63GRvNl54zjPl0PhRgW-VlyQGlZSL3aTsUDrkhxnfmOkNXijlfNWNrEDoITdMff67QCZJB2_0O6wuyCFtjmmx8qTnBLouSCywi-1XV9wYItwRp4VCGXV0ucI2S9xf2lgg-j2N_PH6PHXN30JFJJ1mOkoTgMaFQ7s8UHP6E6J0g1WJkc1faw2S8VtMe6SdHQvDmvFS9dMEU7WNCAtU1pb2rO4WloZUfpg_7BRhwZ8nBltjr6gPY2QtJvr90U40w8Cblt8T2Uprxarl4ZrkOAnFMxm1ljaXntz5yCy4S6DcWxDK-jIioB6vZutmqj1Ks34L8bVftLH3RpTX7lEpMwrZDrPe5-KZG5gbpnElcKqDd451I_cBhI5Bwi1P6PpQ80LtWwRteQKQNy2IaH2-NzCy__O4ruxNfOBq941lGVWcTjqGzClvqoJE3Tvkw-_2e4a8JdBtkYFwciqWkuko2ygCjINsqcGdAWpGbkS9BsctuFN8z0AgOJi3E4DAiX5ldWNoCHZYok0pRnyuJs3bsA-OQwSQNJzgm46AdRjFy6VQYEft7nkGlvHZCSu57JXyXkYJ_CvRs6uN_7t9p-7z8zQdw4PWFXK6boKksQ-mAZSv_--b3HLFYVBx2oSpR4VBR07yJ8xI2Vqw18t41BVF69E_-ftyoxuXSDgHY3rc6jOpZs0od65s4VX8KatBiZ_GwNagvIW7311RltrYcBY-fCLi52zh_fHVTfm-PxkAS2aFe3f8INqAUsF-sdRCvNzib_-F2odw9JPAm9q93kgp-ETWkdLYELJaEcyD8J_h1tgUd25njqhASix_NjojAbzVAJihsxnNG0en-TBg5Awr_f95te9qItVdOLQ_280xB1zsQjO_CqE34Br6fwVU9aFX408lIX9xW3UGMfDlA6yaao6xx_Qxme0xhmXlYsL3ilpJ0C1htq88Vsvba3je-KGxKZe9q2QvHRw0FzdMjUTsio7xoGeG93uAAwrZy7LmiVL-eEeqa-81PDbjx1q54_ZXcn1oewIa46QipiRg32YLhn-6qLaKLphh48Rn-F-_JKoN6KhovUQl-T6Lwc24275T2e_FEOWadWP__6w0LVO3xT1qHnMewuJjRlicksvtB8_hhymKJfim245bbrtJd51mzXPUu-GV_oPU2ebFPX9AYg0ss6z1gcMObeFF2Etf6FVZys8iohiaDk4q1ufLInb7ZNTNeZtFxAUn68UXIxgrjPxHfFsAcLTBiVOo4HmRKlxSDOxsqqpwVSAivGhwZ3k0CUKQmmUm19r3vyQU0ETh5_RJ6pMD6MUz1WMn2ocoXGyqCn8vWFRhrqc8XHzRCSFGUl5y2EhcaHR5JbaUR1wwUKmfJz9QAAAAAAAAAAAAAAAAAAAAABwwWHiAn";

    fn golden_verifier() -> TokenVerifier {
        let hs512 = hex::decode(GOLDEN_HS512_KEY_HEX).unwrap();
        let seed: [u8; 32] = hex::decode(GOLDEN_MLDSA65_SEED_HEX)
            .unwrap()
            .try_into()
            .unwrap();
        let (pk, sk) = KG::keygen_from_seed(&seed);
        assert_eq!(
            URL_SAFE_NO_PAD.encode(pk.clone().into_bytes()),
            GOLDEN_MLDSA65_PK_B64
        );
        TokenVerifier::from_materials(
            Some(hs512),
            Some(sk),
            Some(pk),
            None,
            Some("https://auth.servworks.dev/".into()),
            Some("bank".into()),
        )
        .unwrap()
    }

    #[test]
    fn golden_vectors_verify_all_sibling_claims() {
        let v = golden_verifier();
        let hs = v.verify_at(GOLDEN_HS512_TOKEN, 1_800_000_000).unwrap();
        assert_eq!(hs.sub, "alice");
        assert_eq!(hs.jti, "0195f3a4-0000-7000-8000-000000000001");
        assert!(!hs.servworks.admin);
        assert!(hs.servworks.bank.is_some());
        assert!(hs.servworks.cast.is_some());
        assert!(hs.servworks.veco.is_some());
        assert!(hs.servworks.warp.is_some());

        let pq = v.verify_at(GOLDEN_MLDSA65_TOKEN, 1_800_000_000).unwrap();
        assert_eq!(pq.sub, "alice");
        assert_eq!(pq.jti, "0195f3a4-0000-7000-8000-000000000001");
    }

    #[test]
    fn golden_negative_cases_rejected() {
        let v = golden_verifier();
        let none_hdr = URL_SAFE_NO_PAD.encode(r#"{"typ":"JWT","alg":"none"}"#);
        let payload = GOLDEN_HS512_TOKEN.split('.').nth(1).unwrap();
        assert!(
            v.verify_at(&format!("{none_hdr}.{payload}."), 1_800_000_000)
                .is_err()
        );

        let mut tampered: Vec<u8> = GOLDEN_HS512_TOKEN.as_bytes().to_vec();
        let idx = tampered.iter().position(|&b| b == b'.').unwrap() + 5;
        tampered[idx] = if tampered[idx] == b'a' { b'b' } else { b'a' };
        let tampered_s = String::from_utf8(tampered).unwrap();
        assert!(v.verify_at(&tampered_s, 1_800_000_000).is_err());

        assert!(v.verify_at(GOLDEN_HS512_TOKEN, 4_102_444_800).is_err());
        assert!(v.verify_at(GOLDEN_HS512_TOKEN, 1_763_308_799).is_err());

        let mut wrong_iss = v.clone();
        wrong_iss.issuer = Some("https://wrong.example/".into());
        assert!(
            wrong_iss
                .verify_at(GOLDEN_HS512_TOKEN, 1_800_000_000)
                .is_err()
        );

        let mut wrong_aud = v.clone();
        wrong_aud.audience = Some("nonexistent".into());
        assert!(
            wrong_aud
                .verify_at(GOLDEN_HS512_TOKEN, 1_800_000_000)
                .is_err()
        );
    }

    #[test]
    fn claims_or_merge_and_mldsa65_issue_roundtrip() {
        let v = golden_verifier();
        let mut c1 = ServworksClaims {
            silo: Some(SiloAccess {
                create_bucket: false,
                buckets: BTreeMap::from([(
                    "prod-*".into(),
                    SiloBucketPermissions {
                        read: true,
                        write: false,
                        delete: false,
                        admin: false,
                    },
                )]),
                prefixes: BTreeMap::new(),
            }),
            ..Default::default()
        };
        let c2 = ServworksClaims {
            silo: Some(SiloAccess {
                create_bucket: true,
                buckets: BTreeMap::from([(
                    "prod-*".into(),
                    SiloBucketPermissions {
                        read: false,
                        write: true,
                        delete: false,
                        admin: false,
                    },
                )]),
                prefixes: BTreeMap::new(),
            }),
            ..Default::default()
        };
        c1.merge_or(&c2);
        let b = &c1.silo.as_ref().unwrap().buckets["prod-*"];
        assert!(b.read && b.write && !b.delete);
        assert!(c1.silo.as_ref().unwrap().create_bucket);

        let (tok, issued, alg) = v
            .issue(
                "bob".into(),
                Duration::from_secs(600),
                vec!["bank".into(), "silo".into(), "gate".into()],
                c1,
                Some(TokenAlg::MlDsa65),
            )
            .unwrap();
        assert_eq!(alg, TokenAlg::MlDsa65);
        let parsed = v.verify(&tok).unwrap();
        assert_eq!(parsed.sub, "bob");
        assert_eq!(parsed.jti, issued.jti);
        assert!(parsed.servworks.silo.unwrap().create_bucket);
    }
}
