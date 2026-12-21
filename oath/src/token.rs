use std::{
    fmt,
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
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
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::claims::{Audience, ServworksClaims};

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqJwkEntry {
    #[serde(default)]
    pub kid: String,
    #[serde(default)]
    pub alg: String,
    #[serde(alias = "x")]
    pub public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqJwksDocument {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default)]
    pub algorithms: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<PqJwkEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationEntry {
    pub jti: String,
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<i64>,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationFeed {
    #[serde(alias = "revocations")]
    pub revoked: Vec<RevocationEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationWebhookPayload {
    pub jti: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default = "default_revoked_true")]
    pub revoked: bool,
}

fn default_revoked_true() -> bool {
    true
}

pub const REVOCATION_SIGNATURE_HEADER: &str = "x-oath-signature-256";

pub fn sign_revocation_webhook(secret: &[u8], body: &[u8]) -> Result<String> {
    let mut mac = HmacSha256::new_from_slice(secret)?;
    mac.update(body);
    let digest = mac.finalize().into_bytes();
    Ok(format!("sha256={}", hex::encode(digest)))
}

pub fn verify_revocation_webhook(secret: &[u8], body: &[u8], sig_header: &str) -> bool {
    let Some(hex_sig) = sig_header.trim().strip_prefix("sha256=") else {
        return false;
    };
    let Ok(provided) = hex::decode(hex_sig) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        return false;
    };
    mac.update(body);
    let expected = mac.finalize().into_bytes();
    provided.len() == expected.len() && bool::from(provided.as_slice().ct_eq(expected.as_slice()))
}

pub fn mldsa65_kid(pk: &PublicKey) -> String {
    let digest = Sha256::digest(pk.clone().into_bytes());
    URL_SAFE_NO_PAD.encode(&digest[..12])
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhoamiResponse {
    pub sub: String,
    pub admin: bool,
    pub auth_method: String,
    pub service: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenExchangeResponse {
    pub token: String,
    pub jti: String,
    pub sub: String,
    pub alg: String,
    pub expires_at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct JwsHeader<'a> {
    typ: &'a str,
    alg: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
struct RawJwsHeader {
    alg: String,
    #[serde(default)]
    #[allow(dead_code)]
    typ: Option<String>,
    #[serde(default)]
    kid: Option<String>,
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
    mldsa65_kid: Option<String>,
    static_mldsa65_pks: Arc<Vec<(String, PublicKey)>>,
    extra_mldsa65_pks: Arc<RwLock<Vec<(String, PublicKey)>>>,
    hs256: Option<Arc<Zeroizing<Vec<u8>>>>,
    pub issuer: Option<String>,
    pub audience: Option<String>,
    pub default_alg: Option<TokenAlg>,
}

impl fmt::Debug for TokenVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let extra_count = self.extra_mldsa65_pks.read().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("TokenVerifier")
            .field("hs512", &self.hs512.is_some())
            .field("mldsa65_sk", &self.mldsa65_sk.is_some())
            .field("mldsa65_pk", &self.mldsa65_pk.is_some())
            .field("extra_mldsa65_pks", &extra_count)
            .field("hs256", &self.hs256.is_some())
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("default_alg", &self.default_alg)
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
        let kid = derived_pk.as_ref().map(mldsa65_kid);
        Ok(Self {
            hs512: hs512.map(|k| Arc::new(Zeroizing::new(k))),
            mldsa65_sk: mldsa65_sk.map(Arc::new),
            mldsa65_pk: derived_pk.map(Arc::new),
            mldsa65_kid: kid,
            static_mldsa65_pks: Arc::new(Vec::new()),
            extra_mldsa65_pks: Arc::new(RwLock::new(Vec::new())),
            hs256: hs256.map(|k| Arc::new(Zeroizing::new(k))),
            issuer,
            audience,
            default_alg: None,
        })
    }

    pub fn with_mldsa65_kid(mut self, kid: impl Into<String>) -> Self {
        let k = kid.into();
        if !k.trim().is_empty() {
            self.mldsa65_kid = Some(k);
        }
        self
    }

    pub fn with_extra_mldsa65_pubkeys(mut self, keys: Vec<PublicKey>) -> Self {
        let mut list = Vec::with_capacity(keys.len());
        for pk in keys {
            let kid = mldsa65_kid(&pk);
            if self.mldsa65_kid.as_deref() != Some(kid.as_str())
                && !list.iter().any(|(k, _)| k == &kid)
            {
                list.push((kid, pk));
            }
        }
        self.static_mldsa65_pks = Arc::new(list);
        self
    }

    pub fn set_jwks_keys(&self, keys: Vec<(String, PublicKey)>) {
        if let Ok(mut guard) = self.extra_mldsa65_pks.write() {
            *guard = keys;
        }
    }

    pub fn has_kid(&self, kid: &str) -> bool {
        if self.mldsa65_kid.as_deref() == Some(kid) {
            return true;
        }
        if self.static_mldsa65_pks.iter().any(|(k, _)| k == kid) {
            return true;
        }
        self.extra_mldsa65_pks
            .read()
            .is_ok_and(|g| g.iter().any(|(k, _)| k == kid))
    }

    pub fn jwks_key_count(&self) -> usize {
        self.static_mldsa65_pks.len() + self.extra_mldsa65_pks.read().map(|g| g.len()).unwrap_or(0)
    }

    pub fn with_default_alg(mut self, alg: Option<TokenAlg>) -> Self {
        self.default_alg = alg;
        self
    }

    pub fn has_any_verifier(&self) -> bool {
        self.hs512.is_some()
            || self.mldsa65_pk.is_some()
            || self.hs256.is_some()
            || self.jwks_key_count() > 0
    }

    pub fn mldsa65_public_key_b64(&self) -> Option<String> {
        self.mldsa65_pk
            .as_ref()
            .map(|pk| URL_SAFE_NO_PAD.encode((**pk).clone().into_bytes()))
    }

    pub fn supported_algs(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.mldsa65_pk.is_some() || self.jwks_key_count() > 0 {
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

    pub fn pq_jwks(&self) -> PqJwksDocument {
        let mut keys = Vec::new();
        if let Some(ref pk) = self.mldsa65_pk {
            let kid = self.mldsa65_kid.clone().unwrap_or_else(|| mldsa65_kid(pk));
            keys.push(PqJwkEntry {
                kid,
                alg: "ML-DSA-65".into(),
                public_key: URL_SAFE_NO_PAD.encode((**pk).clone().into_bytes()),
            });
        }
        for (kid, pk) in self.static_mldsa65_pks.iter() {
            if !keys.iter().any(|k| k.kid == *kid) {
                keys.push(PqJwkEntry {
                    kid: kid.clone(),
                    alg: "ML-DSA-65".into(),
                    public_key: URL_SAFE_NO_PAD.encode(pk.clone().into_bytes()),
                });
            }
        }
        if let Ok(extra) = self.extra_mldsa65_pks.read() {
            for (kid, pk) in extra.iter() {
                if !keys.iter().any(|k| k.kid == *kid) {
                    keys.push(PqJwkEntry {
                        kid: kid.clone(),
                        alg: "ML-DSA-65".into(),
                        public_key: URL_SAFE_NO_PAD.encode(pk.clone().into_bytes()),
                    });
                }
            }
        }
        PqJwksDocument {
            issuer: self.issuer.clone(),
            algorithms: self
                .supported_algs()
                .into_iter()
                .map(ToOwned::to_owned)
                .collect(),
            mldsa65_public_key: self.mldsa65_public_key_b64(),
            keys,
        }
    }

    pub fn default_signing_alg(&self) -> Result<TokenAlg> {
        if let Some(alg) = self.default_alg {
            match alg {
                TokenAlg::MlDsa65 if self.mldsa65_sk.is_some() => return Ok(TokenAlg::MlDsa65),
                TokenAlg::Hs512 if self.hs512.is_some() => return Ok(TokenAlg::Hs512),
                _ => {}
            }
        }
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
        let kid = if alg == TokenAlg::MlDsa65 {
            self.mldsa65_kid.as_deref()
        } else {
            None
        };
        let header = JwsHeader {
            typ: "JWT",
            alg: alg.as_str(),
            kid,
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
                let sig_arr: [u8; SIG_LEN] = sig_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("invalid ML-DSA-65 signature length"))?;
                let mut candidates: Vec<PublicKey> = Vec::new();
                if let Some(ref want_kid) = header.kid {
                    if let Some(ref pk) = self.mldsa65_pk
                        && self.mldsa65_kid.as_deref() == Some(want_kid.as_str())
                    {
                        candidates.push((**pk).clone());
                    }
                    for (k, pk) in self.static_mldsa65_pks.iter() {
                        if k == want_kid {
                            candidates.push(pk.clone());
                        }
                    }
                    if let Ok(extra) = self.extra_mldsa65_pks.read() {
                        for (k, pk) in extra.iter() {
                            if k == want_kid {
                                candidates.push(pk.clone());
                            }
                        }
                    }
                }
                if candidates.is_empty() {
                    if let Some(ref pk) = self.mldsa65_pk {
                        candidates.push((**pk).clone());
                    }
                    for (_, pk) in self.static_mldsa65_pks.iter() {
                        candidates.push(pk.clone());
                    }
                    if let Ok(extra) = self.extra_mldsa65_pks.read() {
                        for (_, pk) in extra.iter() {
                            candidates.push(pk.clone());
                        }
                    }
                }
                if candidates.is_empty() {
                    bail!("ML-DSA-65 verifier not configured");
                }
                let ok = candidates
                    .iter()
                    .any(|pk| pk.verify(signing_input.as_bytes(), &sig_arr, b""));
                if !ok {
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

pub fn pubkey_path_for(secret_path: &Path) -> PathBuf {
    let mut os = secret_path.as_os_str().to_os_string();
    os.push(".pub");
    PathBuf::from(os)
}

pub fn write_secret_file(path: &Path, content: &str) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        bail!(
            "refusing to write secret through symlink {}",
            path.display()
        );
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .with_context(|| format!("creating secret dir {}", parent.display()))?;
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating secret dir {}", parent.display()))?;
        }
    }
    let body = format!("{}\n", content.trim_end_matches('\n'));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("creating temp secret file in {}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(body.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)
        .map_err(|e| anyhow!("persisting secret file {}: {}", path.display(), e.error))?;
    Ok(())
}

pub fn write_public_file(path: &Path, content: &str) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        bail!(
            "refusing to write public file through symlink {}",
            path.display()
        );
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.exists() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating dir {}", parent.display()))?;
    }
    let body = format!("{}\n", content.trim_end_matches('\n'));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("creating temp public file in {}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))?;
    }
    tmp.write_all(body.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)
        .map_err(|e| anyhow!("persisting public file {}: {}", path.display(), e.error))?;
    Ok(())
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::claims::{SiloAccess, SiloBucketPermissions};
    use crate::golden::{
        GOLDEN_HS512_KEY_HEX, GOLDEN_HS512_TOKEN, GOLDEN_MLDSA65_PK_B64, GOLDEN_MLDSA65_SEED_HEX,
        GOLDEN_MLDSA65_TOKEN,
    };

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
    fn golden_v2_six_service_claims_verify() {
        use crate::golden::{GOLDEN_V2_HS512_TOKEN, GOLDEN_V2_MLDSA65_TOKEN};
        let v = golden_verifier();
        for tok in [GOLDEN_V2_HS512_TOKEN, GOLDEN_V2_MLDSA65_TOKEN] {
            let dec = v.verify_at(tok, 1_800_000_000).unwrap();
            assert_eq!(dec.sub, "alice");
            assert_eq!(dec.jti, "0195f3a4-0000-7000-8000-000000000002");
            assert!(dec.servworks.bank.is_some());
            assert!(dec.servworks.cast.as_ref().unwrap().exec);
            assert!(dec.servworks.silo.is_some());
            assert!(dec.servworks.veco.is_some());
            assert!(dec.servworks.warp.is_some());
            assert!(dec.servworks.gate.as_ref().unwrap().tokens_revoke);
        }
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

    #[test]
    fn multi_kid_rotation_overlap_and_retirement() {
        let (old_pk, old_sk) = KG::try_keygen().expect("keygen");
        let (new_pk, new_sk) = KG::try_keygen().expect("keygen");

        let old_issuer = TokenVerifier::from_materials(
            None,
            Some(old_sk),
            Some(old_pk.clone()),
            None,
            Some("https://auth.example.com".into()),
            None,
        )
        .unwrap();
        let (old_tok, _, _) = old_issuer
            .issue(
                "alice".into(),
                Duration::from_secs(600),
                vec![],
                ServworksClaims::default(),
                Some(TokenAlg::MlDsa65),
            )
            .unwrap();

        let overlap = TokenVerifier::from_materials(
            None,
            Some(new_sk.clone()),
            Some(new_pk.clone()),
            None,
            Some("https://auth.example.com".into()),
            None,
        )
        .unwrap()
        .with_extra_mldsa65_pubkeys(vec![old_pk]);

        let (new_tok, _, _) = overlap
            .issue(
                "bob".into(),
                Duration::from_secs(600),
                vec![],
                ServworksClaims::default(),
                Some(TokenAlg::MlDsa65),
            )
            .unwrap();

        assert_eq!(overlap.pq_jwks().keys.len(), 2);
        assert_eq!(overlap.verify(&old_tok).unwrap().sub, "alice");
        assert_eq!(overlap.verify(&new_tok).unwrap().sub, "bob");

        let retired = TokenVerifier::from_materials(
            None,
            Some(new_sk),
            Some(new_pk),
            None,
            Some("https://auth.example.com".into()),
            None,
        )
        .unwrap();
        assert_eq!(retired.pq_jwks().keys.len(), 1);
        assert!(retired.verify(&old_tok).is_err());
        assert_eq!(retired.verify(&new_tok).unwrap().sub, "bob");
    }

    #[test]
    fn write_secret_file_atomic_0600_single_newline_and_no_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("mldsa65.key");
        write_secret_file(&secret, "secret-data\n\n").unwrap();
        let raw = std::fs::read_to_string(&secret).unwrap();
        assert_eq!(raw, "secret-data\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            let mode = std::fs::metadata(&secret).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let link = dir.path().join("link.key");
            symlink(&secret, &link).unwrap();
            assert!(write_secret_file(&link, "override").is_err());

            let pubf = dir.path().join("mldsa65.key.pub");
            write_public_file(&pubf, "pub-data\n\n").unwrap();
            assert_eq!(std::fs::read_to_string(&pubf).unwrap(), "pub-data\n");
            let pub_mode = std::fs::metadata(&pubf).unwrap().permissions().mode() & 0o777;
            assert_eq!(pub_mode, 0o644);
            let pub_link = dir.path().join("link.pub");
            symlink(&pubf, &pub_link).unwrap();
            assert!(write_public_file(&pub_link, "override").is_err());
        }
        assert_eq!(
            pubkey_path_for(Path::new("/etc/gate/mldsa65.key")),
            PathBuf::from("/etc/gate/mldsa65.key.pub")
        );
        assert_eq!(
            pubkey_path_for(Path::new("/etc/gate/mldsa65")),
            PathBuf::from("/etc/gate/mldsa65.pub")
        );
    }
}
