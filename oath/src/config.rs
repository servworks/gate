use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use ipnet::{IpNet, Ipv4Net};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::token::{
    TokenAlg, TokenVerifier, load_hmac_key_file, load_mldsa65_pubkey_file, load_mldsa65_secret_file,
};

/// Resolves a secret/credential file path, falling back to `$CREDENTIALS_DIRECTORY/<name>`
/// when running under systemd `LoadCredential` and the literal path does not exist.
pub fn resolve_credential_path(path: &Path) -> PathBuf {
    if path.exists() {
        return path.to_path_buf();
    }
    if let Some(cred_dir) = std::env::var_os("CREDENTIALS_DIRECTORY")
        && !cred_dir.is_empty()
        && let Some(file_name) = path.file_name()
    {
        let candidate = PathBuf::from(cred_dir).join(file_name);
        if candidate.exists() {
            return candidate;
        }
    }
    path.to_path_buf()
}

/// Reads and trims a non-empty secret from a file, honoring `$CREDENTIALS_DIRECTORY`.
pub fn load_secret_file(path: &Path, label: &str) -> Result<Zeroizing<String>> {
    let resolved = resolve_credential_path(path);
    let raw = std::fs::read_to_string(&resolved)
        .with_context(|| format!("reading {label} {}", resolved.display()))?;
    let trimmed = raw.trim().to_owned();
    ensure!(
        !trimmed.is_empty(),
        "{label} {} is empty",
        resolved.display()
    );
    Ok(Zeroizing::new(trimmed))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct TlsConfig {
    #[serde(alias = "cert_file")]
    pub cert_file: PathBuf,
    #[serde(alias = "key_file")]
    pub key_file: PathBuf,
}

impl TlsConfig {
    pub fn validate(&self) -> Result<()> {
        let cert = resolve_credential_path(&self.cert_file);
        let key = resolve_credential_path(&self.key_file);
        ensure!(
            cert.exists(),
            "[tls] cert-file does not exist: {}",
            cert.display()
        );
        ensure!(
            key.exists(),
            "[tls] key-file does not exist: {}",
            key.display()
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct AuthConfig {
    #[serde(default)]
    pub token: Option<TokenAuthConfig>,
    #[serde(default)]
    pub proxy: Option<ProxyAuthConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct TokenAuthConfig {
    #[serde(default, alias = "default_alg")]
    pub default_alg: Option<TokenAlg>,
    #[serde(default, alias = "hs512_secret_file")]
    pub hs512_secret_file: Option<PathBuf>,
    #[serde(default, alias = "mldsa65_secret_file")]
    pub mldsa65_secret_file: Option<PathBuf>,
    #[serde(default, alias = "mldsa65_pubkey_file")]
    pub mldsa65_pubkey_file: Option<PathBuf>,
    #[serde(default, alias = "verify_mldsa65_pubkey_files")]
    pub verify_mldsa65_pubkey_files: Vec<PathBuf>,
    #[serde(default, alias = "hs256_secret_file")]
    pub hs256_secret_file: Option<PathBuf>,
    #[serde(default, alias = "jwks_url")]
    pub jwks_url: Option<String>,
    #[serde(default = "default_jwks_refresh_secs", alias = "jwks_refresh_secs")]
    pub jwks_refresh_secs: u64,
    #[serde(default, alias = "revocations_url")]
    pub revocations_url: Option<String>,
    #[serde(default, alias = "revocations_bearer_token_file")]
    pub revocations_bearer_token_file: Option<PathBuf>,
    #[serde(default, alias = "revocation_webhook_secret_file")]
    pub revocation_webhook_secret_file: Option<PathBuf>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default, alias = "require_registered_jti")]
    pub require_registered_jti: bool,
    #[serde(
        default = "default_token_ttl",
        with = "humantime_serde",
        alias = "default_ttl"
    )]
    pub default_ttl: Duration,
    #[serde(
        default = "default_max_token_ttl",
        with = "humantime_serde",
        alias = "max_ttl"
    )]
    pub max_ttl: Duration,
}

fn default_jwks_refresh_secs() -> u64 {
    300
}

fn default_token_ttl() -> Duration {
    Duration::from_secs(3600)
}

fn default_max_token_ttl() -> Duration {
    Duration::from_secs(30 * 86400)
}

impl Default for TokenAuthConfig {
    fn default() -> Self {
        Self {
            default_alg: None,
            hs512_secret_file: None,
            mldsa65_secret_file: None,
            mldsa65_pubkey_file: None,
            verify_mldsa65_pubkey_files: Vec::new(),
            hs256_secret_file: None,
            jwks_url: None,
            jwks_refresh_secs: default_jwks_refresh_secs(),
            revocations_url: None,
            revocations_bearer_token_file: None,
            revocation_webhook_secret_file: None,
            issuer: None,
            audience: None,
            require_registered_jti: false,
            default_ttl: default_token_ttl(),
            max_ttl: default_max_token_ttl(),
        }
    }
}

impl TokenAuthConfig {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.default_ttl <= self.max_ttl,
            "[auth.token] default-ttl must be <= max-ttl"
        );
        ensure!(
            self.hs512_secret_file.is_some()
                || self.mldsa65_secret_file.is_some()
                || self.mldsa65_pubkey_file.is_some()
                || !self.verify_mldsa65_pubkey_files.is_empty()
                || self.hs256_secret_file.is_some()
                || self
                    .jwks_url
                    .as_deref()
                    .is_some_and(|u| !u.trim().is_empty()),
            "[auth.token] requires at least one key file or jwks-url"
        );
        Ok(())
    }

    pub fn load_revocations_bearer_token(&self) -> Result<Option<Zeroizing<String>>> {
        match self.revocations_bearer_token_file.as_deref() {
            Some(p) => Ok(Some(load_secret_file(p, "revocations-bearer-token-file")?)),
            None => Ok(None),
        }
    }

    pub fn load_revocation_webhook_secret(&self) -> Result<Option<Zeroizing<String>>> {
        match self.revocation_webhook_secret_file.as_deref() {
            Some(p) => Ok(Some(load_secret_file(p, "revocation-webhook-secret-file")?)),
            None => Ok(None),
        }
    }

    pub fn load_verifier(&self) -> Result<TokenVerifier> {
        let hs512 = match self.hs512_secret_file.as_deref() {
            Some(p) => Some(load_hmac_key_file(&resolve_credential_path(p), 64)?),
            None => None,
        };
        let mldsa65_sk = match self.mldsa65_secret_file.as_deref() {
            Some(p) => Some(load_mldsa65_secret_file(&resolve_credential_path(p))?),
            None => None,
        };
        let mldsa65_pk = match self.mldsa65_pubkey_file.as_deref() {
            Some(p) => Some(load_mldsa65_pubkey_file(&resolve_credential_path(p))?),
            None => None,
        };
        let mut extra_pks = Vec::with_capacity(self.verify_mldsa65_pubkey_files.len());
        for p in &self.verify_mldsa65_pubkey_files {
            extra_pks.push(load_mldsa65_pubkey_file(&resolve_credential_path(p))?);
        }
        let hs256 = match self.hs256_secret_file.as_deref() {
            Some(p) => Some(load_hmac_key_file(&resolve_credential_path(p), 32)?),
            None => None,
        };
        let verifier = TokenVerifier::from_materials(
            hs512,
            mldsa65_sk,
            mldsa65_pk,
            hs256,
            self.issuer.clone(),
            self.audience.clone(),
        )?
        .with_extra_mldsa65_pubkeys(extra_pks)
        .with_default_alg(self.default_alg);
        let has_jwks = self
            .jwks_url
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty());
        ensure!(
            verifier.has_any_verifier() || has_jwks,
            "[auth.token] configured without any valid signing/verifying key or jwks-url"
        );
        Ok(verifier)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ProxyAuthConfig {
    #[serde(default, alias = "trusted_proxies")]
    pub trusted_proxies: Vec<String>,
    #[serde(default, alias = "trusted_unix_socket")]
    pub trusted_unix_socket: bool,
    #[serde(default, alias = "proxy_secret_file")]
    pub proxy_secret_file: Option<PathBuf>,
    #[serde(default = "default_proxy_header")]
    pub header: String,
    #[serde(default = "default_groups_header", alias = "groups_header")]
    pub groups_header: String,
    #[serde(default = "default_admin_group", alias = "admin_group")]
    pub admin_group: String,
}

fn default_proxy_header() -> String {
    "X-Forwarded-Preferred-Username".into()
}

fn default_groups_header() -> String {
    "X-Forwarded-Groups".into()
}

pub fn default_admin_group() -> String {
    "servworks_admins".into()
}

#[derive(Debug, Clone)]
pub struct LoadedProxyAuth {
    pub trusted_nets: Vec<IpNet>,
    pub trusted_unix_socket: bool,
    pub proxy_secret: Option<Zeroizing<String>>,
    pub header: String,
    pub groups_header: String,
    pub admin_group: String,
}

impl ProxyAuthConfig {
    pub fn validate(&self) -> Result<()> {
        let has_anchor = !self.trusted_proxies.is_empty()
            || self.trusted_unix_socket
            || self.proxy_secret_file.is_some();
        ensure!(
            has_anchor,
            "[auth.proxy] requires at least one trust anchor (trusted-proxies, trusted-unix-socket = true, or proxy-secret-file)"
        );
        for entry in &self.trusted_proxies {
            parse_ip_or_cidr(entry)?;
        }
        Ok(())
    }

    pub fn load(&self) -> Result<LoadedProxyAuth> {
        self.validate()?;
        let mut trusted_nets = Vec::with_capacity(self.trusted_proxies.len());
        for entry in &self.trusted_proxies {
            trusted_nets.push(parse_ip_or_cidr(entry)?);
        }
        let proxy_secret = match self.proxy_secret_file.as_deref() {
            Some(p) => Some(load_secret_file(p, "proxy-secret-file")?),
            None => None,
        };
        Ok(LoadedProxyAuth {
            trusted_nets,
            trusted_unix_socket: self.trusted_unix_socket,
            proxy_secret,
            header: self.header.clone(),
            groups_header: self.groups_header.clone(),
            admin_group: self.admin_group.clone(),
        })
    }
}

pub fn canonicalize_ip_net(net: IpNet) -> IpNet {
    match net {
        IpNet::V4(v4) => IpNet::V4(v4),
        IpNet::V6(v6) => {
            if v6.prefix_len() >= 96
                && let Some(v4_addr) = v6.addr().to_ipv4_mapped()
                && let Ok(v4_net) = Ipv4Net::new(v4_addr, v6.prefix_len() - 96)
            {
                return IpNet::V4(v4_net);
            }
            IpNet::V6(v6)
        }
    }
}

pub fn parse_ip_or_cidr(raw: &str) -> Result<IpNet> {
    let trimmed = raw.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(canonicalize_ip_net(net));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(canonicalize_ip_net(IpNet::from(ip.to_canonical())));
    }
    bail!("invalid IP address or CIDR in trusted-proxies: {raw:?}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_without_trust_anchor_is_rejected() {
        let cfg = ProxyAuthConfig {
            trusted_proxies: vec![],
            trusted_unix_socket: false,
            proxy_secret_file: None,
            header: "X-Forwarded-Preferred-Username".into(),
            groups_header: "X-Forwarded-Groups".into(),
            admin_group: "servworks_admins".into(),
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn ipv4_mapped_cidr_is_canonicalized() {
        let net = parse_ip_or_cidr("::ffff:127.0.0.1/128").unwrap();
        assert_eq!(net.to_string(), "127.0.0.1/32");
    }
}
