use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::server::token::{
    ServworksClaims, TokenVerifier, load_hmac_key_file, load_mldsa65_pubkey_file,
    load_mldsa65_secret_file,
};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    #[serde(default = "default_origin")]
    pub origin: String,
    #[serde(default = "default_domain")]
    pub domain: String,
    #[serde(default, alias = "allowed_hosts")]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    pub database: DatabaseConfig,
    #[serde(default)]
    pub kanidm: KanidmConfig,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default, alias = "forward_auth")]
    pub forward_auth: ForwardAuthConfig,
    #[serde(default)]
    pub revocation: RevocationConfig,
    #[serde(default)]
    pub policies: BTreeMap<String, StaticPolicyConfig>,
}

fn default_listen() -> SocketAddr {
    "[::]:8443".parse().expect("valid default listen addr")
}

fn default_origin() -> String {
    "https://auth.servworks.dev".into()
}

fn default_domain() -> String {
    "auth.servworks.dev".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct TlsConfig {
    #[serde(alias = "cert_file")]
    pub cert_file: PathBuf,
    #[serde(alias = "key_file")]
    pub key_file: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct DatabaseConfig {
    pub url: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct KanidmConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, alias = "db_path")]
    pub db_path: Option<PathBuf>,
    #[serde(default = "default_kanidm_internal_bind", alias = "internal_bind")]
    pub internal_bind: SocketAddr,
    #[serde(default, alias = "ldap_listen")]
    pub ldap_listen: Option<SocketAddr>,
    #[serde(default, alias = "admin_sock")]
    pub admin_sock: Option<PathBuf>,
    #[serde(default, alias = "tls_dir")]
    pub tls_dir: Option<PathBuf>,
    #[serde(default, alias = "enable_ui")]
    pub enable_ui: bool,
    #[serde(default = "default_kanidm_threads")]
    pub threads: usize,
    #[serde(default, alias = "service_token_file")]
    pub service_token_file: Option<PathBuf>,
}

impl Default for KanidmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            db_path: None,
            internal_bind: default_kanidm_internal_bind(),
            ldap_listen: None,
            admin_sock: None,
            tls_dir: None,
            enable_ui: false,
            threads: default_kanidm_threads(),
            service_token_file: None,
        }
    }
}

fn default_kanidm_internal_bind() -> SocketAddr {
    "127.0.0.1:18443".parse().expect("valid loopback bind")
}

fn default_kanidm_threads() -> usize {
    4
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
    #[serde(default, alias = "hs512_secret_file")]
    pub hs512_secret_file: Option<PathBuf>,
    #[serde(default, alias = "mldsa65_secret_file")]
    pub mldsa65_secret_file: Option<PathBuf>,
    #[serde(default, alias = "mldsa65_pubkey_file")]
    pub mldsa65_pubkey_file: Option<PathBuf>,
    #[serde(default, alias = "hs256_secret_file")]
    pub hs256_secret_file: Option<PathBuf>,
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

fn default_token_ttl() -> Duration {
    Duration::from_secs(3600)
}

fn default_max_token_ttl() -> Duration {
    Duration::from_secs(30 * 86400)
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

fn default_admin_group() -> String {
    "servworks_admins".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ForwardAuthConfig {
    #[serde(default, alias = "proxy_secret_file")]
    pub proxy_secret_file: Option<PathBuf>,
    #[serde(default = "default_forward_login_url", alias = "login_url")]
    pub login_url: String,
    #[serde(default = "default_admin_group", alias = "admin_group")]
    pub admin_group: String,
}

impl Default for ForwardAuthConfig {
    fn default() -> Self {
        Self {
            proxy_secret_file: None,
            login_url: default_forward_login_url(),
            admin_group: default_admin_group(),
        }
    }
}

fn default_forward_login_url() -> String {
    "/ui/login".into()
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RevocationConfig {
    #[serde(default)]
    pub webhooks: Vec<RevocationWebhookConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RevocationWebhookConfig {
    pub url: String,
    #[serde(default, alias = "bearer_token_file")]
    pub bearer_token_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct StaticPolicyConfig {
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub admin: bool,
    #[serde(default)]
    pub audiences: Vec<String>,
    #[serde(default)]
    pub claims: ServworksClaims,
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

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading config file {}", path.display()))?;
        let cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("parsing TOML config {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.database.url.trim().is_empty(),
            "[database] url must not be empty"
        );
        let parsed_origin = url::Url::parse(&self.origin)
            .with_context(|| format!("invalid origin URL {:?}", self.origin))?;
        ensure!(
            matches!(parsed_origin.scheme(), "http" | "https"),
            "origin must use http or https scheme"
        );
        ensure!(!self.domain.trim().is_empty(), "domain must not be empty");

        if let Some(ref proxy) = self.auth.proxy {
            let has_anchor = !proxy.trusted_proxies.is_empty()
                || proxy.trusted_unix_socket
                || proxy.proxy_secret_file.is_some();
            ensure!(
                has_anchor,
                "[auth.proxy] requires at least one trust anchor (trusted-proxies, trusted-unix-socket = true, or proxy-secret-file)"
            );
            for entry in &proxy.trusted_proxies {
                parse_ip_or_cidr(entry)?;
            }
        }
        if let Some(ref token) = self.auth.token {
            ensure!(
                token.default_ttl <= token.max_ttl,
                "[auth.token] default-ttl must be <= max-ttl"
            );
            ensure!(
                token.hs512_secret_file.is_some()
                    || token.mldsa65_secret_file.is_some()
                    || token.mldsa65_pubkey_file.is_some()
                    || token.hs256_secret_file.is_some(),
                "[auth.token] requires at least one key file"
            );
        }
        if let Some(ref tls) = self.tls {
            ensure!(
                tls.cert_file.exists(),
                "[tls] cert-file does not exist: {}",
                tls.cert_file.display()
            );
            ensure!(
                tls.key_file.exists(),
                "[tls] key-file does not exist: {}",
                tls.key_file.display()
            );
        }
        if self.kanidm.enabled {
            ensure!(
                self.kanidm.internal_bind.ip().is_loopback(),
                "[kanidm] internal-bind must be a loopback address"
            );
        }
        Ok(())
    }

    pub fn load_token_verifier(&self) -> Result<Option<TokenVerifier>> {
        let Some(ref cfg) = self.auth.token else {
            return Ok(None);
        };
        let hs512 = cfg
            .hs512_secret_file
            .as_deref()
            .map(|p| load_hmac_key_file(p, 64))
            .transpose()?;
        let mldsa65_sk = cfg
            .mldsa65_secret_file
            .as_deref()
            .map(load_mldsa65_secret_file)
            .transpose()?;
        let mldsa65_pk = cfg
            .mldsa65_pubkey_file
            .as_deref()
            .map(load_mldsa65_pubkey_file)
            .transpose()?;
        let hs256 = cfg
            .hs256_secret_file
            .as_deref()
            .map(|p| load_hmac_key_file(p, 32))
            .transpose()?;
        let verifier = TokenVerifier::from_materials(
            hs512,
            mldsa65_sk,
            mldsa65_pk,
            hs256,
            cfg.issuer.clone(),
            cfg.audience.clone(),
        )?;
        Ok(Some(verifier))
    }

    pub fn load_proxy_auth(&self) -> Result<Option<LoadedProxyAuth>> {
        let Some(ref cfg) = self.auth.proxy else {
            return Ok(None);
        };
        let mut trusted_nets = Vec::with_capacity(cfg.trusted_proxies.len());
        for entry in &cfg.trusted_proxies {
            trusted_nets.push(parse_ip_or_cidr(entry)?);
        }
        let proxy_secret = match cfg.proxy_secret_file.as_deref() {
            Some(path) => {
                let s = std::fs::read_to_string(path)
                    .with_context(|| format!("reading proxy-secret-file {}", path.display()))?;
                let trimmed = s.trim().to_owned();
                ensure!(!trimmed.is_empty(), "proxy-secret-file must not be empty");
                Some(Zeroizing::new(trimmed))
            }
            None => None,
        };
        Ok(Some(LoadedProxyAuth {
            trusted_nets,
            trusted_unix_socket: cfg.trusted_unix_socket,
            proxy_secret,
            header: cfg.header.clone(),
            groups_header: cfg.groups_header.clone(),
            admin_group: cfg.admin_group.clone(),
        }))
    }

    pub fn load_forward_auth_secret(&self) -> Result<Option<Zeroizing<String>>> {
        let Some(ref path) = self.forward_auth.proxy_secret_file else {
            return Ok(None);
        };
        let s = std::fs::read_to_string(path)
            .with_context(|| format!("reading forward-auth secret {}", path.display()))?;
        let trimmed = s.trim().to_owned();
        ensure!(
            !trimmed.is_empty(),
            "forward-auth proxy-secret-file must not be empty"
        );
        Ok(Some(Zeroizing::new(trimmed)))
    }
}

pub fn parse_ip_or_cidr(raw: &str) -> Result<IpNet> {
    if let Ok(net) = raw.parse::<IpNet>() {
        return Ok(net);
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(IpNet::from(ip));
    }
    bail!("invalid IP or CIDR {raw:?} in trusted-proxies")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_without_trust_anchor_is_rejected() {
        let raw = r#"
[database]
url = "sqlite:///tmp/gate.db"

[auth.proxy]
header = "X-Forwarded-Preferred-Username"
"#;
        let cfg: Config = toml::from_str(raw).unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn snake_and_kebab_case_aliases_parse() {
        let raw = r#"
listen = "127.0.0.1:8443"
origin = "https://auth.servworks.dev"
domain = "auth.servworks.dev"

[database]
url = "sqlite:///tmp/gate.db"

[auth.token]
mldsa65_secret_file = "/tmp/mldsa65.key"
require_registered_jti = false

[auth.proxy]
trusted_proxies = ["127.0.0.1", "::1"]
groups_header = "X-Forwarded-Groups"
admin_group = "servworks_admins"

[forward_auth]
login_url = "/ui/login"
"#;
        let cfg: Config = toml::from_str(raw).unwrap();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.auth.proxy.unwrap().trusted_proxies.len(), 2);
    }
}
