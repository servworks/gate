use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub use crate::server::backup::S3BackupConfig;
pub use oath::config::{
    AuthConfig, LoadedProxyAuth, ProxyAuthConfig, TlsConfig, TokenAuthConfig, parse_ip_or_cidr,
};
use oath::{claims::ServworksClaims, config::default_admin_group, token::TokenVerifier};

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
    pub backup: BackupConfig,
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
pub struct DatabaseConfig {
    pub url: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct KanidmOnlineBackupConfig {
    #[serde(default)]
    pub path: Option<PathBuf>,
    #[serde(default = "default_backup_schedule")]
    pub schedule: String,
    #[serde(default = "default_backup_versions")]
    pub versions: usize,
    #[serde(default = "default_backup_enabled")]
    pub enabled: bool,
}

fn default_backup_schedule() -> String {
    "00 03 * * *".into()
}

fn default_backup_versions() -> usize {
    7
}

fn default_backup_enabled() -> bool {
    true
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
    #[serde(default, alias = "online_backup")]
    pub online_backup: Option<KanidmOnlineBackupConfig>,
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
            online_backup: None,
        }
    }
}

fn default_kanidm_internal_bind() -> SocketAddr {
    "127.0.0.1:18443".parse().expect("valid loopback bind")
}

fn default_kanidm_threads() -> usize {
    4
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
    #[serde(default, alias = "secret_file")]
    pub secret_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct BackupConfig {
    #[serde(default)]
    pub s3: Option<S3BackupConfig>,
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
            proxy.validate()?;
        }
        if let Some(ref token) = self.auth.token {
            token.validate()?;
        }
        if let Some(ref tls) = self.tls {
            tls.validate()?;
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
        self.auth
            .token
            .as_ref()
            .map(TokenAuthConfig::load_verifier)
            .transpose()
    }

    pub fn load_proxy_auth(&self) -> Result<Option<LoadedProxyAuth>> {
        self.auth
            .proxy
            .as_ref()
            .map(ProxyAuthConfig::load)
            .transpose()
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
