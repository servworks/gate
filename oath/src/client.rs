use std::{
    collections::BTreeMap,
    fs,
    io::{self, IsTerminal, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{Client, Method, Response, StatusCode, redirect};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tempfile::NamedTempFile;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::RwLock,
};
use url::Url;

use crate::{
    credentials::{
        CredentialHelperConfig, CredentialStore, get_cached_exchanged_token,
        legacy_config_sessions_path, put_cached_exchanged_token, state_dir,
    },
    token::unix_now,
};

#[derive(Debug, Clone)]
pub struct HttpApiError {
    pub status: StatusCode,
    pub code: Option<String>,
    pub message: String,
    pub body: String,
}

impl std::fmt::Display for HttpApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(ref c) = self.code {
            write!(f, "server returned {} ({c}): {}", self.status, self.message)
        } else {
            write!(f, "server returned {}: {}", self.status, self.message)
        }
    }
}

impl std::error::Error for HttpApiError {}

impl HttpApiError {
    pub fn from_response(status: StatusCode, body: String) -> Self {
        let mut code = None;
        let mut message = body.trim().to_owned();
        if let Ok(val) = serde_json::from_str::<Value>(&body) {
            if let Some(obj) = val.get("error").and_then(Value::as_object) {
                code = obj
                    .get("code")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                if let Some(m) = obj.get("message").and_then(Value::as_str) {
                    message = m.to_owned();
                }
            } else {
                code = val
                    .get("error")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                if let Some(m) = val.get("message").and_then(Value::as_str) {
                    message = m.to_owned();
                }
            }
        }
        Self {
            status,
            code,
            message,
            body,
        }
    }
}

const MAX_JSON_BODY: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct ClientApp {
    pub name: &'static str,
    pub env_prefix: &'static str,
}

impl ClientApp {
    pub const fn new(name: &'static str, env_prefix: &'static str) -> Self {
        Self { name, env_prefix }
    }

    pub fn env_config(&self) -> String {
        format!("{}_CONFIG", self.env_prefix)
    }

    pub fn env_url(&self) -> String {
        format!("{}_URL", self.env_prefix)
    }

    pub fn env_token(&self) -> String {
        format!("{}_TOKEN", self.env_prefix)
    }

    pub fn env_server(&self) -> String {
        format!("{}_SERVER", self.env_prefix)
    }

    pub fn default_config_path(&self) -> Result<PathBuf> {
        if let Some(env_path) = std::env::var_os(self.env_config())
            && !env_path.is_empty()
        {
            return Ok(PathBuf::from(env_path));
        }
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            return Ok(PathBuf::from(xdg).join(format!("{}/config.toml", self.name)));
        }
        let home = std::env::var_os("HOME").ok_or_else(|| anyhow!("HOME is not set"))?;
        Ok(PathBuf::from(home).join(format!(".config/{}/config.toml", self.name)))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClientConfig {
    #[serde(default, alias = "default-server")]
    pub default_server: Option<String>,
    #[serde(
        default,
        alias = "credential-helper",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential_helper: Option<CredentialHelperConfig>,
    #[serde(default)]
    pub servers: BTreeMap<String, ServerProfile>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceDirectory {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default)]
    pub services: BTreeMap<String, String>,
}

impl ServiceDirectory {
    pub fn default_path() -> Result<PathBuf> {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            return Ok(PathBuf::from(xdg).join("servworks/services.toml"));
        }
        let home = std::env::var_os("HOME").ok_or_else(|| anyhow!("HOME is not set"))?;
        Ok(PathBuf::from(home).join(".config/servworks/services.toml"))
    }

    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading service directory {}", path.display()))?;
        toml::from_str(&raw).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn load_default() -> Result<Self> {
        Self::load(&Self::default_path()?)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        save_toml_atomic_0600(path, self)
    }

    pub fn save_default(&self) -> Result<()> {
        self.save(&Self::default_path()?)
    }

    pub fn url_for(&self, service: &str) -> Option<&str> {
        self.services.get(service).map(String::as_str)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerProfile {
    pub url: Url,
    #[serde(default, skip_serializing)]
    pub token: Option<String>,
    #[serde(default, alias = "token-file", skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(
        default,
        alias = "credential-helper",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential_helper: Option<CredentialHelperConfig>,
    #[serde(
        default,
        alias = "credential-key",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential_key: Option<String>,
    #[serde(default, alias = "insecure-http", skip_serializing_if = "is_false")]
    pub insecure_http: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl ServerProfile {
    pub fn new(url: Url, token: Option<String>, insecure_http: bool) -> Result<Self> {
        validate_server_url(&url, insecure_http)?;
        Ok(Self {
            url,
            token,
            token_file: None,
            issuer: None,
            credential_helper: None,
            credential_key: None,
            insecure_http,
        })
    }

    pub fn resolved_token(&self) -> Result<Option<String>> {
        self.resolved_token_for(None, None)
    }

    pub fn resolved_token_for(
        &self,
        app: Option<ClientApp>,
        profile_name: Option<&str>,
    ) -> Result<Option<String>> {
        if let Some(ref tok) = self.token {
            let t = tok.trim();
            if !t.is_empty() {
                return Ok(Some(t.to_owned()));
            }
        }
        if let Some(ref path) = self.token_file {
            let raw = fs::read_to_string(path)
                .with_context(|| format!("reading token_file {}", path.display()))?;
            let t = raw.trim();
            if !t.is_empty() {
                return Ok(Some(t.to_owned()));
            }
        }
        let store = CredentialStore::new(self.credential_helper.as_ref());
        if let (Some(app), Some(name)) = (app, profile_name)
            && let Ok(Some(tok)) =
                store.get_profile_token(app.name, name, self.credential_key.as_deref())
        {
            return Ok(Some(tok));
        }
        if let Some(ref issuer) = self.issuer {
            if let Ok(Some(rec)) = store.get_issuer_session(issuer) {
                return Ok(Some(rec.token));
            }
            if let Ok(Some(sess)) = OathSessionStore::load_default().map(|s| s.get_valid(issuer)) {
                return Ok(Some(sess.token));
            }
        }
        Ok(None)
    }

    pub async fn resolved_token_async(
        &self,
        app: ClientApp,
        profile_name: &str,
        audience: &str,
    ) -> Result<Option<String>> {
        if let Some(ref tok) = self.token {
            let t = tok.trim();
            if !t.is_empty() {
                return Ok(Some(t.to_owned()));
            }
        }
        if let Some(ref path) = self.token_file {
            let raw = fs::read_to_string(path)
                .with_context(|| format!("reading token_file {}", path.display()))?;
            let t = raw.trim();
            if !t.is_empty() {
                return Ok(Some(t.to_owned()));
            }
        }
        let store = CredentialStore::new(self.credential_helper.as_ref());
        if let Ok(Some(tok)) =
            store.get_profile_token(app.name, profile_name, self.credential_key.as_deref())
        {
            return Ok(Some(tok));
        }
        let issuer = self
            .issuer
            .clone()
            .or_else(|| ServiceDirectory::load_default().ok().and_then(|d| d.issuer));
        if let Some(ref iss) = issuer {
            let gate_tok = store
                .get_issuer_session(iss)
                .ok()
                .flatten()
                .map(|r| r.token)
                .or_else(|| {
                    OathSessionStore::load_default()
                        .ok()
                        .and_then(|s| s.get_valid(iss))
                        .map(|s| s.token)
                });
            if let Some(subject_token) = gate_tok {
                if audience == "gate"
                    || iss.trim_end_matches('/') == self.url.as_str().trim_end_matches('/')
                {
                    return Ok(Some(subject_token));
                }
                if let Ok(Some(cached)) = get_cached_exchanged_token(iss, audience, &subject_token)
                {
                    return Ok(Some(cached));
                }
                let exchange_url =
                    format!("{}/api/v1/auth/token-exchange", iss.trim_end_matches('/'));
                let parsed_exchange = Url::parse(&exchange_url)
                    .with_context(|| format!("invalid issuer exchange URL {exchange_url:?}"))?;
                validate_server_url(&parsed_exchange, self.insecure_http)?;
                let exchanger = TokenExchanger::new(
                    exchange_url,
                    subject_token.clone(),
                    audience.to_owned(),
                    Some(900),
                )?;
                let exchanged = exchanger.get_token().await.with_context(|| {
                    format!("exchanging Gate SSO token for audience {audience:?}")
                })?;
                if let (Some(exp), _) = decode_jwt_exp_sub(&exchanged) {
                    let _ =
                        put_cached_exchanged_token(iss, audience, &subject_token, &exchanged, exp);
                }
                return Ok(Some(exchanged));
            }
        }
        Ok(None)
    }
}

/// Issuer-keyed CLI SSO session stored at `$XDG_STATE_HOME/oath/sessions.toml` (mode 0600).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedIssuerSession {
    pub token: String,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OathSessionStore {
    #[serde(default)]
    pub issuers: BTreeMap<String, CachedIssuerSession>,
}

impl OathSessionStore {
    pub fn default_path() -> Result<PathBuf> {
        Ok(state_dir()?.join("sessions.toml"))
    }

    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading oath session store {}", path.display()))?;
        toml::from_str(&raw).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn load_default() -> Result<Self> {
        let p = Self::default_path()?;
        if p.exists() {
            return Self::load(&p);
        }
        if let Ok(legacy) = legacy_config_sessions_path()
            && legacy.exists()
        {
            return Self::load(&legacy);
        }
        Ok(Self::default())
    }

    pub fn get_valid(&self, issuer: &str) -> Option<CachedIssuerSession> {
        let key = issuer.trim_end_matches('/');
        let entry = self
            .issuers
            .get(issuer)
            .or_else(|| self.issuers.get(key))
            .or_else(|| self.issuers.get(&format!("{key}/")))?;
        if unix_now().saturating_add(10) < entry.expires_at {
            Some(entry.clone())
        } else {
            None
        }
    }

    pub fn save_session(
        path: &Path,
        issuer: &str,
        token: String,
        expires_at: u64,
        subject: Option<String>,
    ) -> Result<()> {
        let mut store = Self::load(path).unwrap_or_default();
        store.issuers.insert(
            issuer.to_owned(),
            CachedIssuerSession {
                token,
                expires_at,
                subject,
            },
        );
        save_secret_toml_atomic_0600(path, &store)
    }

    pub fn remove_session(path: &Path, issuer: &str) -> Result<bool> {
        if !path.exists() {
            return Ok(false);
        }
        let mut store = Self::load(path)?;
        let key = issuer.trim_end_matches('/');
        let removed = store.issuers.remove(issuer).is_some()
            | store.issuers.remove(key).is_some()
            | store.issuers.remove(&format!("{key}/")).is_some();
        if removed {
            save_secret_toml_atomic_0600(path, &store)?;
        }
        Ok(removed)
    }

    pub fn remove_default(issuer: &str) -> Result<bool> {
        let a = Self::remove_session(&Self::default_path()?, issuer)?;
        let b = legacy_config_sessions_path()
            .ok()
            .and_then(|p| Self::remove_session(&p, issuer).ok())
            .unwrap_or(false);
        Ok(a || b)
    }

    /// Saves a JWT into `$XDG_STATE_HOME/oath/sessions.toml`, extracting `exp`/`sub` automatically.
    pub fn save_default_jwt(issuer_url: &str, token: &str) -> Result<()> {
        let path = Self::default_path()?;
        let (exp, sub) = decode_jwt_exp_sub(token);
        let exp = exp.unwrap_or_else(|| unix_now().saturating_add(86_400));
        Self::save_session(
            &path,
            issuer_url.trim_end_matches('/'),
            token.to_owned(),
            exp,
            sub,
        )
    }
}

pub(crate) fn decode_jwt_exp_sub(token: &str) -> (Option<u64>, Option<String>) {
    let Some(payload_b64) = token.split('.').nth(1) else {
        return (None, None);
    };
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(payload_b64) else {
        return (None, None);
    };
    let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
        return (None, None);
    };
    let exp = val.get("exp").and_then(Value::as_u64);
    let sub = val
        .get("sub")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    (exp, sub)
}

pub(crate) fn decode_jwt_jti(token: &str) -> Option<String> {
    let payload_b64 = token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let val = serde_json::from_slice::<Value>(&bytes).ok()?;
    val.get("jti")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// RFC 8693 token-exchange client with in-memory TTL caching (refreshes at 80% TTL).
pub struct TokenExchanger {
    exchange_url: String,
    subject_token: String,
    audience: String,
    scope: Option<String>,
    claims: Option<crate::claims::ServworksClaims>,
    ttl_seconds: Option<u64>,
    client: Client,
    cached: RwLock<Option<(String, u64)>>,
}

impl TokenExchanger {
    pub fn new(
        exchange_url: impl Into<String>,
        subject_token: impl Into<String>,
        audience: impl Into<String>,
        ttl_seconds: Option<u64>,
    ) -> Result<Self> {
        Ok(Self {
            exchange_url: exchange_url.into(),
            subject_token: subject_token.into(),
            audience: audience.into(),
            scope: None,
            claims: None,
            ttl_seconds,
            client: build_http_client(Duration::from_secs(15))?,
            cached: RwLock::new(None),
        })
    }

    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    pub fn with_claims(mut self, claims: crate::claims::ServworksClaims) -> Self {
        self.claims = Some(claims);
        self
    }

    pub async fn get_token(&self) -> Result<String> {
        let now = unix_now();
        if let Some((ref tok, refresh_at)) = *self.cached.read().await
            && now < refresh_at
        {
            return Ok(tok.clone());
        }
        let mut body = json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": self.subject_token,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "audience": self.audience,
        });
        if let Some(ttl) = self.ttl_seconds {
            body["ttl_seconds"] = json!(ttl);
        }
        if let Some(ref scope) = self.scope {
            body["scope"] = json!(scope);
        }
        if let Some(ref claims) = self.claims {
            body["claims"] = serde_json::to_value(claims)?;
        }
        let resp = self
            .client
            .post(&self.exchange_url)
            .json(&body)
            .send()
            .await?;
        let val: Value = parse_json_response(resp).await?;
        let token = val["access_token"]
            .as_str()
            .or_else(|| val["token"].as_str())
            .ok_or_else(|| anyhow!("token-exchange response missing access_token"))?
            .to_owned();
        let expires_at = val["expires_at"]
            .as_u64()
            .or_else(|| val["expires_in"].as_u64().map(|s| now.saturating_add(s)))
            .unwrap_or_else(|| now.saturating_add(300));
        let ttl = expires_at.saturating_sub(now);
        let refresh_at = now.saturating_add(ttl.saturating_mul(4) / 5);
        *self.cached.write().await = Some((token.clone(), refresh_at));
        Ok(token)
    }
}

pub(crate) fn save_secret_bytes_atomic_0600(path: &Path, body: &[u8]) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        if !parent.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .with_context(|| format!("creating secret dir {}", parent.display()))?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        } else if let Some(name) = parent.file_name().and_then(|n| n.to_str())
            && matches!(name, "oath" | "exchanged")
            && let Ok(meta) = fs::metadata(parent)
            && meta.is_dir()
            && meta.uid() == unsafe { libc::geteuid() }
        {
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                .with_context(|| format!("setting 0700 on secret dir {}", parent.display()))?;
        }
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating secret dir {}", parent.display()))?;
    }
    let mut tmp = NamedTempFile::new_in(parent)
        .with_context(|| format!("creating temp secret file in {}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(body)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)
        .map_err(|e| anyhow!("persisting {}: {}", path.display(), e.error))?;
    Ok(())
}

pub(crate) fn save_secret_toml_atomic_0600<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let body = toml::to_string_pretty(value).context("serializing secret TOML")?;
    save_secret_bytes_atomic_0600(path, body.as_bytes())
}

pub(crate) fn save_toml_atomic_0600<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let target = resolve_save_target(path)?;
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .with_context(|| format!("creating config dir {}", parent.display()))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating config dir {}", parent.display()))?;
    }

    let canonical_parent = fs::canonicalize(parent)
        .with_context(|| format!("canonicalizing parent dir {}", parent.display()))?;
    let final_target = match target.file_name() {
        Some(name) => canonical_parent.join(name),
        None => target,
    };

    let body = toml::to_string_pretty(value).context("serializing TOML")?;
    let mut tmp = NamedTempFile::new_in(&canonical_parent)
        .with_context(|| format!("creating temp file in {}", canonical_parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(body.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(&final_target)
        .map_err(|e| anyhow!("persisting {}: {}", final_target.display(), e.error))?;
    Ok(())
}

pub fn validate_server_url(url: &Url, insecure_http: bool) -> Result<()> {
    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            if insecure_http || is_loopback_host(url.host_str()) {
                Ok(())
            } else {
                bail!(
                    "refusing plain http:// URL {} for non-loopback host (pass --insecure-http to override)",
                    url
                )
            }
        }
        other => bail!("unsupported URL scheme {other:?} (expected https:// or http://)"),
    }
}

pub fn is_loopback_host(host: Option<&str>) -> bool {
    matches!(host, Some("localhost" | "127.0.0.1" | "::1" | "[::1]"))
}

fn resolve_save_target(path: &Path) -> Result<PathBuf> {
    let mut current = path.to_path_buf();
    for _ in 0..40 {
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let link_target = fs::read_link(&current)
                    .with_context(|| format!("reading symlink {}", current.display()))?;
                current = if link_target.is_absolute() {
                    link_target
                } else {
                    current
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or(Path::new("."))
                        .join(link_target)
                };
            }
            Ok(_) => return Ok(current),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(current),
            Err(err) => return Err(err.into()),
        }
    }
    bail!(
        "too many levels of symbolic links resolving {}",
        path.display()
    )
}

impl ClientConfig {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading client config {}", path.display()))?;
        let cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("parsing client config {}", path.display()))?;
        Ok(cfg)
    }

    pub fn migrate_inline_tokens(&self, app_name: &str) -> Result<Vec<String>> {
        let mut migrated = Vec::new();
        for (name, prof) in &self.servers {
            if let Some(ref tok) = prof.token {
                let trimmed = tok.trim();
                if !trimmed.is_empty() {
                    let helper = prof
                        .credential_helper
                        .as_ref()
                        .or(self.credential_helper.as_ref());
                    let store = CredentialStore::new(helper);
                    store.set_profile_token(
                        app_name,
                        name,
                        prof.credential_key.as_deref(),
                        trimmed,
                        Some(prof.url.as_str()),
                    )?;
                    migrated.push(name.clone());
                }
            }
        }
        Ok(migrated)
    }

    pub fn save_for(&self, app: ClientApp, path: &Path) -> Result<()> {
        self.migrate_inline_tokens(app.name)?;
        save_toml_atomic_0600(path, self)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if self.servers.values().any(|p| p.token.is_some()) {
            bail!(
                "ClientConfig::save refuses to migrate inline tokens without an explicit app; use ClientConfig::save_for(app, path) instead"
            );
        }
        save_toml_atomic_0600(path, self)
    }

    pub fn selected(&self, app: ClientApp, override_server: Option<&str>) -> Result<ServerProfile> {
        let (_, prof) = self.selected_with_overrides(app, override_server, None, None)?;
        Ok(prof)
    }

    pub fn selected_with_overrides(
        &self,
        app: ClientApp,
        override_server: Option<&str>,
        override_url: Option<&str>,
        override_token: Option<&str>,
    ) -> Result<(String, ServerProfile)> {
        let explicit_url = override_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                std::env::var(app.env_url())
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });
        let explicit_token = override_token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                std::env::var(app.env_token())
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });
        if let Some(url_str) = explicit_url {
            let url =
                Url::parse(&url_str).with_context(|| format!("parsing server URL {url_str:?}"))?;
            let insecure = is_loopback_host(url.host_str());
            validate_server_url(&url, insecure)?;
            let dir_issuer = ServiceDirectory::load_default().ok().and_then(|d| d.issuer);
            return Ok((
                "override".to_owned(),
                ServerProfile {
                    url,
                    token: explicit_token,
                    token_file: None,
                    issuer: dir_issuer,
                    credential_helper: self.credential_helper.clone(),
                    credential_key: None,
                    insecure_http: insecure,
                },
            ));
        }

        let env_server = std::env::var(app.env_server())
            .ok()
            .filter(|s| !s.trim().is_empty());
        if let Some(name) = override_server
            .or(env_server.as_deref())
            .or(self.default_server.as_deref())
        {
            let mut profile = self
                .servers
                .get(name)
                .cloned()
                .ok_or_else(|| anyhow!("server profile {name:?} not found in client config"))?;
            if profile.credential_helper.is_none() {
                profile.credential_helper = self.credential_helper.clone();
            }
            if let Some(tok) = explicit_token {
                profile.token = Some(tok);
            }
            validate_server_url(&profile.url, profile.insecure_http)?;
            return Ok((name.to_owned(), profile));
        }

        if let Ok(dir) = ServiceDirectory::load_default()
            && let Some(svc_url) = dir.url_for(app.name)
        {
            let url = Url::parse(svc_url)
                .with_context(|| format!("parsing service directory URL {svc_url:?}"))?;
            let insecure = is_loopback_host(url.host_str());
            validate_server_url(&url, insecure)?;
            return Ok((
                "default".to_owned(),
                ServerProfile {
                    url,
                    token: explicit_token,
                    token_file: None,
                    issuer: dir.issuer,
                    credential_helper: self.credential_helper.clone(),
                    credential_key: None,
                    insecure_http: insecure,
                },
            ));
        }

        bail!(
            "no server configured; run `{} auth login <name> <url>` or set {}",
            app.name,
            app.env_url()
        )
    }

    pub fn set_default(&mut self, name: &str) -> Result<()> {
        ensure!(
            self.servers.contains_key(name),
            "unknown server profile {name:?}"
        );
        self.default_server = Some(name.to_owned());
        Ok(())
    }

    pub fn remove_profile(&mut self, name: &str) -> bool {
        let removed = self.servers.remove(name).is_some();
        if self.default_server.as_deref() == Some(name) {
            self.default_server = self.servers.keys().next().cloned();
        }
        removed
    }
}

pub fn build_http_client(timeout: Duration) -> Result<Client> {
    Client::builder()
        .redirect(redirect::Policy::none())
        .timeout(timeout)
        .build()
        .context("building HTTP client")
}

#[derive(Clone)]
pub struct ApiClient {
    pub base_url: Url,
    pub token: Option<String>,
    pub http: Client,
}

impl ApiClient {
    pub fn from_profile(profile: &ServerProfile) -> Result<Self> {
        validate_server_url(&profile.url, profile.insecure_http)?;
        let http = build_http_client(Duration::from_secs(60))?;
        Ok(Self {
            base_url: profile.url.clone(),
            token: profile.resolved_token()?,
            http,
        })
    }

    pub fn from_token(base_url: Url, token: Option<String>) -> Result<Self> {
        let http = build_http_client(Duration::from_secs(60))?;
        Ok(Self {
            base_url,
            token,
            http,
        })
    }

    pub async fn from_profile_async(
        app: ClientApp,
        profile_name: &str,
        profile: &ServerProfile,
        audience: &str,
    ) -> Result<Self> {
        validate_server_url(&profile.url, profile.insecure_http)?;
        let http = build_http_client(Duration::from_secs(60))?;
        let token = profile
            .resolved_token_async(app, profile_name, audience)
            .await?;
        Ok(Self {
            base_url: profile.url.clone(),
            token,
            http,
        })
    }

    pub fn endpoint(&self, path: &str) -> Result<Url> {
        let base = self.base_url.as_str().trim_end_matches('/');
        let rel = path.trim_start_matches('/');
        Url::parse(&format!("{base}/{rel}")).context("building endpoint URL")
    }

    pub fn request(&self, method: Method, path: &str) -> Result<reqwest::RequestBuilder> {
        let url = self.endpoint(path)?;
        let mut req = self.http.request(method, url);
        if let Some(ref tok) = self.token {
            req = req.bearer_auth(tok);
        }
        Ok(req)
    }

    pub async fn request_json<B: Serialize + ?Sized>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<Value> {
        let url = self.endpoint(path)?;
        let mut req = self.http.request(method, url);
        if let Some(ref tok) = self.token {
            req = req.bearer_auth(tok);
        }
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send().await.context("sending HTTP request")?;
        parse_json_response(resp).await
    }

    pub async fn get_json(&self, path: &str) -> Result<Value> {
        self.request_json::<Value>(Method::GET, path, None).await
    }

    pub async fn post_json<B: Serialize + ?Sized>(&self, path: &str, body: &B) -> Result<Value> {
        self.request_json(Method::POST, path, Some(body)).await
    }

    pub async fn put_json<B: Serialize + ?Sized>(&self, path: &str, body: &B) -> Result<Value> {
        self.request_json(Method::PUT, path, Some(body)).await
    }

    pub async fn patch_json<B: Serialize + ?Sized>(&self, path: &str, body: &B) -> Result<Value> {
        self.request_json(Method::PATCH, path, Some(body)).await
    }

    pub async fn delete(&self, path: &str) -> Result<()> {
        let url = self.endpoint(path)?;
        let mut req = self.http.delete(url);
        if let Some(ref tok) = self.token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.context("sending DELETE request")?;
        if resp.status().is_success() {
            return Ok(());
        }
        let status = resp.status();
        let text = read_bounded(resp, 64 * 1024).await.unwrap_or_default();
        Err(HttpApiError::from_response(status, text).into())
    }
}

pub async fn parse_json_response(resp: Response) -> Result<Value> {
    let status = resp.status();
    let text = read_bounded(resp, MAX_JSON_BODY).await?;
    if status == StatusCode::NO_CONTENT || (status.is_success() && text.trim().is_empty()) {
        return Ok(Value::Null);
    }
    if !status.is_success() {
        return Err(HttpApiError::from_response(status, text).into());
    }
    serde_json::from_str(&text).with_context(|| format!("parsing JSON response: {text}"))
}

pub async fn read_bounded(mut resp: Response, limit: usize) -> Result<String> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > limit {
            bail!("response body exceeded {limit} bytes");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

pub fn print_json(val: &Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(val)?);
    Ok(())
}

pub fn resolve_direct_token(app: ClientApp, arg: Option<&str>) -> Result<Option<String>> {
    if let Some(raw) = arg {
        if raw == "-" {
            let mut buf = String::new();
            io::stdin().read_to_string(&mut buf)?;
            let trimmed = buf.trim().to_owned();
            if trimmed.is_empty() {
                bail!("no token read from stdin");
            }
            return Ok(Some(trimmed));
        }
        eprintln!("warning: passing tokens on the command line may expose them in shell history");
        return Ok(Some(raw.trim().to_owned()));
    }
    if let Ok(env_tok) = std::env::var(app.env_token()) {
        let t = env_tok.trim();
        if !t.is_empty() {
            return Ok(Some(t.to_owned()));
        }
    }
    if io::stdin().is_terminal() {
        let entered = read_hidden_line("Token (leave empty for anonymous): ")?;
        if !entered.is_empty() {
            return Ok(Some(entered));
        }
    }
    Ok(None)
}

pub fn read_hidden_line(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let fd = io::stdin().as_raw_fd();
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        let has_tty = unsafe { libc::tcgetattr(fd, &mut orig) } == 0;
        if has_tty {
            let mut no_echo = orig;
            no_echo.c_lflag &= !libc::ECHO;
            unsafe {
                libc::tcsetattr(fd, libc::TCSANOW, &no_echo);
            }
        }
        let mut line = String::new();
        let read_res = io::stdin().read_line(&mut line);
        if has_tty {
            unsafe {
                libc::tcsetattr(fd, libc::TCSANOW, &orig);
            }
            eprintln!();
        }
        read_res?;
        Ok(line.trim().to_owned())
    }
    #[cfg(not(unix))]
    {
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        Ok(line.trim().to_owned())
    }
}

pub async fn run_web_login(base_url: &Url) -> Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_addr: SocketAddr = listener.local_addr()?;
    let mut state_bytes = [0u8; 24];
    rand::fill(&mut state_bytes);
    let state = URL_SAFE_NO_PAD.encode(state_bytes);
    let callback = format!("http://{local_addr}/callback");

    let mut login_url = Url::parse(&format!(
        "{}/api/v1/auth/cli-login",
        base_url.as_str().trim_end_matches('/')
    ))?;
    login_url
        .query_pairs_mut()
        .append_pair("callback", &callback)
        .append_pair("state", &state);

    eprintln!("Open this URL in your browser to authenticate:\n  {login_url}");
    let _ = Command::new("xdg-open").arg(login_url.as_str()).spawn();

    let (code, returned_state) = tokio::time::timeout(Duration::from_secs(300), async {
        loop {
            let (mut stream, _) = listener.accept().await?;
            let mut buf = vec![0u8; 4096];
            let n = match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await
            {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => continue,
                Ok(Ok(n)) => n,
            };
            let req_line = String::from_utf8_lossy(&buf[..n]);
            let Some(target) = req_line
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
            else {
                let _ = stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    .await;
                continue;
            };
            let Ok(parsed) = Url::parse(&format!("http://127.0.0.1{target}")) else {
                let _ = stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    .await;
                continue;
            };
            if parsed.path() != "/callback" {
                let _ = stream
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nNot Found\n")
                    .await;
                continue;
            }
            let mut code = None;
            let mut returned_state = None;
            for (k, v) in parsed.query_pairs() {
                if k == "code" {
                    code = Some(v.into_owned());
                } else if k == "state" {
                    returned_state = Some(v.into_owned());
                }
            }
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nAuthenticated. You may close this tab.\n")
                .await;
            break Ok::<_, anyhow::Error>((code, returned_state));
        }
    })
    .await
    .map_err(|_| anyhow!("timed out waiting for browser login callback"))??;

    let code = code.ok_or_else(|| anyhow!("missing code in callback"))?;
    let state_ok = returned_state.as_deref().is_some_and(|s| {
        s.len() == state.len() && bool::from(s.as_bytes().ct_eq(state.as_bytes()))
    });
    if !state_ok {
        bail!("state mismatch in browser callback");
    }

    let client = build_http_client(Duration::from_secs(30))?;
    let resp = client
        .post(format!(
            "{}/api/v1/auth/cli-exchange",
            base_url.as_str().trim_end_matches('/')
        ))
        .json(&json!({ "code": code, "state": state }))
        .send()
        .await?;
    let val: Value = parse_json_response(resp).await?;
    val["token"]
        .as_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| anyhow!("missing token in cli-exchange response"))
}

pub async fn run_ssh_login(
    base_url: &Url,
    default_namespace: &str,
    identity: Option<&Path>,
) -> Result<String> {
    let tmp = tempfile::tempdir()?;
    let (sign_key_path, public_key, use_agent) =
        resolve_ssh_signing_identity(identity, tmp.path())?;

    let client = build_http_client(Duration::from_secs(30))?;
    let ch_resp = client
        .post(format!(
            "{}/api/v1/auth/ssh/challenge",
            base_url.as_str().trim_end_matches('/')
        ))
        .json(&json!({}))
        .send()
        .await?;
    let ch_val: Value = parse_json_response(ch_resp).await?;
    let challenge_id = ch_val["challenge_id"]
        .as_str()
        .ok_or_else(|| anyhow!("missing challenge_id"))?;
    let challenge = ch_val["challenge"]
        .as_str()
        .ok_or_else(|| anyhow!("missing challenge"))?;
    let namespace = match ch_val["namespace"].as_str() {
        Some(ns) if ns != default_namespace => {
            bail!(
                "server returned unexpected SSH signing namespace {ns:?} (expected {default_namespace:?})"
            );
        }
        Some(ns) => ns,
        None => default_namespace,
    };

    let msg_path = tmp.path().join("challenge.txt");
    fs::write(&msg_path, challenge.as_bytes())?;
    let mut cmd = Command::new("ssh-keygen");
    cmd.args(["-Y", "sign"]);
    if use_agent {
        cmd.arg("-U");
    }
    cmd.arg("-f")
        .arg(&sign_key_path)
        .args(["-n", namespace])
        .arg(&msg_path);
    let status = cmd.status().context("running ssh-keygen -Y sign")?;
    if !status.success() {
        bail!("ssh-keygen -Y sign failed");
    }
    let sig_pem = fs::read_to_string(tmp.path().join("challenge.txt.sig"))?;

    let verify_resp = client
        .post(format!(
            "{}/api/v1/auth/ssh/verify",
            base_url.as_str().trim_end_matches('/')
        ))
        .json(&json!({
            "challenge_id": challenge_id,
            "public_key": public_key,
            "signature": sig_pem,
        }))
        .send()
        .await?;
    let ver_val: Value = parse_json_response(verify_resp).await?;
    ver_val["token"]
        .as_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| anyhow!("missing token in ssh/verify response"))
}

/// Resolves signing identity path, public key line, and whether to sign via `SSH_AUTH_SOCK` (`-U`).
pub(crate) fn resolve_ssh_signing_identity(
    identity: Option<&Path>,
    tmp_dir: &Path,
) -> Result<(PathBuf, String, bool)> {
    let agent_keys = read_ssh_agent_pubkeys();

    if let Some(p) = identity {
        let is_pub_file = p.extension().is_some_and(|e| e == "pub");
        if is_pub_file {
            let public_key = fs::read_to_string(p)
                .with_context(|| format!("reading SSH public key {}", p.display()))?
                .trim()
                .to_owned();
            return Ok((p.to_path_buf(), public_key, true));
        }
        let pub_path = PathBuf::from(format!("{}.pub", p.display()));
        let public_key = fs::read_to_string(&pub_path)
            .with_context(|| format!("reading SSH public key {}", pub_path.display()))?
            .trim()
            .to_owned();
        if agent_has_pubkey(&agent_keys, &public_key) {
            return Ok((pub_path, public_key, true));
        }
        return Ok((p.to_path_buf(), public_key, false));
    }

    if let Some(first_agent_pub) = agent_keys.first() {
        let tmp_pub = tmp_dir.join("agent_identity.pub");
        fs::write(&tmp_pub, format!("{first_agent_pub}\n"))?;
        return Ok((tmp_pub, first_agent_pub.clone(), true));
    }

    let key_path = default_ssh_key_path()?;
    let pub_path = PathBuf::from(format!("{}.pub", key_path.display()));
    let public_key = fs::read_to_string(&pub_path)
        .with_context(|| format!("reading SSH public key {}", pub_path.display()))?
        .trim()
        .to_owned();
    Ok((key_path, public_key, false))
}

fn read_ssh_agent_pubkeys() -> Vec<String> {
    let has_sock = std::env::var_os("SSH_AUTH_SOCK").is_some_and(|v| !v.is_empty());
    if !has_sock {
        return Vec::new();
    }
    let Ok(out) = Command::new("ssh-add").arg("-L").output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("The agent has no identities"))
        .map(ToOwned::to_owned)
        .collect()
}

fn agent_has_pubkey(agent_keys: &[String], pubkey_line: &str) -> bool {
    let mut parts = pubkey_line.split_whitespace();
    let Some(alg) = parts.next() else {
        return false;
    };
    let Some(blob) = parts.next() else {
        return false;
    };
    agent_keys.iter().any(|line| {
        let mut ap = line.split_whitespace();
        ap.next() == Some(alg) && ap.next() == Some(blob)
    })
}

/// Optional RFC 8628 device-authorization login flow for headless hosts.
pub async fn run_device_login(
    device_authorization_url: &Url,
    token_url: &Url,
    client_id: &str,
    scope: Option<&str>,
) -> Result<String> {
    let client = build_http_client(Duration::from_secs(30))?;
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("client_id", client_id);
    if let Some(s) = scope {
        ser.append_pair("scope", s);
    }
    let start_body = ser.finish();
    let start_resp = client
        .post(device_authorization_url.clone())
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(start_body)
        .send()
        .await?;
    let start: Value = parse_json_response(start_resp).await?;
    let device_code = start["device_code"]
        .as_str()
        .ok_or_else(|| anyhow!("device authorization response missing device_code"))?
        .to_owned();
    let user_code = start["user_code"].as_str().unwrap_or("");
    let verify_uri = start["verification_uri_complete"]
        .as_str()
        .or_else(|| start["verification_uri"].as_str())
        .unwrap_or("");
    let interval_secs = start["interval"].as_u64().unwrap_or(5).max(1);
    let expires_in = start["expires_in"].as_u64().unwrap_or(300).clamp(30, 1800);
    eprintln!("Open {verify_uri} and enter code: {user_code}");

    let deadline = unix_now().saturating_add(expires_in);
    let mut poll_secs = interval_secs;
    while unix_now() < deadline {
        tokio::time::sleep(Duration::from_secs(poll_secs)).await;
        let poll_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
            .append_pair("device_code", device_code.as_str())
            .append_pair("client_id", client_id)
            .finish();
        let resp = client
            .post(token_url.clone())
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(poll_body)
            .send()
            .await?;
        let status = resp.status();
        let val: Value = resp.json().await.unwrap_or(Value::Null);
        if status.is_success()
            && let Some(tok) = val["access_token"]
                .as_str()
                .or_else(|| val["token"].as_str())
        {
            return Ok(tok.to_owned());
        }
        match val["error"].as_str().unwrap_or("") {
            "authorization_pending" => continue,
            "slow_down" => {
                poll_secs = poll_secs.saturating_add(5);
                continue;
            }
            "expired_token" => bail!("device authorization expired"),
            "access_denied" => bail!("device authorization denied"),
            other => bail!("device token polling failed (HTTP {status}, error={other:?})"),
        }
    }
    bail!("timed out waiting for device authorization")
}

pub fn default_ssh_key_path() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").ok_or_else(|| anyhow!("HOME is not set"))?;
    let ssh_dir = PathBuf::from(home).join(".ssh");
    for name in ["id_ed25519", "id_ecdsa", "id_rsa"] {
        let p = ssh_dir.join(name);
        if p.exists() {
            return Ok(p);
        }
    }
    bail!("no default SSH key found in ~/.ssh; pass --identity <path>")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_rejects_remote_http_unless_insecure() {
        let remote = Url::parse("http://auth.example.com").unwrap();
        assert!(validate_server_url(&remote, false).is_err());
        assert!(validate_server_url(&remote, true).is_ok());

        let local = Url::parse("http://127.0.0.1:8443").unwrap();
        assert!(validate_server_url(&local, false).is_ok());

        let tls = Url::parse("https://auth.example.com").unwrap();
        assert!(validate_server_url(&tls, false).is_ok());
    }

    #[test]
    fn config_roundtrip_atomic_0600_and_symlink() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let _g = crate::credentials::tests::ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        unsafe {
            std::env::set_var("XDG_STATE_HOME", &state_dir);
        }
        let app_dir = dir.path().join("gate");
        fs::create_dir_all(&app_dir).unwrap();
        let target = app_dir.join("real.toml");
        let link = app_dir.join("config.toml");
        symlink(&target, &link).unwrap();

        let mut cfg = ClientConfig::default();
        cfg.servers.insert(
            "local".into(),
            ServerProfile::new(
                Url::parse("http://127.0.0.1:8443").unwrap(),
                Some("tok123".into()),
                false,
            )
            .unwrap(),
        );
        cfg.default_server = Some("local".into());
        assert!(
            cfg.save(&link).is_err(),
            "ClientConfig::save must refuse inline tokens without an explicit ClientApp"
        );
        cfg.save_for(ClientApp::new("gate", "GATE"), &link).unwrap();

        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let reloaded = ClientConfig::load(&link).unwrap();
        assert_eq!(reloaded.default_server.as_deref(), Some("local"));
        assert!(
            reloaded.servers["local"].token.is_none(),
            "inline tokens must never be serialized to config.toml"
        );
        reloaded.save(&link).unwrap();
        let raw = fs::read_to_string(&target).unwrap();
        assert!(!raw.contains("tok123"));

        let store = CredentialStore::new(None);
        assert_eq!(
            store
                .get_profile_token("gate", "local", None)
                .unwrap()
                .as_deref(),
            Some("tok123"),
            "legacy inline token must be migrated to CredentialStore before save"
        );
    }

    #[test]
    fn client_config_accepts_kebab_case_and_shorthand_helper() {
        let raw = r#"
default-server = "prod"
credential-helper = "oslo"

[servers.prod]
url = "https://gate.example"
token-file = "/tmp/tok"
credential-key = "my.key"
insecure-http = true
"#;
        let cfg: ClientConfig = toml::from_str(raw).unwrap();
        assert_eq!(cfg.default_server.as_deref(), Some("prod"));
        assert_eq!(
            cfg.credential_helper,
            Some(CredentialHelperConfig::Oslo { store: None })
        );
        let p = &cfg.servers["prod"];
        assert_eq!(p.token_file.as_deref(), Some(Path::new("/tmp/tok")));
        assert_eq!(p.credential_key.as_deref(), Some("my.key"));
        assert!(p.insecure_http);
    }

    #[test]
    fn secret_save_rejects_symlinks_and_enforces_0700_dir() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            let dir = tempfile::tempdir().unwrap();

            // Owned "oath" dir gets tightened to 0700.
            let oath_dir = dir.path().join("oath");
            fs::create_dir(&oath_dir).unwrap();
            fs::set_permissions(&oath_dir, fs::Permissions::from_mode(0o755)).unwrap();
            let target = oath_dir.join("tokens.toml");
            save_secret_bytes_atomic_0600(&target, b"hello = 1\n").unwrap();
            assert_eq!(
                fs::metadata(&oath_dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                0o600
            );

            // Symlink at the final secret path is rejected.
            let link = oath_dir.join("link.toml");
            symlink(&target, &link).unwrap();
            assert!(save_secret_bytes_atomic_0600(&link, b"nope").is_err());

            // Pre-existing non-oath dir (e.g. /tmp or shared dir) must NOT be chmodded to 0700.
            let shared = dir.path().join("tmp");
            fs::create_dir(&shared).unwrap();
            fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();
            let shared_file = shared.join("secret.toml");
            save_secret_bytes_atomic_0600(&shared_file, b"ok = true\n").unwrap();
            assert_eq!(
                fs::metadata(&shared).unwrap().permissions().mode() & 0o777,
                0o755
            );
            assert_eq!(
                fs::metadata(&shared_file).unwrap().permissions().mode() & 0o777,
                0o600
            );

            // Symlinked XDG state ancestor (e.g. NixOS impermanence) must succeed.
            let real_state = dir.path().join("persist_state");
            fs::create_dir(&real_state).unwrap();
            let linked_state = dir.path().join("xdg_state");
            symlink(&real_state, &linked_state).unwrap();
            let symlinked_oath_target = linked_state.join("oath").join("sessions.toml");
            save_secret_bytes_atomic_0600(&symlinked_oath_target, b"s = 1\n").unwrap();
            assert_eq!(
                fs::read_to_string(&symlinked_oath_target).unwrap(),
                "s = 1\n"
            );
            assert_eq!(
                fs::metadata(&symlinked_oath_target)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn pubkey_identity_selects_agent_signing_mode() {
        let dir = tempfile::tempdir().unwrap();
        let pub_path = dir.path().join("id_ed25519_sk.pub");
        fs::write(&pub_path, "sk-ssh-ed25519@openssh.com AAAATEST user@host\n").unwrap();
        let (sign_path, pubkey, use_agent) =
            resolve_ssh_signing_identity(Some(&pub_path), dir.path()).unwrap();
        assert_eq!(sign_path, pub_path);
        assert_eq!(pubkey, "sk-ssh-ed25519@openssh.com AAAATEST user@host");
        assert!(use_agent);
    }
}
