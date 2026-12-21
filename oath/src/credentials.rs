//! Client credential storage rooted in `$XDG_STATE_HOME/oath/` and `$XDG_RUNTIME_DIR/oath/`.

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    client::{ClientApp, ClientConfig, decode_jwt_exp_sub, save_toml_atomic_0600},
    token::unix_now,
};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum CredentialHelperConfig {
    #[default]
    StateFile,
    Oslo {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        store: Option<String>,
    },
    Besa {
        #[serde(default)]
        level: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault: Option<PathBuf>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        socket: Option<PathBuf>,
    },
    Command {
        get: Vec<String>,
        set: Vec<String>,
        delete: Vec<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredTokenRecord {
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default)]
    pub updated_at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StateTokenFile {
    #[serde(default)]
    profiles: BTreeMap<String, StoredTokenRecord>,
    #[serde(default)]
    issuers: BTreeMap<String, StoredTokenRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExchangedCacheEntry {
    token: String,
    expires_at: u64,
    refresh_at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MigrationReport {
    pub migrated_profiles: Vec<String>,
    pub migrated_issuers: Vec<String>,
    pub config_rewritten: bool,
    pub legacy_sessions_removed: bool,
}

pub fn state_dir() -> Result<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME")
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join("oath"));
    }
    let home = std::env::var_os("HOME").ok_or_else(|| anyhow!("HOME is not set"))?;
    Ok(PathBuf::from(home).join(".local/state/oath"))
}

pub fn app_state_dir(app: &str) -> Result<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME")
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join(app));
    }
    let home = std::env::var_os("HOME").ok_or_else(|| anyhow!("HOME is not set"))?;
    Ok(PathBuf::from(home).join(format!(".local/state/{app}")))
}

pub fn state_tokens_path() -> Result<PathBuf> {
    Ok(state_dir()?.join("tokens.toml"))
}

pub fn runtime_exchanged_dir() -> Result<PathBuf> {
    if let Some(rt) = std::env::var_os("XDG_RUNTIME_DIR")
        && !rt.is_empty()
    {
        return Ok(PathBuf::from(rt).join("oath/exchanged"));
    }
    Ok(state_dir()?.join("runtime/exchanged"))
}

pub fn sanitize_secret_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
            out.push(c);
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_start_matches('.');
    let mut s = if trimmed.is_empty() {
        "default".to_owned()
    } else {
        trimmed.to_owned()
    };
    if s.len() > 180 {
        s.truncate(180);
    }
    s
}

pub fn profile_secret_key(app: &str, profile: &str) -> String {
    sanitize_secret_key(&format!("servworks.{app}.{profile}"))
}

pub fn issuer_secret_key(issuer: &str) -> String {
    let stripped = issuer
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');
    sanitize_secret_key(&format!("servworks.oath.{stripped}"))
}

#[derive(Debug, Clone, Default)]
pub struct CredentialStore {
    helper: CredentialHelperConfig,
}

impl CredentialStore {
    pub fn new(helper: Option<&CredentialHelperConfig>) -> Self {
        Self {
            helper: helper.cloned().unwrap_or_default(),
        }
    }

    pub fn helper_name(&self) -> &'static str {
        match self.helper {
            CredentialHelperConfig::StateFile => "state-file",
            CredentialHelperConfig::Oslo { .. } => "oslo",
            CredentialHelperConfig::Besa { .. } => "besa",
            CredentialHelperConfig::Command { .. } => "command",
        }
    }

    pub fn get_profile_token(
        &self,
        app: &str,
        profile: &str,
        key_override: Option<&str>,
    ) -> Result<Option<String>> {
        let key = key_override
            .map(sanitize_secret_key)
            .unwrap_or_else(|| profile_secret_key(app, profile));
        match &self.helper {
            CredentialHelperConfig::StateFile => {
                let st = load_state_file(&state_tokens_path()?)?;
                Ok(st.profiles.get(&key).map(|r| r.token.clone()))
            }
            _ => self.helper_get(&key),
        }
    }

    pub fn set_profile_token(
        &self,
        app: &str,
        profile: &str,
        key_override: Option<&str>,
        token: &str,
        url: Option<&str>,
    ) -> Result<()> {
        let key = key_override
            .map(sanitize_secret_key)
            .unwrap_or_else(|| profile_secret_key(app, profile));
        let (exp, sub) = decode_jwt_exp_sub(token);
        match &self.helper {
            CredentialHelperConfig::StateFile => {
                let path = state_tokens_path()?;
                let mut st = load_state_file(&path).unwrap_or_default();
                st.profiles.insert(
                    key,
                    StoredTokenRecord {
                        token: token.to_owned(),
                        expires_at: Some(exp),
                        subject: sub,
                        updated_at: unix_now(),
                    },
                );
                save_toml_atomic_0600(&path, &st)
            }
            _ => self.helper_set(&key, token, url, sub.as_deref()),
        }
    }

    pub fn delete_profile_token(
        &self,
        app: &str,
        profile: &str,
        key_override: Option<&str>,
    ) -> Result<bool> {
        let key = key_override
            .map(sanitize_secret_key)
            .unwrap_or_else(|| profile_secret_key(app, profile));
        match &self.helper {
            CredentialHelperConfig::StateFile => {
                let path = state_tokens_path()?;
                if !path.exists() {
                    return Ok(false);
                }
                let mut st = load_state_file(&path)?;
                let removed = st.profiles.remove(&key).is_some();
                if removed {
                    save_toml_atomic_0600(&path, &st)?;
                }
                Ok(removed)
            }
            _ => self.helper_delete(&key),
        }
    }

    pub fn get_issuer_session(&self, issuer: &str) -> Result<Option<StoredTokenRecord>> {
        let norm = issuer.trim_end_matches('/');
        let key = issuer_secret_key(norm);
        let rec = match &self.helper {
            CredentialHelperConfig::StateFile => {
                let st = load_state_file(&state_tokens_path()?)?;
                st.issuers
                    .get(norm)
                    .or_else(|| st.issuers.get(&key))
                    .cloned()
            }
            _ => self.helper_get(&key)?.map(|tok| {
                let (exp, sub) = decode_jwt_exp_sub(&tok);
                StoredTokenRecord {
                    token: tok,
                    expires_at: Some(exp),
                    subject: sub,
                    updated_at: unix_now(),
                }
            }),
        };
        if let Some(r) = rec {
            if r.expires_at
                .is_none_or(|e| unix_now().saturating_add(10) < e)
            {
                return Ok(Some(r));
            }
            return Ok(None);
        }
        Ok(None)
    }

    pub fn set_issuer_session(&self, issuer: &str, token: &str) -> Result<()> {
        let norm = issuer.trim_end_matches('/');
        let key = issuer_secret_key(norm);
        let (exp, sub) = decode_jwt_exp_sub(token);
        match &self.helper {
            CredentialHelperConfig::StateFile => {
                let path = state_tokens_path()?;
                let mut st = load_state_file(&path).unwrap_or_default();
                st.issuers.insert(
                    norm.to_owned(),
                    StoredTokenRecord {
                        token: token.to_owned(),
                        expires_at: Some(exp),
                        subject: sub,
                        updated_at: unix_now(),
                    },
                );
                save_toml_atomic_0600(&path, &st)
            }
            _ => self.helper_set(&key, token, Some(norm), sub.as_deref()),
        }
    }

    pub fn delete_issuer_session(&self, issuer: &str) -> Result<bool> {
        let norm = issuer.trim_end_matches('/');
        let key = issuer_secret_key(norm);
        let _ = clear_exchanged_tokens_for_issuer(norm);
        match &self.helper {
            CredentialHelperConfig::StateFile => {
                let path = state_tokens_path()?;
                if !path.exists() {
                    return Ok(false);
                }
                let mut st = load_state_file(&path)?;
                let a = st.issuers.remove(norm).is_some();
                let b = st.issuers.remove(&key).is_some();
                if a || b {
                    save_toml_atomic_0600(&path, &st)?;
                }
                Ok(a || b)
            }
            _ => self.helper_delete(&key),
        }
    }

    fn helper_get(&self, key: &str) -> Result<Option<String>> {
        let (prog, args) = match &self.helper {
            CredentialHelperConfig::Oslo { store } => {
                let mut a = vec!["secret".to_owned()];
                if let Some(s) = store {
                    a.push("--store".to_owned());
                    a.push(s.clone());
                }
                a.push("get".to_owned());
                a.push(key.to_owned());
                ("oslo".to_owned(), a)
            }
            CredentialHelperConfig::Besa { vault, socket, .. } => {
                let mut a = vec!["password".to_owned(), "get".to_owned()];
                if let Some(v) = vault {
                    a.push("--vault".to_owned());
                    a.push(v.display().to_string());
                }
                if let Some(s) = socket {
                    a.push("--socket".to_owned());
                    a.push(s.display().to_string());
                }
                a.push(key.replace('.', "/"));
                ("besa".to_owned(), a)
            }
            CredentialHelperConfig::Command { get, .. } => {
                let (p, a) = expand_helper_cmd(get, key)?;
                (p, a)
            }
            CredentialHelperConfig::StateFile => return Ok(None),
        };
        let output = Command::new(&prog)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .with_context(|| format!("running credential helper {prog}"))?;
        if !output.status.success() {
            return Ok(None);
        }
        let val = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if val.is_empty() {
            Ok(None)
        } else {
            Ok(Some(val))
        }
    }

    fn helper_set(
        &self,
        key: &str,
        token: &str,
        url: Option<&str>,
        subject: Option<&str>,
    ) -> Result<()> {
        let (prog, args) = match &self.helper {
            CredentialHelperConfig::Oslo { store } => {
                let mut a = vec!["secret".to_owned()];
                if let Some(s) = store {
                    a.push("--store".to_owned());
                    a.push(s.clone());
                }
                a.push("set".to_owned());
                a.push(key.to_owned());
                ("oslo".to_owned(), a)
            }
            CredentialHelperConfig::Besa {
                level,
                vault,
                socket,
            } => {
                let mut a = vec![
                    "password".to_owned(),
                    "add".to_owned(),
                    "--replace".to_owned(),
                    "--file".to_owned(),
                    "-".to_owned(),
                    "--level".to_owned(),
                    level.to_string(),
                ];
                if let Some(v) = vault {
                    a.push("--vault".to_owned());
                    a.push(v.display().to_string());
                }
                if let Some(s) = socket {
                    a.push("--socket".to_owned());
                    a.push(s.display().to_string());
                }
                if let Some(u) = url {
                    a.push("--url".to_owned());
                    a.push(u.to_owned());
                }
                if let Some(sub) = subject {
                    a.push("--username".to_owned());
                    a.push(sub.to_owned());
                }
                a.push(key.replace('.', "/"));
                ("besa".to_owned(), a)
            }
            CredentialHelperConfig::Command { set, .. } => expand_helper_cmd(set, key)?,
            CredentialHelperConfig::StateFile => return Ok(()),
        };
        let mut child = Command::new(&prog)
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("spawning credential helper {prog}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(token.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("credential helper {prog} failed: {}", err.trim());
        }
        Ok(())
    }

    fn helper_delete(&self, key: &str) -> Result<bool> {
        let (prog, args) = match &self.helper {
            CredentialHelperConfig::Oslo { store } => {
                let mut a = vec!["secret".to_owned()];
                if let Some(s) = store {
                    a.push("--store".to_owned());
                    a.push(s.clone());
                }
                a.push("rm".to_owned());
                a.push(key.to_owned());
                ("oslo".to_owned(), a)
            }
            CredentialHelperConfig::Besa { vault, socket, .. } => {
                let mut a = vec![
                    "password".to_owned(),
                    "delete".to_owned(),
                    "--yes".to_owned(),
                ];
                if let Some(v) = vault {
                    a.push("--vault".to_owned());
                    a.push(v.display().to_string());
                }
                if let Some(s) = socket {
                    a.push("--socket".to_owned());
                    a.push(s.display().to_string());
                }
                a.push(key.replace('.', "/"));
                ("besa".to_owned(), a)
            }
            CredentialHelperConfig::Command { delete, .. } => expand_helper_cmd(delete, key)?,
            CredentialHelperConfig::StateFile => return Ok(false),
        };
        let out = Command::new(&prog)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .with_context(|| format!("running credential helper {prog}"))?;
        Ok(out.status.success())
    }
}

fn expand_helper_cmd(argv: &[String], key: &str) -> Result<(String, Vec<String>)> {
    let Some((prog, rest)) = argv.split_first() else {
        bail!("credential helper command is empty");
    };
    let args = rest
        .iter()
        .map(|s| s.replace("{key}", key))
        .collect::<Vec<_>>();
    Ok((prog.clone(), args))
}

fn load_state_file(path: &Path) -> Result<StateTokenFile> {
    if !path.exists() {
        return Ok(StateTokenFile::default());
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading state tokens {}", path.display()))?;
    toml::from_str(&raw).with_context(|| format!("parsing {}", path.display()))
}

fn exchanged_cache_file(issuer: &str, audience: &str) -> Result<PathBuf> {
    let mut h = Sha256::new();
    h.update(issuer.trim_end_matches('/').as_bytes());
    h.update(b"\0");
    h.update(audience.as_bytes());
    let hex_id = hex::encode(h.finalize());
    Ok(runtime_exchanged_dir()?.join(format!("{hex_id}.json")))
}

pub fn get_cached_exchanged_token(issuer: &str, audience: &str) -> Result<Option<String>> {
    let path = exchanged_cache_file(issuer, audience)?;
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path)?;
    let entry: ExchangedCacheEntry = match serde_json::from_str(&raw) {
        Ok(e) => e,
        Err(_) => return Ok(None),
    };
    let now = unix_now();
    if now < entry.refresh_at && now.saturating_add(10) < entry.expires_at {
        Ok(Some(entry.token))
    } else {
        Ok(None)
    }
}

pub fn put_cached_exchanged_token(
    issuer: &str,
    audience: &str,
    token: &str,
    expires_at: u64,
) -> Result<()> {
    let path = exchanged_cache_file(issuer, audience)?;
    let now = unix_now();
    let ttl = expires_at.saturating_sub(now);
    let refresh_at = now.saturating_add((ttl * 4) / 5);
    let entry = ExchangedCacheEntry {
        token: token.to_owned(),
        expires_at,
        refresh_at,
    };
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("invalid exchanged cache path"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(parent)?;
    }
    let body = serde_json::to_vec(&entry)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(&body)?;
    tmp.as_file().sync_all()?;
    tmp.persist(&path)
        .map_err(|e| anyhow!("persisting {}: {}", path.display(), e.error))?;
    Ok(())
}

pub fn clear_exchanged_tokens_for_issuer(_issuer: &str) -> Result<()> {
    let dir = runtime_exchanged_dir()?;
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if entry.path().extension().is_some_and(|e| e == "json") {
            let _ = fs::remove_file(entry.path());
        }
    }
    Ok(())
}

pub fn legacy_config_sessions_path() -> Result<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join("oath/sessions.toml"));
    }
    let home = std::env::var_os("HOME").ok_or_else(|| anyhow!("HOME is not set"))?;
    Ok(PathBuf::from(home).join(".config/oath/sessions.toml"))
}

pub fn migrate_legacy_config_secrets(
    app: ClientApp,
    config_path: &Path,
    store: &CredentialStore,
) -> Result<MigrationReport> {
    let mut report = MigrationReport::default();
    if config_path.exists() {
        let mut cfg = ClientConfig::load(config_path)?;
        let mut changed = false;
        for (name, prof) in &mut cfg.servers {
            if let Some(tok) = prof.token.take()
                && !tok.trim().is_empty()
            {
                store.set_profile_token(
                    app.name,
                    name,
                    prof.credential_key.as_deref(),
                    tok.trim(),
                    Some(prof.url.as_str()),
                )?;
                report.migrated_profiles.push(name.clone());
                changed = true;
            }
        }
        if changed {
            cfg.save(config_path)?;
            report.config_rewritten = true;
        }
    }

    if let Ok(legacy_sess) = legacy_config_sessions_path()
        && legacy_sess.exists()
        && let Ok(sess_store) = crate::client::OathSessionStore::load(&legacy_sess)
    {
        for (iss, entry) in &sess_store.issuers {
            if !entry.token.trim().is_empty() {
                store.set_issuer_session(iss, entry.token.trim())?;
                report.migrated_issuers.push(iss.clone());
            }
        }
        if fs::remove_file(&legacy_sess).is_ok() {
            report.legacy_sessions_removed = true;
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn state_store_writes_never_touch_xdg_config_home() {
        let _g = ENV_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join("cfg");
        let state_dir = tmp.path().join("state");
        let rt_dir = tmp.path().join("rt");
        unsafe {
            std::env::set_var("XDG_CONFIG_HOME", &cfg_dir);
            std::env::set_var("XDG_STATE_HOME", &state_dir);
            std::env::set_var("XDG_RUNTIME_DIR", &rt_dir);
        }
        let store = CredentialStore::new(None);
        store
            .set_profile_token(
                "bank",
                "prod",
                None,
                "super-secret-jwt",
                Some("https://bank.example"),
            )
            .unwrap();
        assert_eq!(
            store
                .get_profile_token("bank", "prod", None)
                .unwrap()
                .as_deref(),
            Some("super-secret-jwt")
        );
        assert!(!cfg_dir.exists(), "must never write under XDG_CONFIG_HOME");
        assert!(state_dir.join("oath/tokens.toml").exists());

        put_cached_exchanged_token(
            "https://gate.example",
            "bank",
            "exchanged-jwt",
            unix_now() + 600,
        )
        .unwrap();
        assert_eq!(
            get_cached_exchanged_token("https://gate.example", "bank")
                .unwrap()
                .as_deref(),
            Some("exchanged-jwt")
        );
        assert!(rt_dir.join("oath/exchanged").exists());

        assert!(store.delete_profile_token("bank", "prod", None).unwrap());
        assert!(
            store
                .get_profile_token("bank", "prod", None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn sanitize_secret_key_enforces_oslo_rules() {
        let k = issuer_secret_key("https://gate.bresilla.com/");
        assert_eq!(k, "servworks.oath.gate.bresilla.com");
        assert!(!k.contains('/'));
        assert!(!k.starts_with('.'));
    }

    #[cfg(unix)]
    #[test]
    fn custom_command_helper_pipes_secret_via_stdin_and_stdout() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path().join("vault");
        let script = tmp.path().join("helper.sh");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\nmkdir -p {v}\ncase \"$1\" in\n  set) cat > \"{v}/$2\" ;;\n  get) cat \"{v}/$2\" ;;\n  rm) rm -f \"{v}/$2\" ;;\nesac\n",
                v = vault.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();

        let helper = CredentialHelperConfig::Command {
            get: vec![script.display().to_string(), "get".into(), "{key}".into()],
            set: vec![script.display().to_string(), "set".into(), "{key}".into()],
            delete: vec![script.display().to_string(), "rm".into(), "{key}".into()],
        };
        let store = CredentialStore::new(Some(&helper));
        store
            .set_profile_token("desk", "prod", None, "tok-via-stdin", None)
            .unwrap();
        assert_eq!(
            store
                .get_profile_token("desk", "prod", None)
                .unwrap()
                .as_deref(),
            Some("tok-via-stdin")
        );
        assert!(store.delete_profile_token("desk", "prod", None).unwrap());
        assert!(
            store
                .get_profile_token("desk", "prod", None)
                .unwrap()
                .is_none()
        );
    }
}
