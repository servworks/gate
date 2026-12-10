use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use url::Url;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClientConfig {
    #[serde(default)]
    pub default_server: Option<String>,
    #[serde(default)]
    pub servers: BTreeMap<String, ServerProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerProfile {
    pub url: Url,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "is_false")]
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
            insecure_http,
        })
    }

    pub fn resolved_token(&self) -> Result<Option<String>> {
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
        Ok(None)
    }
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

pub fn default_config_path() -> Result<PathBuf> {
    if let Some(env_path) = std::env::var_os("GATE_CONFIG")
        && !env_path.is_empty()
    {
        return Ok(PathBuf::from(env_path));
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join("gate/config.toml"));
    }
    let home = std::env::var_os("HOME").ok_or_else(|| anyhow!("HOME is not set"))?;
    Ok(PathBuf::from(home).join(".config/gate/config.toml"))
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

    pub fn save(&self, path: &Path) -> Result<()> {
        let target = if fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
        } else {
            path.to_path_buf()
        };

        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)
            .with_context(|| format!("creating config dir {}", parent.display()))?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));

        let serialized = toml::to_string_pretty(self).context("serializing client config")?;
        let mut tmp = NamedTempFile::new_in(parent).context("creating temp config file")?;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600))?;
        tmp.write_all(serialized.as_bytes())?;
        tmp.as_file().sync_all()?;
        tmp.persist(&target)
            .map_err(|e| anyhow!("persisting config {}: {}", target.display(), e.error))?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
        Ok(())
    }

    pub fn selected(&self, server_override: Option<&str>) -> Result<ServerProfile> {
        if let Ok(env_url) = std::env::var("GATE_URL")
            && !env_url.trim().is_empty()
        {
            let url = Url::parse(env_url.trim()).context("parsing GATE_URL")?;
            let token = std::env::var("GATE_TOKEN")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            return ServerProfile::new(url, token, false);
        }

        let name = server_override
            .map(ToOwned::to_owned)
            .or_else(|| {
                std::env::var("GATE_SERVER")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| self.default_server.clone())
            .ok_or_else(|| {
                anyhow!("no server configured; run `gate login <name> <url>` or set GATE_URL")
            })?;

        let mut profile = self
            .servers
            .get(&name)
            .cloned()
            .ok_or_else(|| anyhow!("server profile {name:?} not found in client config"))?;
        if let Ok(env_tok) = std::env::var("GATE_TOKEN")
            && !env_tok.trim().is_empty()
        {
            profile.token = Some(env_tok.trim().to_owned());
        }
        validate_server_url(&profile.url, profile.insecure_http)?;
        Ok(profile)
    }

    pub fn set_default(&mut self, name: &str) -> Result<()> {
        ensure!(
            self.servers.contains_key(name),
            "server profile {name:?} does not exist"
        );
        self.default_server = Some(name.to_owned());
        Ok(())
    }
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

        let https = Url::parse("https://auth.example.com").unwrap();
        assert!(validate_server_url(&https, false).is_ok());
    }

    #[test]
    fn config_roundtrip_atomic_0600_and_symlink() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg_path = dir.path().join("gate/config.toml");
        let mut cfg = ClientConfig {
            default_server: Some("prod".into()),
            ..ClientConfig::default()
        };
        cfg.servers.insert(
            "prod".into(),
            ServerProfile::new(
                "https://auth.example.com".parse()?,
                Some("tok123".into()),
                false,
            )?,
        );
        cfg.save(&cfg_path)?;

        assert_eq!(fs::metadata(&cfg_path)?.permissions().mode() & 0o777, 0o600);
        let loaded = ClientConfig::load(&cfg_path)?;
        assert_eq!(
            loaded.selected(None)?.url.as_str(),
            "https://auth.example.com/"
        );
        assert_eq!(
            loaded.selected(None)?.resolved_token()?.as_deref(),
            Some("tok123")
        );

        let link = dir.path().join("linked.toml");
        std::os::unix::fs::symlink(&cfg_path, &link)?;
        loaded.save(&link)?;
        assert!(fs::symlink_metadata(&link)?.file_type().is_symlink());
        Ok(())
    }
}
