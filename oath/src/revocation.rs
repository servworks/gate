//! Standard revocation feed polling, store trait, cursor persistence, and signed webhook helpers.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use reqwest::Client;

use crate::client::build_http_client;
use crate::config::resolve_credential_path;
use crate::token::{
    RevocationEntry, RevocationFeed, RevocationWebhookPayload, verify_revocation_webhook,
};

/// Storage contract implemented by services persisting JTI revocation tombstones.
pub trait RevocationStore: Send + Sync {
    fn upsert_tombstone(
        &self,
        jti: &str,
        subject: Option<&str>,
        expires_at: Option<i64>,
    ) -> impl Future<Output = Result<()>> + Send;

    fn is_revoked(&self, jti: &str) -> impl Future<Output = Result<bool>> + Send;
}

/// Validates an incoming `POST /api/v1/internal/revocations` signed webhook request and parses its payload.
pub fn verify_and_parse_revocation_webhook(
    secret: &[u8],
    sig_header: Option<&str>,
    body: &[u8],
) -> Result<RevocationWebhookPayload> {
    let sig = sig_header.ok_or_else(|| anyhow::anyhow!("missing X-Oath-Signature-256 header"))?;
    ensure!(
        verify_revocation_webhook(secret, body, sig),
        "invalid revocation webhook HMAC signature"
    );
    let payload: RevocationWebhookPayload =
        serde_json::from_slice(body).context("decoding revocation webhook payload")?;
    ensure!(
        !payload.jti.trim().is_empty(),
        "revocation jti must not be empty"
    );
    Ok(payload)
}

/// Configuration for polling an upstream revocation feed (`GET {url}?since=<unix_ts>`).
#[derive(Debug, Clone)]
pub struct RevocationPollerConfig {
    pub url: String,
    pub bearer_token: Option<String>,
    pub bearer_token_file: Option<PathBuf>,
    pub interval: Duration,
}

impl RevocationPollerConfig {
    /// Creates a poller config with optional static bearer token or reloadable token file.
    pub fn new(
        url: impl Into<String>,
        bearer_token: Option<String>,
        bearer_token_file: Option<PathBuf>,
        interval: Duration,
    ) -> Self {
        Self {
            url: url.into(),
            bearer_token,
            bearer_token_file,
            interval,
        }
    }

    async fn resolve_bearer_token(&self) -> Option<String> {
        if let Some(ref path) = self.bearer_token_file {
            let resolved = resolve_credential_path(path);
            match tokio::fs::read_to_string(&resolved).await {
                Ok(raw) => {
                    let trimmed = raw.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_owned());
                    }
                    tracing::warn!(
                        path = %resolved.display(),
                        "revocations bearer token file is empty"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        path = %resolved.display(),
                        %err,
                        "failed reading revocations bearer token file"
                    );
                }
            }
        }
        self.bearer_token.clone()
    }
}

fn load_cursor(path: &Path) -> Option<i64> {
    std::fs::read_to_string(path)
        .ok()?
        .trim()
        .parse::<i64>()
        .ok()
}

fn save_cursor(path: &Path, ts: i64) {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, format!("{ts}\n"));
}

/// Fetches revoked token entries from `url`, optionally filtered by `since` Unix timestamp.
pub async fn fetch_revocations(
    client: &Client,
    url: &str,
    since: Option<i64>,
    bearer_token: Option<&str>,
) -> Result<Vec<RevocationEntry>> {
    let target = match since {
        Some(ts) => {
            let sep = if url.contains('?') { '&' } else { '?' };
            format!("{url}{sep}since={ts}")
        }
        None => url.to_owned(),
    };
    let mut req = client.get(&target);
    if let Some(tok) = bearer_token {
        req = req.bearer_auth(tok);
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("fetching revocations from {target}"))?;
    let status = resp.status();
    ensure!(
        status.is_success(),
        "revocations endpoint {target} returned HTTP {status}"
    );
    let feed: RevocationFeed = resp
        .json()
        .await
        .with_context(|| format!("decoding revocations feed from {target}"))?;
    Ok(feed.revoked)
}

/// Spawns a background poller that feeds newly revoked JTIs into `on_entries`.
pub fn spawn_revocation_poller<F, Fut>(
    cfg: RevocationPollerConfig,
    on_entries: F,
) -> tokio::task::JoinHandle<()>
where
    F: Fn(Vec<RevocationEntry>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<()>> + Send,
{
    spawn_revocation_poller_with_cursor(cfg, None, on_entries)
}

/// Spawns a background poller with optional on-disk cursor persistence across restarts.
pub fn spawn_revocation_poller_with_cursor<F, Fut>(
    cfg: RevocationPollerConfig,
    cursor_path: Option<PathBuf>,
    on_entries: F,
) -> tokio::task::JoinHandle<()>
where
    F: Fn(Vec<RevocationEntry>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<()>> + Send,
{
    let period = cfg.interval.max(Duration::from_secs(10));
    tokio::spawn(async move {
        let Ok(client) = build_http_client(Duration::from_secs(10)) else {
            return;
        };
        let mut cursor: Option<i64> = cursor_path.as_deref().and_then(load_cursor);
        let mut ticker = tokio::time::interval(period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let bearer = cfg.resolve_bearer_token().await;
            match fetch_revocations(&client, &cfg.url, cursor, bearer.as_deref()).await {
                Ok(entries) if !entries.is_empty() => {
                    let max_ts = entries.iter().filter_map(|e| e.revoked_at).max();
                    match on_entries(entries).await {
                        Ok(()) => {
                            if let Some(ts) = max_ts {
                                cursor = Some(ts);
                                if let Some(ref p) = cursor_path {
                                    save_cursor(p, ts);
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!(url = %cfg.url, %err, "failed persisting revocation entries");
                        }
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(url = %cfg.url, %err, "revocation poll failed");
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::sign_revocation_webhook;

    #[test]
    fn webhook_verify_and_cursor_persistence_roundtrip() {
        let body = br#"{"jti":"jti-123","subject":"alice","expires_at":1900000000,"revoked":true}"#;
        let sig = sign_revocation_webhook(b"top-secret", body).unwrap();
        let parsed = verify_and_parse_revocation_webhook(b"top-secret", Some(&sig), body).unwrap();
        assert_eq!(parsed.jti, "jti-123");
        assert!(verify_and_parse_revocation_webhook(b"wrong", Some(&sig), body).is_err());

        let dir = tempfile::tempdir().unwrap();
        let cp = dir.path().join("revocation.cursor");
        assert_eq!(load_cursor(&cp), None);
        save_cursor(&cp, 1_750_000_123);
        assert_eq!(load_cursor(&cp), Some(1_750_000_123));
    }
}
