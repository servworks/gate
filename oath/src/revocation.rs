//! Standard revocation feed polling and signed webhook helpers.

use std::future::Future;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use reqwest::Client;

use crate::client::build_http_client;
use crate::token::{RevocationEntry, RevocationFeed};

/// Configuration for polling an upstream revocation feed (`GET {url}?since=<unix_ts>`).
#[derive(Debug, Clone)]
pub struct RevocationPollerConfig {
    pub url: String,
    pub bearer_token: Option<String>,
    pub interval: Duration,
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
    let period = cfg.interval.max(Duration::from_secs(10));
    tokio::spawn(async move {
        let Ok(client) = build_http_client(Duration::from_secs(10)) else {
            return;
        };
        let mut cursor: Option<i64> = None;
        let mut ticker = tokio::time::interval(period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if let Ok(entries) =
                fetch_revocations(&client, &cfg.url, cursor, cfg.bearer_token.as_deref()).await
                && !entries.is_empty()
            {
                let max_ts = entries.iter().filter_map(|e| e.revoked_at).max();
                if on_entries(entries).await.is_ok()
                    && let Some(ts) = max_ts
                {
                    cursor = Some(ts);
                }
            }
        }
    })
}
