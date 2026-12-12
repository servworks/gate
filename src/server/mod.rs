pub mod admin;
pub mod api;
pub mod auth;
pub mod backup;
pub mod config;
pub mod db;
pub mod kanidm;
pub mod serve;
pub mod token;

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use anyhow::Result;
use zeroize::Zeroizing;

use crate::server::{
    auth::flows::AuthFlows,
    config::{Config, LoadedProxyAuth},
    db::{DbPool, policies},
    kanidm::EmbeddedKanidm,
    token::TokenVerifier,
};

#[derive(Default)]
pub struct Metrics {
    pub auth_ok_total: AtomicU64,
    pub auth_denied_total: AtomicU64,
    pub tokens_minted_total: AtomicU64,
    pub tokens_revoked_total: AtomicU64,
    pub forward_auth_ok_total: AtomicU64,
    pub forward_auth_denied_total: AtomicU64,
    pub kanidm_proxied_total: AtomicU64,
}

impl Metrics {
    pub fn render_prometheus(&self) -> String {
        format!(
            concat!(
                "# TYPE gate_auth_ok_total counter\n",
                "gate_auth_ok_total {}\n",
                "# TYPE gate_auth_denied_total counter\n",
                "gate_auth_denied_total {}\n",
                "# TYPE gate_tokens_minted_total counter\n",
                "gate_tokens_minted_total {}\n",
                "# TYPE gate_tokens_revoked_total counter\n",
                "gate_tokens_revoked_total {}\n",
                "# TYPE gate_forward_auth_ok_total counter\n",
                "gate_forward_auth_ok_total {}\n",
                "# TYPE gate_forward_auth_denied_total counter\n",
                "gate_forward_auth_denied_total {}\n",
                "# TYPE gate_kanidm_proxied_total counter\n",
                "gate_kanidm_proxied_total {}\n",
            ),
            self.auth_ok_total.load(Ordering::Relaxed),
            self.auth_denied_total.load(Ordering::Relaxed),
            self.tokens_minted_total.load(Ordering::Relaxed),
            self.tokens_revoked_total.load(Ordering::Relaxed),
            self.forward_auth_ok_total.load(Ordering::Relaxed),
            self.forward_auth_denied_total.load(Ordering::Relaxed),
            self.kanidm_proxied_total.load(Ordering::Relaxed),
        )
    }
}

#[derive(Clone)]
pub struct LoadedWebhook {
    pub url: String,
    pub bearer_token: Option<Zeroizing<String>>,
    pub secret: Option<Zeroizing<String>>,
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: DbPool,
    pub token_verifier: Option<TokenVerifier>,
    pub proxy_auth: Option<LoadedProxyAuth>,
    pub forward_auth_secret: Option<Zeroizing<String>>,
    pub require_registered_jti: bool,
    pub auth_flows: AuthFlows,
    pub kanidm: Option<EmbeddedKanidm>,
    pub webhooks: Arc<Vec<LoadedWebhook>>,
    pub webhook_client: reqwest::Client,
    pub metrics: Arc<Metrics>,
}

impl AppState {
    pub async fn initialize(config: Config) -> Result<Self> {
        config.validate()?;
        let db = DbPool::connect(&config.database.url).await?;
        let token_verifier = config.load_token_verifier()?;
        let proxy_auth = config.load_proxy_auth()?;
        let forward_auth_secret = config.load_forward_auth_secret()?;
        let require_registered_jti = config
            .auth
            .token
            .as_ref()
            .is_some_and(|t| t.require_registered_jti);

        for (group_name, pol) in &config.policies {
            policies::upsert(
                &db,
                group_name,
                &pol.description,
                pol.admin,
                &pol.audiences,
                &pol.claims,
            )
            .await?;
        }

        let mut webhooks = Vec::with_capacity(config.revocation.webhooks.len());
        for wh in &config.revocation.webhooks {
            let bearer_token = match wh.bearer_token_file.as_deref() {
                Some(path) => Some(oath::config::load_secret_file(
                    path,
                    "revocation webhook bearer_token_file",
                )?),
                None => None,
            };
            let secret = match wh.secret_file.as_deref() {
                Some(path) => Some(oath::config::load_secret_file(
                    path,
                    "revocation webhook secret_file",
                )?),
                None => None,
            };
            webhooks.push(LoadedWebhook {
                url: wh.url.clone(),
                bearer_token,
                secret,
            });
        }

        let kanidm = if config.kanidm.enabled {
            Some(EmbeddedKanidm::start(&config).await?)
        } else {
            None
        };

        let webhook_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(5))
            .build()?;

        Ok(Self {
            config: Arc::new(config),
            db,
            token_verifier,
            proxy_auth,
            forward_auth_secret,
            require_registered_jti,
            auth_flows: AuthFlows::default(),
            kanidm,
            webhooks: Arc::new(webhooks),
            webhook_client,
            metrics: Arc::new(Metrics::default()),
        })
    }

    pub fn dispatch_revocation_webhooks(
        &self,
        jti: String,
        subject: Option<String>,
        expires_at: Option<i64>,
    ) {
        if self.webhooks.is_empty() {
            return;
        }
        let webhooks = Arc::clone(&self.webhooks);
        let client = self.webhook_client.clone();
        tokio::spawn(async move {
            deliver_revocation_webhooks(&client, &webhooks, jti, subject, expires_at).await;
        });
    }
}

pub async fn deliver_revocation_webhooks(
    client: &reqwest::Client,
    webhooks: &[LoadedWebhook],
    jti: String,
    subject: Option<String>,
    expires_at: Option<i64>,
) {
    let payload = oath::token::RevocationWebhookPayload {
        jti,
        subject,
        expires_at,
        revoked: true,
    };
    let Ok(body) = serde_json::to_vec(&payload) else {
        return;
    };
    let backoffs = [
        std::time::Duration::from_millis(200),
        std::time::Duration::from_secs(1),
        std::time::Duration::from_secs(3),
    ];
    for wh in webhooks {
        let sig = wh
            .secret
            .as_ref()
            .and_then(|s| oath::token::sign_revocation_webhook(s.as_bytes(), &body).ok());
        for attempt in 0..=backoffs.len() {
            let mut req = client
                .post(&wh.url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.clone());
            if let Some(ref tok) = wh.bearer_token {
                req = req.bearer_auth(tok.as_str());
            }
            if let Some(ref sig_hdr) = sig {
                req = req.header(oath::token::REVOCATION_SIGNATURE_HEADER, sig_hdr);
            }
            match req.send().await {
                Ok(resp) if resp.status().is_success() => break,
                Ok(resp) => {
                    tracing::warn!(
                        url = %wh.url,
                        status = %resp.status(),
                        attempt,
                        "revocation webhook returned non-success status"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        url = %wh.url,
                        error = %err,
                        attempt,
                        "revocation webhook delivery failed"
                    );
                }
            }
            if let Some(&delay) = backoffs.get(attempt) {
                tokio::time::sleep(delay).await;
            }
        }
    }
}
