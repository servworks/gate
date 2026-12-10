use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Result, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::server::db::ssh_keys::StoredScope;

const FLOW_TTL: Duration = Duration::from_secs(60);
const MAX_PENDING: usize = 2048;

#[derive(Debug, Clone)]
pub struct PendingWebCode {
    pub sub: String,
    pub state: String,
    pub scope: StoredScope,
    pub created_at: Instant,
}

#[derive(Debug, Clone)]
pub struct PendingSshChallenge {
    pub challenge: String,
    pub username: Option<String>,
    pub namespace: String,
    pub created_at: Instant,
}

#[derive(Clone, Default)]
pub struct AuthFlows {
    web_codes: Arc<Mutex<HashMap<String, PendingWebCode>>>,
    ssh_challenges: Arc<Mutex<HashMap<String, PendingSshChallenge>>>,
}

impl AuthFlows {
    pub fn mint_web_code(&self, sub: String, state: String, scope: StoredScope) -> Result<String> {
        let mut map = self.web_codes.lock().expect("web_codes lock poisoned");
        let now = Instant::now();
        map.retain(|_, v| now.duration_since(v.created_at) <= FLOW_TTL);
        if map.len() >= MAX_PENDING {
            bail!("too many pending CLI login flows");
        }
        let mut raw = [0u8; 32];
        rand::fill(&mut raw);
        let code = URL_SAFE_NO_PAD.encode(raw);
        map.insert(
            code.clone(),
            PendingWebCode {
                sub,
                state,
                scope,
                created_at: now,
            },
        );
        Ok(code)
    }

    pub fn consume_web_code(&self, code: &str, state: &str) -> Result<PendingWebCode> {
        let mut map = self.web_codes.lock().expect("web_codes lock poisoned");
        let now = Instant::now();
        map.retain(|_, v| now.duration_since(v.created_at) <= FLOW_TTL);
        let entry = map
            .remove(code)
            .ok_or_else(|| anyhow::anyhow!("invalid or expired login code"))?;
        if entry.state.len() != state.len()
            || !bool::from(entry.state.as_bytes().ct_eq(state.as_bytes()))
        {
            bail!("state mismatch");
        }
        Ok(entry)
    }

    pub fn mint_ssh_challenge(
        &self,
        username: Option<String>,
        namespace: String,
    ) -> Result<(String, String)> {
        let mut map = self
            .ssh_challenges
            .lock()
            .expect("ssh_challenges lock poisoned");
        let now = Instant::now();
        map.retain(|_, v| now.duration_since(v.created_at) <= FLOW_TTL);
        if map.len() >= MAX_PENDING {
            bail!("too many pending SSH login challenges");
        }
        let id = Uuid::now_v7().to_string();
        let mut raw = [0u8; 32];
        rand::fill(&mut raw);
        let challenge = hex::encode(raw);
        map.insert(
            id.clone(),
            PendingSshChallenge {
                challenge: challenge.clone(),
                username,
                namespace,
                created_at: now,
            },
        );
        Ok((id, challenge))
    }

    pub fn consume_ssh_challenge(&self, id: &str) -> Result<PendingSshChallenge> {
        let mut map = self
            .ssh_challenges
            .lock()
            .expect("ssh_challenges lock poisoned");
        let now = Instant::now();
        map.retain(|_, v| now.duration_since(v.created_at) <= FLOW_TTL);
        map.remove(id)
            .ok_or_else(|| anyhow::anyhow!("invalid or expired SSH challenge"))
    }
}
