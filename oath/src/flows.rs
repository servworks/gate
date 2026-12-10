use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow, bail, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

pub const FLOW_TTL: Duration = Duration::from_secs(60);
pub const MAX_PENDING_FLOWS: usize = 4096;
pub const SSH_NAMESPACE_PREFIX: &str = "servworks-login:";
pub const MAX_SSH_KEY_RAW_LEN: usize = 8192;
pub const MAX_SSH_SIG_RAW_LEN: usize = 16_384;
pub const MIN_RSA_BITS: usize = 2048;

#[derive(Debug, Clone)]
pub struct PendingWebCode<S> {
    pub sub: String,
    pub state: String,
    pub scope: S,
    pub created_at: Instant,
}

#[derive(Debug, Clone)]
pub struct PendingSshChallenge {
    pub challenge: String,
    pub username: Option<String>,
    pub namespace: String,
    pub created_at: Instant,
}

#[derive(Clone)]
pub struct AuthFlows<S> {
    web_codes: Arc<Mutex<HashMap<String, PendingWebCode<S>>>>,
    ssh_challenges: Arc<Mutex<HashMap<String, PendingSshChallenge>>>,
}

impl<S> Default for AuthFlows<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> AuthFlows<S> {
    pub fn new() -> Self {
        Self {
            web_codes: Arc::new(Mutex::new(HashMap::new())),
            ssh_challenges: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn mint_web_code(&self, sub: String, state: String, scope: S) -> Result<String> {
        let mut map = self.web_codes.lock().expect("web_codes lock poisoned");
        let now = Instant::now();
        map.retain(|_, v| now.duration_since(v.created_at) <= FLOW_TTL);
        if map.len() >= MAX_PENDING_FLOWS {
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

    pub fn consume_web_code(&self, code: &str, state: &str) -> Result<PendingWebCode<S>> {
        let mut map = self.web_codes.lock().expect("web_codes lock poisoned");
        let now = Instant::now();
        map.retain(|_, v| now.duration_since(v.created_at) <= FLOW_TTL);
        let entry = map
            .remove(code)
            .ok_or_else(|| anyhow!("invalid or expired login code"))?;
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
        if map.len() >= MAX_PENDING_FLOWS {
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
            .ok_or_else(|| anyhow!("invalid or expired SSH challenge"))
    }
}

pub fn validate_loopback_callback(callback: &str) -> Result<Url> {
    let url = Url::parse(callback).map_err(|_| anyhow!("invalid callback URL"))?;
    ensure!(url.scheme() == "http", "callback must use http:// loopback");
    let host = url.host_str().unwrap_or_default();
    ensure!(
        matches!(host, "127.0.0.1" | "[::1]" | "::1"),
        "callback host must be 127.0.0.1 or [::1]"
    );
    ensure!(
        url.port().is_some(),
        "callback must specify a loopback port"
    );
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "callback URL must not contain credentials"
    );
    Ok(url)
}

pub fn validate_login_state(state: &str) -> Result<()> {
    let ok = (16..=256).contains(&state.len())
        && state
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ensure!(ok, "state must be 16..=256 ASCII URL-safe characters");
    Ok(())
}

pub fn ssh_login_namespace(service: &str) -> Result<String> {
    let svc = service.trim();
    ensure!(
        !svc.is_empty()
            && svc.len() <= 32
            && svc.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "invalid service name for SSH login namespace"
    );
    Ok(format!("{SSH_NAMESPACE_PREFIX}{svc}"))
}

#[cfg(feature = "ssh")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedSshKey {
    pub public_key: String,
    pub fingerprint: String,
}

#[cfg(feature = "ssh")]
pub fn parse_and_validate_ssh_pubkey(raw: &str) -> Result<ValidatedSshKey> {
    use ssh_key::{HashAlg, PublicKey, public::KeyData};

    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "public_key must not be empty");
    ensure!(
        trimmed.len() <= MAX_SSH_KEY_RAW_LEN,
        "public_key exceeds {MAX_SSH_KEY_RAW_LEN} bytes"
    );
    let pk = PublicKey::from_openssh(trimmed).map_err(|e| anyhow!("invalid OpenSSH key: {e}"))?;
    if let KeyData::Rsa(rsa) = pk.key_data() {
        let modulus = rsa.n.as_positive_bytes().unwrap_or_default();
        let bits = modulus.len() * 8
            - modulus
                .first()
                .map(|b| b.leading_zeros() as usize)
                .unwrap_or(0);
        ensure!(
            bits >= MIN_RSA_BITS,
            "RSA SSH key must be at least {MIN_RSA_BITS} bits (got {bits})"
        );
    }
    let fingerprint = pk.fingerprint(HashAlg::Sha256).to_string();
    Ok(ValidatedSshKey {
        public_key: pk.to_openssh()?,
        fingerprint,
    })
}

#[cfg(feature = "ssh")]
pub fn verify_ssh_signature(
    public_key: &str,
    namespace: &str,
    challenge: &str,
    signature_pem: &str,
) -> Result<String> {
    use ssh_key::{HashAlg, PublicKey, SshSig};

    ensure!(
        public_key.trim().len() <= MAX_SSH_KEY_RAW_LEN,
        "public_key exceeds {MAX_SSH_KEY_RAW_LEN} bytes"
    );
    ensure!(
        signature_pem.trim().len() <= MAX_SSH_SIG_RAW_LEN,
        "signature exceeds {MAX_SSH_SIG_RAW_LEN} bytes"
    );
    let pk = PublicKey::from_openssh(public_key.trim())
        .map_err(|e| anyhow!("invalid public key: {e}"))?;
    let sig = SshSig::from_pem(signature_pem.trim())
        .map_err(|e| anyhow!("invalid SSH signature PEM: {e}"))?;
    pk.verify(namespace, challenge.as_bytes(), &sig)
        .map_err(|e| anyhow!("SSH signature verification failed: {e}"))?;
    Ok(pk.fingerprint(HashAlg::Sha256).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_callback_rejects_remote_and_accepts_loopback() {
        assert!(validate_loopback_callback("https://evil.example/cb").is_err());
        assert!(validate_loopback_callback("http://localhost:8080/cb").is_err());
        assert!(validate_loopback_callback("http://127.0.0.1/cb").is_err());
        assert!(validate_loopback_callback("http://127.0.0.1:43210/cb").is_ok());
        assert!(validate_loopback_callback("http://[::1]:43210/cb").is_ok());
    }

    #[test]
    fn login_state_and_single_use_code_work() {
        assert!(validate_login_state("short").is_err());
        assert!(validate_login_state("0123456789abcdef_valid-STATE").is_ok());

        let flows = AuthFlows::new();
        let code = flows
            .mint_web_code("alice".into(), "0123456789abcdef".into(), true)
            .unwrap();
        assert!(flows.consume_web_code(&code, "wrong_state_1234").is_err());
        let code2 = flows
            .mint_web_code("alice".into(), "0123456789abcdef".into(), true)
            .unwrap();
        let entry = flows.consume_web_code(&code2, "0123456789abcdef").unwrap();
        assert_eq!(entry.sub, "alice");
        assert!(flows.consume_web_code(&code2, "0123456789abcdef").is_err());
    }

    #[test]
    fn ssh_namespace_validation() {
        assert_eq!(ssh_login_namespace("silo").unwrap(), "servworks-login:silo");
        assert!(ssh_login_namespace("../evil").is_err());
    }
}
