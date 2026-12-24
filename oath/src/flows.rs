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
pub const DEVICE_FLOW_TTL: Duration = Duration::from_secs(600);
pub const DEVICE_POLL_INTERVAL_SECS: u64 = 5;
pub const DEVICE_MIN_POLL_INTERVAL: Duration = Duration::from_secs(2);
pub const MAX_PENDING_FLOWS: usize = 4096;
pub const MAX_PENDING_DEVICE_FLOWS: usize = 2048;
pub const SSH_NAMESPACE_PREFIX: &str = "servworks-login:";
pub const MAX_SSH_KEY_RAW_LEN: usize = 8192;
pub const MAX_SSH_SIG_RAW_LEN: usize = 16_384;
pub const MIN_RSA_BITS: usize = 2048;

const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ23456789";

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

#[derive(Debug, Clone)]
enum DeviceFlowState<S> {
    Pending,
    Approved { sub: String, scope: S },
    Denied,
}

#[derive(Debug, Clone)]
struct PendingDeviceFlow<S> {
    user_code: String,
    client_id: String,
    ttl_seconds: Option<u64>,
    state: DeviceFlowState<S>,
    created_at: Instant,
    last_poll_at: Option<Instant>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceFlowInfo {
    pub user_code: String,
    pub client_id: String,
    pub expires_in: u64,
    pub ttl_seconds: Option<u64>,
}

#[derive(Debug, Clone)]
pub enum DevicePollResult<S> {
    Pending,
    SlowDown,
    Approved {
        sub: String,
        scope: S,
        ttl_seconds: Option<u64>,
    },
    Denied,
    Expired,
}

#[derive(Clone)]
pub struct AuthFlows<S> {
    web_codes: Arc<Mutex<HashMap<String, PendingWebCode<S>>>>,
    ssh_challenges: Arc<Mutex<HashMap<String, PendingSshChallenge>>>,
    device_flows: Arc<Mutex<HashMap<String, PendingDeviceFlow<S>>>>,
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
            device_flows: Arc::new(Mutex::new(HashMap::new())),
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

    pub fn mint_device_flow(&self, client_id: String) -> Result<(String, String)> {
        self.mint_device_flow_with_ttl(client_id, None)
    }

    pub fn mint_device_flow_with_ttl(
        &self,
        client_id: String,
        ttl_seconds: Option<u64>,
    ) -> Result<(String, String)> {
        validate_device_client_id(&client_id)?;
        let mut map = self
            .device_flows
            .lock()
            .expect("device_flows lock poisoned");
        let now = Instant::now();
        map.retain(|_, v| now.duration_since(v.created_at) <= DEVICE_FLOW_TTL);
        if map.len() >= MAX_PENDING_DEVICE_FLOWS {
            bail!("too many pending device authorization requests");
        }
        let mut raw_dev = [0u8; 32];
        rand::fill(&mut raw_dev);
        let device_code = URL_SAFE_NO_PAD.encode(raw_dev);

        let mut user_code = String::new();
        for _ in 0..8 {
            let candidate = generate_user_code();
            if !map.values().any(|f| f.user_code == candidate) {
                user_code = candidate;
                break;
            }
        }
        if user_code.is_empty() {
            bail!("failed to allocate unique device user code");
        }

        map.insert(
            device_code.clone(),
            PendingDeviceFlow {
                user_code: user_code.clone(),
                client_id,
                ttl_seconds,
                state: DeviceFlowState::Pending,
                created_at: now,
                last_poll_at: None,
            },
        );
        Ok((device_code, user_code))
    }

    pub fn peek_device_flow(&self, user_code: &str) -> Result<DeviceFlowInfo> {
        let normalized = normalize_user_code(user_code)?;
        let mut map = self
            .device_flows
            .lock()
            .expect("device_flows lock poisoned");
        let now = Instant::now();
        map.retain(|_, v| now.duration_since(v.created_at) <= DEVICE_FLOW_TTL);
        let flow = map
            .values()
            .find(|v| {
                matches!(v.state, DeviceFlowState::Pending)
                    && v.user_code.len() == normalized.len()
                    && bool::from(v.user_code.as_bytes().ct_eq(normalized.as_bytes()))
            })
            .ok_or_else(|| anyhow!("invalid or expired device code"))?;
        let elapsed = now.duration_since(flow.created_at);
        let expires_in = DEVICE_FLOW_TTL.saturating_sub(elapsed).as_secs();
        Ok(DeviceFlowInfo {
            user_code: flow.user_code.clone(),
            client_id: flow.client_id.clone(),
            expires_in,
            ttl_seconds: flow.ttl_seconds,
        })
    }

    pub fn approve_device_flow(
        &self,
        user_code: &str,
        sub: String,
        scope: S,
    ) -> Result<DeviceFlowInfo> {
        self.approve_device_flow_with_ttl(user_code, sub, scope, None)
    }

    pub fn approve_device_flow_with_ttl(
        &self,
        user_code: &str,
        sub: String,
        scope: S,
        ttl_override: Option<u64>,
    ) -> Result<DeviceFlowInfo> {
        let normalized = normalize_user_code(user_code)?;
        let mut map = self
            .device_flows
            .lock()
            .expect("device_flows lock poisoned");
        let now = Instant::now();
        map.retain(|_, v| now.duration_since(v.created_at) <= DEVICE_FLOW_TTL);
        let flow = map
            .values_mut()
            .find(|v| {
                matches!(v.state, DeviceFlowState::Pending)
                    && v.user_code.len() == normalized.len()
                    && bool::from(v.user_code.as_bytes().ct_eq(normalized.as_bytes()))
            })
            .ok_or_else(|| anyhow!("invalid or expired device code"))?;
        if let Some(ttl) = ttl_override {
            flow.ttl_seconds = Some(ttl);
        }
        let elapsed = now.duration_since(flow.created_at);
        let info = DeviceFlowInfo {
            user_code: flow.user_code.clone(),
            client_id: flow.client_id.clone(),
            expires_in: DEVICE_FLOW_TTL.saturating_sub(elapsed).as_secs(),
            ttl_seconds: flow.ttl_seconds,
        };
        flow.state = DeviceFlowState::Approved { sub, scope };
        Ok(info)
    }

    pub fn deny_device_flow(&self, user_code: &str) -> Result<DeviceFlowInfo> {
        let normalized = normalize_user_code(user_code)?;
        let mut map = self
            .device_flows
            .lock()
            .expect("device_flows lock poisoned");
        let now = Instant::now();
        map.retain(|_, v| now.duration_since(v.created_at) <= DEVICE_FLOW_TTL);
        let flow = map
            .values_mut()
            .find(|v| {
                matches!(v.state, DeviceFlowState::Pending)
                    && v.user_code.len() == normalized.len()
                    && bool::from(v.user_code.as_bytes().ct_eq(normalized.as_bytes()))
            })
            .ok_or_else(|| anyhow!("invalid or expired device code"))?;
        let elapsed = now.duration_since(flow.created_at);
        let info = DeviceFlowInfo {
            user_code: flow.user_code.clone(),
            client_id: flow.client_id.clone(),
            expires_in: DEVICE_FLOW_TTL.saturating_sub(elapsed).as_secs(),
            ttl_seconds: flow.ttl_seconds,
        };
        flow.state = DeviceFlowState::Denied;
        Ok(info)
    }

    pub fn poll_device_flow(&self, device_code: &str, client_id: &str) -> DevicePollResult<S> {
        let mut map = self
            .device_flows
            .lock()
            .expect("device_flows lock poisoned");
        let now = Instant::now();
        map.retain(|_, v| now.duration_since(v.created_at) <= DEVICE_FLOW_TTL);
        let Some(flow) = map.get_mut(device_code) else {
            return DevicePollResult::Expired;
        };
        if flow.client_id.len() != client_id.len()
            || !bool::from(flow.client_id.as_bytes().ct_eq(client_id.as_bytes()))
        {
            return DevicePollResult::Expired;
        }
        if matches!(flow.state, DeviceFlowState::Pending) {
            if let Some(last) = flow.last_poll_at
                && now.duration_since(last) < DEVICE_MIN_POLL_INTERVAL
            {
                return DevicePollResult::SlowDown;
            }
            flow.last_poll_at = Some(now);
            return DevicePollResult::Pending;
        }
        let finished = map.remove(device_code).expect("flow just checked");
        match finished.state {
            DeviceFlowState::Approved { sub, scope } => DevicePollResult::Approved {
                sub,
                scope,
                ttl_seconds: finished.ttl_seconds,
            },
            DeviceFlowState::Denied => DevicePollResult::Denied,
            DeviceFlowState::Pending => DevicePollResult::Pending,
        }
    }
}

fn generate_user_code() -> String {
    let mut raw = [0u8; 8];
    rand::fill(&mut raw);
    let mut out = String::with_capacity(9);
    for (idx, b) in raw.into_iter().enumerate() {
        if idx == 4 {
            out.push('-');
        }
        let ch = USER_CODE_ALPHABET[(b as usize) % USER_CODE_ALPHABET.len()] as char;
        out.push(ch);
    }
    out
}

pub fn normalize_user_code(raw: &str) -> Result<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, '-' | ' ' | '\t' | '\r' | '\n'))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    ensure!(
        cleaned.len() == 8 && cleaned.bytes().all(|b| USER_CODE_ALPHABET.contains(&b)),
        "invalid device code format"
    );
    Ok(format!("{}-{}", &cleaned[..4], &cleaned[4..]))
}

pub fn validate_device_client_id(client_id: &str) -> Result<()> {
    let ok = (1..=64).contains(&client_id.len())
        && client_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    ensure!(ok, "client_id must be 1..=64 ASCII identifier characters");
    Ok(())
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

    #[test]
    fn device_flow_lifecycle_approve_deny_and_single_use() {
        let flows = AuthFlows::new();
        let (dev, user) = flows.mint_device_flow("cast".into()).unwrap();
        assert_eq!(user.len(), 9);
        assert_eq!(
            normalize_user_code(&user.to_lowercase().replace('-', " ")).unwrap(),
            user
        );

        let info = flows.peek_device_flow(&user).unwrap();
        assert_eq!(info.client_id, "cast");
        assert_eq!(info.user_code, user);

        assert!(matches!(
            flows.poll_device_flow(&dev, "cast"),
            DevicePollResult::Pending
        ));
        assert!(matches!(
            flows.poll_device_flow(&dev, "cast"),
            DevicePollResult::SlowDown
        ));
        assert!(matches!(
            flows.poll_device_flow(&dev, "wrong"),
            DevicePollResult::Expired
        ));

        flows
            .approve_device_flow(&user, "trim".into(), "admin-scope")
            .unwrap();
        assert!(flows.peek_device_flow(&user).is_err());
        assert!(
            flows
                .approve_device_flow(&user, "evil".into(), "x")
                .is_err()
        );

        match flows.poll_device_flow(&dev, "cast") {
            DevicePollResult::Approved {
                sub,
                scope,
                ttl_seconds,
            } => {
                assert_eq!(sub, "trim");
                assert_eq!(scope, "admin-scope");
                assert_eq!(ttl_seconds, None);
            }
            other => panic!("expected Approved, got {other:?}"),
        }
        assert!(matches!(
            flows.poll_device_flow(&dev, "cast"),
            DevicePollResult::Expired
        ));

        let (dev_ttl, user_ttl) = flows
            .mint_device_flow_with_ttl("gate".into(), Some(7 * 86_400))
            .unwrap();
        assert_eq!(
            flows.peek_device_flow(&user_ttl).unwrap().ttl_seconds,
            Some(7 * 86_400)
        );
        flows
            .approve_device_flow_with_ttl(
                &user_ttl,
                "trim".into(),
                "admin-scope",
                Some(30 * 86_400),
            )
            .unwrap();
        match flows.poll_device_flow(&dev_ttl, "gate") {
            DevicePollResult::Approved { ttl_seconds, .. } => {
                assert_eq!(ttl_seconds, Some(30 * 86_400));
            }
            other => panic!("expected Approved with ttl, got {other:?}"),
        }

        let (dev2, user2) = flows.mint_device_flow("gate".into()).unwrap();
        flows.deny_device_flow(&user2).unwrap();
        assert!(matches!(
            flows.poll_device_flow(&dev2, "gate"),
            DevicePollResult::Denied
        ));
        assert!(matches!(
            flows.poll_device_flow(&dev2, "gate"),
            DevicePollResult::Expired
        ));
    }
}
