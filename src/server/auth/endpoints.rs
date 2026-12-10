use std::{sync::atomic::Ordering, time::Duration};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{delete, get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use ssh_key::{HashAlg, PublicKey, SshSig};
use url::Url;

use crate::server::{
    AppState,
    api::ApiError,
    auth::Identity,
    db::{
        ssh_keys::{self, StoredScope},
        tokens,
    },
    token::{ServworksClaims, TokenAlg},
};

const SSH_NAMESPACE_PREFIX: &str = "servworks-login:";
const DEFAULT_SSH_NAMESPACE: &str = "servworks-login:gate";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/auth/whoami", get(whoami))
        .route("/api/v1/auth/cli-login", get(cli_login))
        .route("/api/v1/auth/cli-exchange", post(cli_exchange))
        .route(
            "/api/v1/auth/ssh-keys",
            post(add_ssh_key).get(list_ssh_keys),
        )
        .route("/api/v1/auth/ssh-keys/{id}", delete(delete_ssh_key))
        .route("/api/v1/auth/ssh/challenge", post(ssh_challenge))
        .route("/api/v1/auth/ssh/verify", post(ssh_verify))
        .route("/api/v1/auth/forward", get(forward_auth))
        .route("/api/v1/auth/token", post(mint_session_token))
}

async fn whoami(identity: Identity) -> Result<Json<Value>, ApiError> {
    let sub = identity.require_signed_in()?;
    Ok(Json(json!({
        "sub": sub,
        "admin": identity.admin,
        "groups": identity.groups,
        "auth_method": identity.auth_method.as_str(),
        "service": "gate",
    })))
}

#[derive(Deserialize)]
struct CliLoginQuery {
    callback: String,
    state: String,
}

async fn cli_login(
    State(state): State<AppState>,
    identity: Identity,
    Query(q): Query<CliLoginQuery>,
) -> Result<Response, ApiError> {
    let sub = identity.require_signed_in()?.to_owned();
    let mut cb =
        Url::parse(&q.callback).map_err(|_| ApiError::BadRequest("invalid callback URL".into()))?;
    if cb.scheme() != "http"
        || !matches!(cb.host_str(), Some("127.0.0.1" | "[::1]" | "::1"))
        || cb.port().is_none()
    {
        return Err(ApiError::BadRequest(
            "callback must be http://127.0.0.1:<port>/... or http://[::1]:<port>/...".into(),
        ));
    }
    if !(16..=256).contains(&q.state.len())
        || !q
            .state
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ApiError::BadRequest(
            "state must be 16..=256 URL-safe ASCII characters".into(),
        ));
    }

    let scope = StoredScope {
        admin: identity.admin,
        groups: identity.groups,
        audiences: identity.audiences,
        claims: identity.claims,
    };
    let code = state
        .auth_flows
        .mint_web_code(sub, q.state.clone(), scope)
        .map_err(|e| ApiError::TooManyRequests(e.to_string()))?;

    cb.query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &q.state);
    Ok(Redirect::to(cb.as_str()).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CliExchangeRequest {
    code: String,
    state: String,
}

async fn cli_exchange(
    State(state): State<AppState>,
    Json(req): Json<CliExchangeRequest>,
) -> Result<Json<Value>, ApiError> {
    let pending = state
        .auth_flows
        .consume_web_code(&req.code, &req.state)
        .map_err(|e| ApiError::Unauthorized(e.to_string()))?;
    mint_token_response(&state, &pending.sub, "cli-web", pending.scope, None, None).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddSshKeyRequest {
    name: String,
    public_key: String,
    #[serde(default)]
    claims: Option<ServworksClaims>,
    #[serde(default)]
    audiences: Option<Vec<String>>,
}

async fn add_ssh_key(
    State(state): State<AppState>,
    identity: Identity,
    Json(req): Json<AddSshKeyRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let sub = identity.require_signed_in()?.to_owned();
    let name = req.name.trim();
    if name.is_empty() || name.len() > 128 {
        return Err(ApiError::BadRequest(
            "SSH key name must be 1..=128 characters".into(),
        ));
    }
    let pk = PublicKey::from_openssh(req.public_key.trim())
        .map_err(|e| ApiError::BadRequest(format!("invalid OpenSSH public key: {e}")))?;
    let fingerprint = pk.fingerprint(HashAlg::Sha256).to_string();
    let canonical_key = pk
        .to_openssh()
        .map_err(|e| ApiError::BadRequest(format!("encoding public key: {e}")))?;

    let scope = match req.claims {
        Some(requested) => {
            if !identity.admin {
                if requested.admin {
                    return Err(ApiError::Forbidden(
                        "cannot escalate SSH key to admin".into(),
                    ));
                }
                if !identity
                    .claims
                    .gate_access()
                    .is_subset_of(false, &requested.gate_access())
                {
                    return Err(ApiError::Forbidden(
                        "requested SSH key permissions exceed caller permissions".into(),
                    ));
                }
            }
            StoredScope {
                admin: identity.admin && requested.admin,
                groups: identity.groups.clone(),
                audiences: req.audiences.unwrap_or_else(|| identity.audiences.clone()),
                claims: requested,
            }
        }
        None => StoredScope {
            admin: identity.admin,
            groups: identity.groups.clone(),
            audiences: req.audiences.unwrap_or_else(|| identity.audiences.clone()),
            claims: identity.claims.clone(),
        },
    };

    let rec = ssh_keys::insert(&state.db, &sub, name, &canonical_key, &fingerprint, &scope)
        .await
        .map_err(|e| ApiError::Conflict(format!("could not register SSH key: {e}")))?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": rec.id,
            "name": rec.name,
            "fingerprint": rec.fingerprint,
            "subject": rec.subject,
            "created_at": rec.created_at,
        })),
    ))
}

async fn list_ssh_keys(
    State(state): State<AppState>,
    identity: Identity,
) -> Result<Json<Value>, ApiError> {
    let sub = identity.require_signed_in()?;
    let filter = if identity.admin { None } else { Some(sub) };
    let rows = ssh_keys::list(&state.db, filter)
        .await
        .map_err(ApiError::Internal)?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|k| {
            json!({
                "id": k.id,
                "name": k.name,
                "fingerprint": k.fingerprint,
                "subject": k.subject,
                "created_at": k.created_at,
            })
        })
        .collect();
    Ok(Json(json!({ "ssh_keys": items })))
}

async fn delete_ssh_key(
    State(state): State<AppState>,
    identity: Identity,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let sub = identity.require_signed_in()?;
    let Some(existing) = ssh_keys::get_by_id(&state.db, &id)
        .await
        .map_err(ApiError::Internal)?
    else {
        return Err(ApiError::NotFound("SSH key not found".into()));
    };
    if !identity.admin && existing.subject != sub {
        return Err(ApiError::Forbidden(
            "cannot delete another user's SSH key".into(),
        ));
    }
    ssh_keys::delete(&state.db, &id)
        .await
        .map_err(ApiError::Internal)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SshChallengeRequest {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    service: Option<String>,
}

async fn ssh_challenge(
    State(state): State<AppState>,
    Json(req): Json<SshChallengeRequest>,
) -> Result<Json<Value>, ApiError> {
    let namespace = match req
        .service
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(svc) => {
            if !svc.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') || svc.len() > 32 {
                return Err(ApiError::BadRequest("invalid service name".into()));
            }
            format!("{SSH_NAMESPACE_PREFIX}{svc}")
        }
        None => DEFAULT_SSH_NAMESPACE.to_owned(),
    };
    let (challenge_id, challenge) = state
        .auth_flows
        .mint_ssh_challenge(req.username, namespace.clone())
        .map_err(|e| ApiError::TooManyRequests(e.to_string()))?;
    Ok(Json(json!({
        "challenge_id": challenge_id,
        "challenge": challenge,
        "namespace": namespace,
        "expires_in": 60,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SshVerifyRequest {
    challenge_id: String,
    public_key: String,
    signature: String,
}

async fn ssh_verify(
    State(state): State<AppState>,
    Json(req): Json<SshVerifyRequest>,
) -> Result<Json<Value>, ApiError> {
    let pending = state
        .auth_flows
        .consume_ssh_challenge(&req.challenge_id)
        .map_err(|e| ApiError::Unauthorized(e.to_string()))?;

    let pk = PublicKey::from_openssh(req.public_key.trim())
        .map_err(|e| ApiError::Unauthorized(format!("invalid public key: {e}")))?;
    let sig = SshSig::from_pem(req.signature.trim())
        .map_err(|e| ApiError::Unauthorized(format!("invalid SSH signature PEM: {e}")))?;
    pk.verify(&pending.namespace, pending.challenge.as_bytes(), &sig)
        .map_err(|e| ApiError::Unauthorized(format!("SSH signature verification failed: {e}")))?;

    let fp = pk.fingerprint(HashAlg::Sha256).to_string();
    let rec = ssh_keys::find_by_fingerprint(&state.db, &fp)
        .await
        .map_err(ApiError::Internal)?
        .ok_or_else(|| ApiError::Unauthorized("SSH key is not registered".into()))?;
    if let Some(ref expected_user) = pending.username
        && rec.subject != *expected_user
    {
        return Err(ApiError::Unauthorized(
            "SSH key does not belong to requested username".into(),
        ));
    }

    mint_token_response(
        &state,
        &rec.subject,
        &format!("ssh:{}", rec.name),
        rec.scope,
        None,
        None,
    )
    .await
}

#[derive(Deserialize)]
struct ForwardAuthQuery {
    #[serde(default)]
    redirect: Option<bool>,
}

async fn forward_auth(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ForwardAuthQuery>,
    identity: Identity,
) -> Response {
    let Some(sub) = identity.sub else {
        state
            .metrics
            .forward_auth_denied_total
            .fetch_add(1, Ordering::Relaxed);
        let wants_html = q.redirect.unwrap_or(false)
            || headers
                .get(axum::http::header::ACCEPT)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|a| a.contains("text/html"));
        if wants_html {
            return Redirect::to(&state.config.forward_auth.login_url).into_response();
        }
        return ApiError::Unauthorized("authentication required".into()).into_response();
    };

    state
        .metrics
        .forward_auth_ok_total
        .fetch_add(1, Ordering::Relaxed);

    let mut groups = identity.groups;
    if identity.admin
        && !groups
            .iter()
            .any(|g| g == &state.config.forward_auth.admin_group)
    {
        groups.push(state.config.forward_auth.admin_group.clone());
    }

    let mut resp = StatusCode::OK.into_response();
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&sub) {
        h.insert("x-forwarded-preferred-username", v.clone());
        h.insert("x-forwarded-user", v);
    }
    if let Ok(v) = HeaderValue::from_str(&groups.join(",")) {
        h.insert("x-forwarded-groups", v);
    }
    if let Some(ref secret) = state.forward_auth_secret
        && let Ok(v) = HeaderValue::from_str(secret.as_str())
    {
        h.insert("x-proxy-secret", v);
    }
    resp
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MintSessionTokenRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    ttl_seconds: Option<u64>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    audiences: Option<Vec<String>>,
    #[serde(default)]
    claims: Option<ServworksClaims>,
}

async fn mint_session_token(
    State(state): State<AppState>,
    identity: Identity,
    Json(req): Json<MintSessionTokenRequest>,
) -> Result<Json<Value>, ApiError> {
    let sub = identity.require_signed_in()?.to_owned();
    let alg = match req.alg.as_deref() {
        Some(a) => Some(
            a.parse::<TokenAlg>()
                .map_err(|e| ApiError::BadRequest(e.to_string()))?,
        ),
        None => None,
    };

    let (default_ttl, max_ttl) = state.config.auth.token.as_ref().map_or(
        (Duration::from_secs(3600), Duration::from_secs(30 * 86400)),
        |t| (t.default_ttl, t.max_ttl),
    );
    let ttl = match req.ttl_seconds {
        Some(s) if s > 0 => Duration::from_secs(s).min(max_ttl),
        Some(_) => return Err(ApiError::BadRequest("ttl_seconds must be > 0".into())),
        None => default_ttl,
    };

    let claims = match req.claims {
        Some(requested) => {
            if !identity.admin {
                if requested.admin {
                    return Err(ApiError::Forbidden("cannot mint admin token".into()));
                }
                if !identity
                    .claims
                    .gate_access()
                    .is_subset_of(false, &requested.gate_access())
                {
                    return Err(ApiError::Forbidden(
                        "requested permissions exceed caller permissions".into(),
                    ));
                }
            }
            requested
        }
        None => identity.claims.clone(),
    };

    let audiences = match req.audiences {
        Some(req_auds) => {
            if !identity.admin && !identity.audiences.is_empty() {
                for a in &req_auds {
                    if !identity.audiences.iter().any(|allowed| allowed == a) {
                        return Err(ApiError::Forbidden(format!(
                            "audience {a:?} not permitted for caller"
                        )));
                    }
                }
            }
            req_auds
        }
        None => {
            if !identity.audiences.is_empty() {
                identity.audiences.clone()
            } else {
                vec![
                    "bank".into(),
                    "cast".into(),
                    "silo".into(),
                    "veco".into(),
                    "warp".into(),
                    "gate".into(),
                ]
            }
        }
    };

    let scope = StoredScope {
        admin: identity.admin && claims.admin,
        groups: identity.groups,
        audiences,
        claims,
    };
    let name = req.name.unwrap_or_else(|| "session-token".into());
    mint_token_response(&state, &sub, &name, scope, Some(ttl), alg).await
}

async fn mint_token_response(
    state: &AppState,
    sub: &str,
    name: &str,
    mut scope: StoredScope,
    ttl_override: Option<Duration>,
    alg_override: Option<TokenAlg>,
) -> Result<Json<Value>, ApiError> {
    let verifier = state
        .token_verifier
        .as_ref()
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("token signer is not configured")))?;
    let ttl = ttl_override.unwrap_or_else(|| {
        state
            .config
            .auth
            .token
            .as_ref()
            .map_or(Duration::from_secs(3600), |t| t.default_ttl)
    });
    scope.claims.admin |= scope.admin;
    let audiences = if scope.audiences.is_empty() {
        vec!["gate".into()]
    } else {
        scope.audiences
    };
    let (encoded, claims, alg) = verifier
        .issue(
            sub.to_owned(),
            ttl,
            audiences.clone(),
            scope.claims,
            alg_override,
        )
        .map_err(ApiError::Internal)?;
    tokens::insert(
        &state.db,
        &claims.jti,
        name,
        sub,
        alg.as_str(),
        &audiences,
        claims.exp as i64,
    )
    .await
    .map_err(ApiError::Internal)?;
    state
        .metrics
        .tokens_minted_total
        .fetch_add(1, Ordering::Relaxed);

    Ok(Json(json!({
        "token": encoded,
        "jti": claims.jti,
        "sub": claims.sub,
        "alg": alg.as_str(),
        "audiences": audiences,
        "expires_at": claims.exp,
    })))
}
