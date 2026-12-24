use std::{net::SocketAddr, sync::atomic::Ordering, time::Duration};

use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{delete, get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::server::{
    AppState,
    api::ApiError,
    auth::Identity,
    db::{
        policies,
        ssh_keys::{self, StoredScope},
        tokens,
    },
    token::{ServworksClaims, TokenAlg},
};

const DEFAULT_SSH_NAMESPACE: &str = "servworks-login:gate";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/auth/whoami", get(whoami))
        .route("/api/v1/auth/services", get(auth_services))
        .route("/api/v1/auth/cli-login", get(cli_login).post(cli_login))
        .route("/api/v1/auth/cli-exchange", post(cli_exchange))
        .route("/api/v1/auth/device", post(device_start))
        .route("/api/v1/auth/device/token", post(device_token))
        .route("/api/v1/auth/device/info", get(device_info))
        .route("/api/v1/auth/device/approve", post(device_approve))
        .route("/api/v1/auth/device/deny", post(device_deny))
        .route(
            "/api/v1/auth/ssh-keys",
            post(add_ssh_key).get(list_ssh_keys),
        )
        .route("/api/v1/auth/ssh-keys/{id}", delete(delete_ssh_key))
        .route("/api/v1/auth/ssh/challenge", post(ssh_challenge))
        .route("/api/v1/auth/ssh/verify", post(ssh_verify))
        .route("/api/v1/auth/forward", get(forward_auth))
        .route("/api/v1/auth/token", post(mint_session_token))
        .route("/api/v1/auth/token-exchange", post(token_exchange))
}

async fn auth_services(State(state): State<AppState>) -> Json<Value> {
    let issuer = state
        .config
        .auth
        .token
        .as_ref()
        .and_then(|t| t.issuer.clone())
        .unwrap_or_else(|| state.config.origin.clone());
    let mut services = serde_json::Map::new();
    services.insert(
        "gate".into(),
        Value::String(state.config.origin.trim_end_matches('/').to_owned()),
    );
    for wh in &state.config.revocation.webhooks {
        if let Ok(u) = url::Url::parse(&wh.url)
            && u.scheme() == "https"
            && let Some(url::Host::Domain(host)) = u.host()
            && !host.eq_ignore_ascii_case("localhost")
        {
            let svc_origin = match u.port() {
                Some(p) => format!("https://{host}:{p}"),
                None => format!("https://{host}"),
            };
            let key = host.split('.').next().unwrap_or(host);
            if !key.is_empty() {
                services.insert(key.to_owned(), Value::String(svc_origin));
            }
        }
    }
    Json(json!({
        "issuer": issuer.trim_end_matches('/'),
        "services": Value::Object(services),
    }))
}

async fn whoami(
    State(state): State<AppState>,
    identity: Identity,
) -> Result<Json<Value>, ApiError> {
    let sub = identity.require_signed_in()?;
    let issuer = state
        .config
        .auth
        .token
        .as_ref()
        .and_then(|t| t.issuer.clone())
        .unwrap_or_else(|| state.config.origin.clone());
    Ok(Json(json!({
        "sub": sub,
        "admin": identity.admin,
        "groups": identity.groups,
        "audiences": identity.audiences,
        "jti": identity.jti,
        "exp": identity.exp,
        "auth_method": identity.auth_method.as_str(),
        "service": "gate",
        "issuer": issuer,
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
    headers: HeaderMap,
    method: axum::http::Method,
) -> Result<Response, ApiError> {
    let mut cb = oath::flows::validate_loopback_callback(&q.callback)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    oath::flows::validate_login_state(&q.state).map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let browser = identity.sub.is_none()
        || (identity.auth_method == super::AuthMethod::Kanidm
            && !headers.contains_key("authorization"));
    if browser && method == axum::http::Method::GET && state.kanidm.is_some() {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("callback", cb.as_str())
            .append_pair("state", &q.state)
            .finish();
        return Ok(Redirect::to(&format!("/auth/cli?{query}")).into_response());
    }
    let sub = identity.require_signed_in()?.to_owned();
    if browser && headers.get("x-gate-browser").and_then(|v| v.to_str().ok()) != Some("1") {
        return Err(ApiError::Forbidden("Browser approval required".into()));
    }
    let scope = StoredScope {
        admin: identity.admin,
        groups: identity.groups,
        audiences: identity.audiences,
        claims: identity.claims,
        parent_jti: identity.jti,
        expires_at: identity.exp,
    };
    let code = state
        .auth_flows
        .mint_web_code(sub, q.state.clone(), scope)
        .map_err(|e| ApiError::TooManyRequests(e.to_string()))?;

    cb.query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &q.state);
    if method == axum::http::Method::POST {
        return Ok(Json(json!({"redirect":cb})).into_response());
    }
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
    if let Some(ref pjti) = pending.scope.parent_jti
        && tokens::is_revoked_chain(&state.db, pjti)
            .await
            .map_err(ApiError::Internal)?
    {
        return Err(ApiError::Unauthorized(
            "parent session has been revoked".into(),
        ));
    }
    mint_token_response(&state, &pending.sub, "cli-web", pending.scope, None, None).await
}

#[derive(Deserialize, Default)]
struct DeviceStartRequest {
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_u64")]
    ttl_seconds: Option<u64>,
}

fn deserialize_opt_u64<'de, D>(de: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val: Option<Value> = serde::Deserialize::deserialize(de)?;
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| serde::de::Error::custom("ttl_seconds must be a positive integer"))
            .map(Some),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            trimmed
                .parse::<u64>()
                .map(Some)
                .map_err(|_| serde::de::Error::custom("invalid ttl_seconds"))
        }
        Some(_) => Err(serde::de::Error::custom("invalid ttl_seconds")),
    }
}

fn device_ttl_bounds(state: &AppState) -> (u64, u64) {
    let max_ttl = state
        .config
        .auth
        .token
        .as_ref()
        .map_or(30 * 86_400, |t| t.max_ttl.as_secs())
        .max(60);
    let default_cli_ttl = (30 * 86_400).min(max_ttl);
    (default_cli_ttl, max_ttl)
}

fn parse_form_or_json<T: serde::de::DeserializeOwned>(
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<T, ApiError> {
    let ct = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ct.starts_with("application/json") || body.starts_with(b"{") {
        serde_json::from_slice(body).map_err(|e| ApiError::BadRequest(e.to_string()))
    } else {
        let mut map = serde_json::Map::new();
        for (k, v) in url::form_urlencoded::parse(body) {
            map.insert(k.into_owned(), Value::String(v.into_owned()));
        }
        serde_json::from_value(Value::Object(map)).map_err(|e| ApiError::BadRequest(e.to_string()))
    }
}

async fn device_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let req: DeviceStartRequest = if body.is_empty() {
        DeviceStartRequest::default()
    } else {
        parse_form_or_json(&headers, &body)?
    };
    let _ = req.scope;
    let client_id = req
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("gate")
        .to_owned();
    oath::flows::validate_device_client_id(&client_id)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let (default_cli_ttl, max_ttl) = device_ttl_bounds(&state);
    let requested_ttl = match req.ttl_seconds {
        Some(0) => return Err(ApiError::BadRequest("ttl_seconds must be > 0".into())),
        Some(s) => s.min(max_ttl),
        None => default_cli_ttl,
    };
    let (device_code, user_code) = state
        .auth_flows
        .mint_device_flow_with_ttl(client_id, Some(requested_ttl))
        .map_err(|e| ApiError::TooManyRequests(e.to_string()))?;
    let origin = state.config.origin.trim_end_matches('/');
    let verification_uri = format!("{origin}/auth/cli");
    let verification_uri_complete = format!("{verification_uri}?user_code={user_code}");
    Ok(Json(json!({
        "device_code": device_code,
        "user_code": user_code,
        "verification_uri": verification_uri,
        "verification_uri_complete": verification_uri_complete,
        "expires_in": oath::flows::DEVICE_FLOW_TTL.as_secs(),
        "interval": oath::flows::DEVICE_POLL_INTERVAL_SECS,
    })))
}

#[derive(Deserialize)]
struct DeviceTokenRequest {
    #[serde(default)]
    grant_type: Option<String>,
    device_code: String,
    #[serde(default)]
    client_id: Option<String>,
}

async fn device_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let req: DeviceTokenRequest = parse_form_or_json(&headers, &body)?;
    if let Some(ref gt) = req.grant_type
        && gt != "urn:ietf:params:oauth:grant-type:device_code"
    {
        return Ok((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "unsupported_grant_type"})),
        )
            .into_response());
    }
    let client_id = req
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("gate");
    match state
        .auth_flows
        .poll_device_flow(req.device_code.trim(), client_id)
    {
        oath::flows::DevicePollResult::Pending => Ok((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "authorization_pending"})),
        )
            .into_response()),
        oath::flows::DevicePollResult::SlowDown => {
            Ok((StatusCode::BAD_REQUEST, Json(json!({"error": "slow_down"}))).into_response())
        }
        oath::flows::DevicePollResult::Denied => Ok((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "access_denied"})),
        )
            .into_response()),
        oath::flows::DevicePollResult::Expired => Ok((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "expired_token"})),
        )
            .into_response()),
        oath::flows::DevicePollResult::Approved {
            sub,
            mut scope,
            ttl_seconds,
        } => {
            if let Some(ref pjti) = scope.parent_jti
                && tokens::is_revoked_chain(&state.db, pjti)
                    .await
                    .map_err(ApiError::Internal)?
            {
                return Ok((
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "access_denied"})),
                )
                    .into_response());
            }
            if client_id != "gate" {
                if !scope.admin
                    && (scope.audiences.is_empty()
                        || !scope.audiences.iter().any(|a| a == client_id))
                {
                    return Ok((
                        StatusCode::BAD_REQUEST,
                        Json(json!({"error": "access_denied"})),
                    )
                        .into_response());
                }
                scope.audiences = vec![client_id.to_owned()];
                narrow_claims_for_service(&mut scope.claims, client_id);
            }
            let (default_cli_ttl, max_ttl) = device_ttl_bounds(&state);
            let effective_ttl = ttl_seconds.unwrap_or(default_cli_ttl).clamp(60, max_ttl);
            let name = format!("cli-device:{client_id}");
            let Json(mut resp) = mint_token_response(
                &state,
                &sub,
                &name,
                scope,
                Some(Duration::from_secs(effective_ttl)),
                None,
            )
            .await?;
            if let Some(obj) = resp.as_object_mut()
                && let Some(tok) = obj.get("token").cloned()
            {
                obj.insert("access_token".into(), tok);
                obj.insert("token_type".into(), Value::String("Bearer".into()));
            }
            Ok(Json(resp).into_response())
        }
    }
}

#[derive(Deserialize)]
struct DeviceCodeQuery {
    user_code: String,
}

async fn device_info(
    State(state): State<AppState>,
    identity: Identity,
    Query(q): Query<DeviceCodeQuery>,
) -> Result<Json<Value>, ApiError> {
    let _sub = identity.require_signed_in()?;
    let info = state
        .auth_flows
        .peek_device_flow(&q.user_code)
        .map_err(|e| ApiError::NotFound(e.to_string()))?;
    let (default_cli_ttl, max_ttl) = device_ttl_bounds(&state);
    let effective_ttl = info.ttl_seconds.unwrap_or(default_cli_ttl).min(max_ttl);
    Ok(Json(json!({
        "user_code": info.user_code,
        "client_id": info.client_id,
        "expires_in": info.expires_in,
        "ttl_seconds": effective_ttl,
        "max_ttl_seconds": max_ttl,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceDecisionRequest {
    user_code: String,
    #[serde(default)]
    ttl_seconds: Option<u64>,
}

fn require_browser_csrf(identity: &Identity, headers: &HeaderMap) -> Result<(), ApiError> {
    let browser =
        identity.auth_method == super::AuthMethod::Kanidm && !headers.contains_key("authorization");
    if browser && headers.get("x-gate-browser").and_then(|v| v.to_str().ok()) != Some("1") {
        return Err(ApiError::Forbidden("Browser approval required".into()));
    }
    Ok(())
}

async fn device_approve(
    State(state): State<AppState>,
    identity: Identity,
    headers: HeaderMap,
    Json(req): Json<DeviceDecisionRequest>,
) -> Result<Json<Value>, ApiError> {
    let sub = identity.require_signed_in()?.to_owned();
    require_browser_csrf(&identity, &headers)?;
    let scope = StoredScope {
        admin: identity.admin,
        groups: identity.groups,
        audiences: identity.audiences,
        claims: identity.claims,
        parent_jti: identity.jti,
        expires_at: identity.exp,
    };
    let (_, max_ttl) = device_ttl_bounds(&state);
    let ttl_override = match req.ttl_seconds {
        Some(0) => return Err(ApiError::BadRequest("ttl_seconds must be > 0".into())),
        Some(s) => Some(s.min(max_ttl)),
        None => None,
    };
    let info = state
        .auth_flows
        .approve_device_flow_with_ttl(&req.user_code, sub, scope, ttl_override)
        .map_err(|e| ApiError::NotFound(e.to_string()))?;
    Ok(Json(json!({
        "approved": true,
        "user_code": info.user_code,
        "client_id": info.client_id,
        "ttl_seconds": info.ttl_seconds,
    })))
}

async fn device_deny(
    State(state): State<AppState>,
    identity: Identity,
    headers: HeaderMap,
    Json(req): Json<DeviceDecisionRequest>,
) -> Result<Json<Value>, ApiError> {
    let _sub = identity.require_signed_in()?;
    require_browser_csrf(&identity, &headers)?;
    let info = state
        .auth_flows
        .deny_device_flow(&req.user_code)
        .map_err(|e| ApiError::NotFound(e.to_string()))?;
    Ok(Json(json!({
        "denied": true,
        "user_code": info.user_code,
        "client_id": info.client_id,
    })))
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
    let validated = oath::flows::parse_and_validate_ssh_pubkey(&req.public_key)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let fingerprint = validated.fingerprint;
    let canonical_key = validated.public_key;

    let audiences = match req.audiences {
        Some(requested) => {
            if requested.is_empty() {
                return Err(ApiError::BadRequest(
                    "audiences must be non-empty when specified".into(),
                ));
            }
            if !identity.admin {
                let allowed = |a: &String| {
                    if identity.audiences.is_empty() {
                        a == "gate"
                    } else {
                        identity.audiences.iter().any(|x| x == a)
                    }
                };
                if !requested.iter().all(allowed) {
                    return Err(ApiError::Forbidden(
                        "requested SSH key audiences exceed caller audiences".into(),
                    ));
                }
            }
            requested
        }
        None => identity.audiences.clone(),
    };

    let scope = match req.claims {
        Some(requested) => {
            if !identity.admin {
                if requested.admin || requested.gate_access().admin {
                    return Err(ApiError::Forbidden(
                        "cannot escalate SSH key to admin".into(),
                    ));
                }
                if !identity.claims.is_subset_of(false, &requested) {
                    return Err(ApiError::Forbidden(
                        "requested SSH key permissions exceed caller permissions".into(),
                    ));
                }
            }
            StoredScope {
                admin: identity.admin && requested.admin,
                groups: identity.groups.clone(),
                audiences,
                claims: requested,
                parent_jti: identity.jti.clone(),
                expires_at: identity.exp,
            }
        }
        None => StoredScope {
            admin: identity.admin,
            groups: identity.groups.clone(),
            audiences,
            claims: identity.claims.clone(),
            parent_jti: identity.jti.clone(),
            expires_at: identity.exp,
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
        Some(svc) => oath::flows::ssh_login_namespace(svc)
            .map_err(|e| ApiError::BadRequest(e.to_string()))?,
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

    let fp = oath::flows::verify_ssh_signature(
        &req.public_key,
        &pending.namespace,
        &pending.challenge,
        &req.signature,
    )
    .map_err(|e| ApiError::Unauthorized(e.to_string()))?;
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

    if let Some(ref pjti) = rec.scope.parent_jti
        && tokens::is_revoked_chain(&state.db, pjti)
            .await
            .map_err(ApiError::Internal)?
    {
        return Err(ApiError::Unauthorized(
            "parent session for SSH key has been revoked".into(),
        ));
    }

    let default_ttl = state
        .config
        .auth
        .token
        .as_ref()
        .map_or(Duration::from_secs(3600), |t| t.default_ttl);
    let now = oath::token::unix_now();
    let ttl_cap = if let Some(exp) = rec.scope.expires_at {
        let rem = exp.saturating_sub(now);
        if rem == 0 {
            return Err(ApiError::Unauthorized(
                "SSH key parent session expired".into(),
            ));
        }
        Some(default_ttl.min(Duration::from_secs(rem)))
    } else {
        Some(default_ttl)
    };

    let mut effective_scope = rec.scope.clone();
    if !rec.scope.groups.is_empty() {
        let (pol_admin, pol_auds, pol_claims) =
            policies::resolve_for_groups(&state.db, &rec.scope.groups)
                .await
                .map_err(ApiError::Internal)?;
        let live_admin = pol_admin
            || rec
                .scope
                .groups
                .iter()
                .any(|g| g == &state.config.forward_auth.admin_group);
        effective_scope.admin = rec.scope.admin && live_admin;
        effective_scope.claims.admin = effective_scope.admin;
        if !live_admin && !pol_claims.is_subset_of(false, &rec.scope.claims) {
            return Err(ApiError::Forbidden(
                "SSH key permissions exceed current group policy".into(),
            ));
        }
        if !live_admin {
            if effective_scope.audiences.is_empty() {
                effective_scope.audiences = vec!["gate".into()];
            }
            let allowed = |a: &String| {
                if pol_auds.is_empty() {
                    a == "gate"
                } else {
                    pol_auds.iter().any(|p| p == a)
                }
            };
            effective_scope.audiences.retain(allowed);
            if effective_scope.audiences.is_empty() {
                return Err(ApiError::Forbidden(
                    "SSH key audiences exceed current group policy".into(),
                ));
            }
        }
    }

    mint_token_response(
        &state,
        &rec.subject,
        &format!("ssh:{}", rec.name),
        effective_scope,
        ttl_cap,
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
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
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
    let peer_ip = peer.map(|Extension(ConnectInfo(addr))| addr.ip().to_canonical());
    let trusted_peer = match state
        .proxy_auth
        .as_ref()
        .filter(|p| !p.trusted_nets.is_empty())
    {
        Some(proxy_cfg) => {
            peer_ip.is_some_and(|ip| proxy_cfg.trusted_nets.iter().any(|net| net.contains(&ip)))
        }
        None => oath::observability::is_direct_loopback(peer_ip, &headers),
    };
    if trusted_peer
        && let Some(ref secret) = state.forward_auth_secret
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
                if !identity.claims.is_subset_of(false, &requested) {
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
            if req_auds.is_empty() {
                return Err(ApiError::BadRequest(
                    "audiences must be non-empty when specified".into(),
                ));
            }
            if !identity.admin {
                for a in &req_auds {
                    let ok = if identity.audiences.is_empty() {
                        a == "gate"
                    } else {
                        identity.audiences.iter().any(|allowed| allowed == a)
                    };
                    if !ok {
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
            } else if identity.admin {
                oath::claims::DEFAULT_AUDIENCES
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect()
            } else {
                vec!["gate".into()]
            }
        }
    };

    let scope = StoredScope {
        admin: identity.admin && claims.admin,
        groups: identity.groups,
        audiences,
        claims,
        parent_jti: identity.jti,
        expires_at: identity.exp,
    };
    let name = req.name.unwrap_or_else(|| "session-token".into());
    mint_token_response(&state, &sub, &name, scope, Some(ttl), alg).await
}

const RFC8693_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const RFC8693_ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenExchangeRequest {
    grant_type: String,
    #[serde(default)]
    subject_token: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    subject_token_type: Option<String>,
    audience: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    ttl_seconds: Option<u64>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    claims: Option<ServworksClaims>,
}

fn parse_token_exchange_body(
    headers: &HeaderMap,
    body: &[u8],
) -> Result<TokenExchangeRequest, ApiError> {
    let ct = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if ct.starts_with("application/x-www-form-urlencoded") {
        let mut grant_type = None;
        let mut subject_token = None;
        let mut subject_token_type = None;
        let mut audience = None;
        let mut scope = None;
        let mut ttl_seconds = None;
        let mut alg = None;
        let mut claims = None;
        for (k, v) in url::form_urlencoded::parse(body) {
            match k.as_ref() {
                "grant_type" => grant_type = Some(v.into_owned()),
                "subject_token" => subject_token = Some(v.into_owned()),
                "subject_token_type" => subject_token_type = Some(v.into_owned()),
                "audience" => audience = Some(v.into_owned()),
                "scope" => scope = Some(v.into_owned()),
                "ttl_seconds" => {
                    ttl_seconds = Some(
                        v.parse::<u64>()
                            .map_err(|_| ApiError::BadRequest("invalid ttl_seconds".into()))?,
                    );
                }
                "alg" => alg = Some(v.into_owned()),
                "claims" => {
                    claims =
                        Some(serde_json::from_str(&v).map_err(|e| {
                            ApiError::BadRequest(format!("invalid claims JSON: {e}"))
                        })?);
                }
                other => {
                    return Err(ApiError::BadRequest(format!(
                        "unknown token-exchange form parameter {other:?}"
                    )));
                }
            }
        }
        Ok(TokenExchangeRequest {
            grant_type: grant_type
                .ok_or_else(|| ApiError::BadRequest("missing grant_type".into()))?,
            subject_token,
            subject_token_type,
            audience: audience.ok_or_else(|| ApiError::BadRequest("missing audience".into()))?,
            scope,
            ttl_seconds,
            alg,
            claims,
        })
    } else {
        serde_json::from_slice(body)
            .map_err(|e| ApiError::BadRequest(format!("invalid token-exchange JSON: {e}")))
    }
}

async fn token_exchange(
    State(state): State<AppState>,
    headers: HeaderMap,
    caller_identity: Identity,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let req = parse_token_exchange_body(&headers, &body)?;
    if req.grant_type != RFC8693_GRANT_TYPE {
        return Err(ApiError::BadRequest(format!(
            "unsupported grant_type (expected {RFC8693_GRANT_TYPE})"
        )));
    }
    let audience = req.audience.trim().to_owned();
    if audience.is_empty() {
        return Err(ApiError::BadRequest("audience must be non-empty".into()));
    }

    let subject_id = match req.subject_token.as_deref().map(str::trim) {
        Some(tok) if !tok.is_empty() => {
            match crate::server::auth::authenticate_bearer(&state, tok).await {
                Ok(id) => id,
                Err(jwt_err) => {
                    if let Some(ref kanidm) = state.kanidm {
                        let mut h = HeaderMap::new();
                        if let Ok(hv) = HeaderValue::from_str(&format!("Bearer {tok}")) {
                            h.insert(axum::http::header::AUTHORIZATION, hv);
                        }
                        if let Some(kid) = kanidm.introspect_bearer_only(&h).await {
                            crate::server::auth::identity_from_groups_pub(
                                &state,
                                kid.sub,
                                kid.groups,
                                false,
                                super::AuthMethod::Kanidm,
                            )
                            .await?
                        } else {
                            return Err(jwt_err);
                        }
                    } else {
                        return Err(jwt_err);
                    }
                }
            }
        }
        _ => {
            let _ = caller_identity.require_signed_in()?;
            caller_identity
        }
    };
    let sub = subject_id.require_signed_in()?.to_owned();
    if !subject_id.admin {
        let ok = if subject_id.audiences.is_empty() {
            audience == "gate"
        } else {
            subject_id.audiences.iter().any(|a| a == &audience)
        };
        if !ok {
            return Err(ApiError::Forbidden(format!(
                "audience {audience:?} not permitted for subject token"
            )));
        }
    }

    let mut claims = match req.claims {
        Some(requested) => {
            if !subject_id.claims.is_subset_of(subject_id.admin, &requested) {
                return Err(ApiError::Forbidden(
                    "requested exchanged claims exceed subject token permissions".into(),
                ));
            }
            requested
        }
        None => subject_id.claims.clone(),
    };
    if let Some(ref sc) = req.scope
        && sc
            .split_whitespace()
            .any(|tok| matches!(tok, "read" | "readonly" | "read-only"))
    {
        narrow_claims_readonly(&mut claims);
    }

    let now = oath::token::unix_now();
    let max_remaining = match subject_id.exp {
        Some(exp) => {
            let rem = exp.saturating_sub(now);
            if rem == 0 {
                return Err(ApiError::Unauthorized("subject token has expired".into()));
            }
            rem
        }
        None => 900,
    };
    let requested_ttl = req.ttl_seconds.unwrap_or(600).clamp(1, 3600);
    let effective_ttl = Duration::from_secs(requested_ttl.min(max_remaining));

    let alg = match req.alg.as_deref() {
        Some(a) => Some(
            a.parse::<TokenAlg>()
                .map_err(|e| ApiError::BadRequest(e.to_string()))?,
        ),
        None => None,
    };

    let scope = StoredScope {
        admin: subject_id.admin && claims.admin,
        groups: subject_id.groups,
        audiences: vec![audience],
        claims,
        parent_jti: subject_id.jti,
        expires_at: subject_id.exp,
    };
    let Json(mut val) = mint_token_response(
        &state,
        &sub,
        "token-exchange",
        scope,
        Some(effective_ttl),
        alg,
    )
    .await?;
    if let Some(obj) = val.as_object_mut() {
        let tok = obj
            .get("token")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        obj.insert("access_token".into(), Value::String(tok));
        obj.insert("token_type".into(), Value::String("Bearer".into()));
        obj.insert(
            "issued_token_type".into(),
            Value::String(RFC8693_ACCESS_TOKEN_TYPE.into()),
        );
        obj.insert("expires_in".into(), json!(effective_ttl.as_secs()));
    }
    Ok(Json(val))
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
    let (default_ttl, max_ttl) = state.config.auth.token.as_ref().map_or(
        (Duration::from_secs(3600), Duration::from_secs(30 * 86400)),
        |t| (t.default_ttl, t.max_ttl),
    );
    let mut ttl = ttl_override.unwrap_or(default_ttl).min(max_ttl);
    if let Some(exp) = scope.expires_at {
        let now = oath::token::unix_now();
        let rem = exp.saturating_sub(now);
        if rem == 0 {
            return Err(ApiError::Unauthorized("parent session has expired".into()));
        }
        ttl = ttl.min(Duration::from_secs(rem));
    }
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
    tokens::insert_with_parent(
        &state.db,
        &claims.jti,
        name,
        sub,
        alg.as_str(),
        &audiences,
        claims.exp as i64,
        scope.parent_jti.as_deref(),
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

fn narrow_claims_for_service(claims: &mut ServworksClaims, service: &str) {
    if service != "bank" {
        claims.bank = None;
    }
    if service != "cast" {
        claims.cast = None;
    }
    if service != "silo" {
        claims.silo = None;
    }
    if service != "veco" {
        claims.veco = None;
    }
    if service != "warp" {
        claims.warp = None;
    }
    if service != "desk" {
        claims.desk = None;
    }
    if service != "gate" {
        claims.gate = None;
    }
}

fn narrow_claims_readonly(claims: &mut ServworksClaims) {
    claims.admin = false;
    if let Some(ref mut g) = claims.gate {
        g.admin = false;
        g.users_write = false;
        g.groups_write = false;
        g.policies_write = false;
        g.tokens_write = false;
        g.tokens_revoke = false;
    }
    if let Some(ref mut b) = claims.bank {
        for p in b.caches.values_mut() {
            p.write = false;
            p.admin = false;
        }
    }
    if let Some(ref mut c) = claims.cast {
        c.exec = false;
        for p in c.repos.values_mut() {
            p.trigger = false;
            p.control = false;
            p.register = false;
            p.exec = false;
            p.admin = false;
        }
    }
    if let Some(ref mut s) = claims.silo {
        s.create_bucket = false;
        for p in s.buckets.values_mut() {
            p.write = false;
            p.delete = false;
            p.admin = false;
        }
        for p in s.prefixes.values_mut() {
            p.write = false;
            p.delete = false;
        }
    }
    if let Some(ref mut v) = claims.veco {
        v.scopes.retain(|s| s == "read" || s.ends_with(":read"));
        for p in v.repos.values_mut() {
            p.write = false;
            p.admin = false;
        }
    }
    if let Some(ref mut w) = claims.warp {
        for p in w.orgs.values_mut() {
            p.write = false;
            p.admin = false;
        }
        for p in w.networks.values_mut() {
            p.write = false;
            p.admin = false;
        }
    }
    if let Some(ref mut d) = claims.desk {
        d.create_project = false;
        for p in d.projects.values_mut() {
            p.triage = false;
            p.write = false;
            p.admin = false;
        }
    }
    claims.extra.clear();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn narrow_claims_readonly_clears_triage_and_extra() {
        let mut claims = ServworksClaims {
            admin: true,
            desk: Some(oath::claims::DeskAccess {
                create_project: true,
                projects: BTreeMap::from([(
                    "ENG".into(),
                    oath::claims::DeskProjectPermissions::full(),
                )]),
            }),
            extra: BTreeMap::from([("custom".into(), json!({"write": true}))]),
            ..Default::default()
        };
        narrow_claims_readonly(&mut claims);
        assert!(!claims.admin);
        let d = claims.desk.as_ref().unwrap();
        assert!(!d.create_project);
        assert!(d.projects["ENG"].read);
        assert!(!d.projects["ENG"].triage);
        assert!(!d.projects["ENG"].write);
        assert!(!d.projects["ENG"].admin);
        assert!(claims.extra.is_empty());
    }
}
