use std::{sync::atomic::Ordering, time::Duration};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::server::{
    AppState,
    api::ApiError,
    auth::Identity,
    db::tokens,
    token::{GatePermission, ServworksClaims, TokenAlg},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/tokens", get(list_tokens).post(create_token))
        .route("/api/v1/tokens/revoke-all", post(revoke_all_my_tokens))
        .route("/api/v1/tokens/{jti}", get(get_token).delete(revoke_token))
        .route("/api/v1/revocations", get(list_revocations))
}

pub fn well_known_routes() -> Router<AppState> {
    Router::new().route("/.well-known/servworks-pq-jwks.json", get(pq_jwks))
}

async fn pq_jwks(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let verifier = state
        .token_verifier
        .as_ref()
        .ok_or_else(|| ApiError::NotFound("token authority not configured".into()))?;
    let doc = verifier.pq_jwks();
    let val = serde_json::to_value(&doc).map_err(|e| ApiError::Internal(e.into()))?;
    Ok(Json(val))
}

async fn list_tokens(
    State(state): State<AppState>,
    identity: Identity,
) -> Result<Json<Value>, ApiError> {
    let sub = identity.require_signed_in()?;
    let filter = if identity.allows(GatePermission::TokensRead) {
        None
    } else {
        Some(sub)
    };
    let rows = tokens::list(&state.db, filter)
        .await
        .map_err(ApiError::Internal)?;
    Ok(Json(json!({ "tokens": rows })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateTokenRequest {
    sub: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    ttl_seconds: Option<u64>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    audiences: Vec<String>,
    #[serde(default)]
    claims: ServworksClaims,
}

async fn get_token(
    State(state): State<AppState>,
    identity: Identity,
    Path(jti): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let sub = identity.require_signed_in()?;
    let rec = tokens::get(&state.db, &jti)
        .await
        .map_err(ApiError::Internal)?
        .ok_or_else(|| ApiError::NotFound("token not found".into()))?;
    if !identity.allows(GatePermission::TokensRead) && rec.subject != sub {
        return Err(ApiError::Forbidden(
            "insufficient permissions to view token".into(),
        ));
    }
    Ok(Json(
        serde_json::to_value(rec).map_err(|e| ApiError::Internal(e.into()))?,
    ))
}

async fn create_token(
    State(state): State<AppState>,
    identity: Identity,
    Json(req): Json<CreateTokenRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let caller_sub = identity.require(GatePermission::TokensWrite)?;
    if !identity.admin {
        if req.sub != caller_sub {
            return Err(ApiError::Forbidden(
                "only admins may mint tokens for another subject".into(),
            ));
        }
        if req.claims.admin || req.claims.gate_access().admin {
            return Err(ApiError::Forbidden(
                "only admins may mint admin tokens".into(),
            ));
        }
        if !identity.claims.is_subset_of(false, &req.claims) {
            return Err(ApiError::Forbidden(
                "requested token claims exceed caller permissions".into(),
            ));
        }
    }
    let verifier = state
        .token_verifier
        .as_ref()
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("token signer is not configured")))?;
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
    let mut ttl = match req.ttl_seconds {
        Some(s) if s > 0 => Duration::from_secs(s).min(max_ttl),
        Some(_) => return Err(ApiError::BadRequest("ttl_seconds must be > 0".into())),
        None => default_ttl.min(max_ttl),
    };
    if !identity.admin
        && let Some(exp) = identity.exp
    {
        let now = oath::token::unix_now();
        let rem = exp.saturating_sub(now);
        if rem == 0 {
            return Err(ApiError::Unauthorized("caller token has expired".into()));
        }
        ttl = ttl.min(Duration::from_secs(rem));
    }
    let audiences = if req.audiences.is_empty() {
        if !identity.admin {
            let holds_gate =
                identity.audiences.is_empty() || identity.audiences.iter().any(|a| a == "gate");
            if !holds_gate {
                return Err(ApiError::Forbidden(
                    "caller does not hold audience \"gate\"".into(),
                ));
            }
        }
        vec!["gate".into()]
    } else {
        if !identity.admin {
            for a in &req.audiences {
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
        req.audiences
    };
    let name = req.name.unwrap_or_else(|| "api-token".into());
    let (encoded, claims, used_alg) = verifier
        .issue(req.sub.clone(), ttl, audiences.clone(), req.claims, alg)
        .map_err(ApiError::Internal)?;
    let parent_jti = (req.sub == caller_sub)
        .then_some(identity.jti.as_deref())
        .flatten();
    tokens::insert_with_parent(
        &state.db,
        &claims.jti,
        &name,
        &req.sub,
        used_alg.as_str(),
        &audiences,
        claims.exp as i64,
        parent_jti,
    )
    .await
    .map_err(ApiError::Internal)?;
    state
        .metrics
        .tokens_minted_total
        .fetch_add(1, Ordering::Relaxed);

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "token": encoded,
            "jti": claims.jti,
            "sub": claims.sub,
            "alg": used_alg.as_str(),
            "audiences": audiences,
            "expires_at": claims.exp,
        })),
    ))
}

async fn revoke_token(
    State(state): State<AppState>,
    identity: Identity,
    Path(jti): Path<String>,
) -> Result<StatusCode, ApiError> {
    let sub = identity.require_signed_in()?;
    let existing = tokens::get(&state.db, &jti)
        .await
        .map_err(ApiError::Internal)?;
    if !identity.allows(GatePermission::TokensRevoke) {
        match existing {
            Some(ref rec) if rec.subject == sub => {}
            _ => {
                return Err(ApiError::Forbidden(
                    "insufficient permissions to revoke token".into(),
                ));
            }
        }
    }
    let revoked = tokens::revoke(&state.db, &jti)
        .await
        .map_err(ApiError::Internal)?;
    state
        .metrics
        .tokens_revoked_total
        .fetch_add(revoked.len() as u64, Ordering::Relaxed);
    for (rev_jti, subject, expires_at) in revoked {
        state.dispatch_revocation_webhooks(rev_jti, subject, expires_at);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_all_my_tokens(
    State(state): State<AppState>,
    identity: Identity,
) -> Result<Json<Value>, ApiError> {
    let sub = identity.require_signed_in()?.to_owned();
    let revoked = tokens::revoke_all_for_subject(&state.db, &sub)
        .await
        .map_err(ApiError::Internal)?;
    let count = revoked.len();
    state
        .metrics
        .tokens_revoked_total
        .fetch_add(count as u64, Ordering::Relaxed);
    for (jti, subject, expires_at) in revoked {
        state.dispatch_revocation_webhooks(jti, Some(subject), Some(expires_at));
    }
    Ok(Json(json!({
        "subject": sub,
        "revoked_count": count,
    })))
}

#[derive(Deserialize)]
struct RevocationsQuery {
    #[serde(default)]
    since: Option<i64>,
}

async fn list_revocations(
    State(state): State<AppState>,
    identity: Identity,
    Query(q): Query<RevocationsQuery>,
) -> Result<Json<Value>, ApiError> {
    identity.require_signed_in()?;
    let rows = tokens::list_revocations(&state.db, q.since)
        .await
        .map_err(ApiError::Internal)?;
    Ok(Json(json!({ "revoked": rows })))
}
