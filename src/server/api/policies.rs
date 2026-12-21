use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::server::{
    AppState,
    api::ApiError,
    auth::Identity,
    db::policies,
    token::{GatePermission, ServworksClaims},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/policies", get(list_policies))
        .route(
            "/api/v1/policies/{group}",
            get(get_policy).put(upsert_policy).delete(delete_policy),
        )
}

async fn list_policies(
    State(state): State<AppState>,
    identity: Identity,
) -> Result<Json<Value>, ApiError> {
    identity.require(GatePermission::PoliciesRead)?;
    let rows = policies::list(&state.db)
        .await
        .map_err(ApiError::Internal)?;
    Ok(Json(json!({ "policies": rows })))
}

async fn get_policy(
    State(state): State<AppState>,
    identity: Identity,
    Path(group): Path<String>,
) -> Result<Json<Value>, ApiError> {
    identity.require(GatePermission::PoliciesRead)?;
    let row = policies::get(&state.db, &group)
        .await
        .map_err(ApiError::Internal)?
        .ok_or_else(|| ApiError::NotFound("group policy not found".into()))?;
    Ok(Json(
        serde_json::to_value(row).map_err(|e| ApiError::Internal(e.into()))?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpsertPolicyRequest {
    #[serde(default)]
    description: String,
    #[serde(default)]
    admin: bool,
    #[serde(default)]
    audiences: Vec<String>,
    #[serde(default)]
    claims: ServworksClaims,
}

fn check_policy_covered_by(
    identity: &Identity,
    admin: bool,
    audiences: &[String],
    claims: &ServworksClaims,
    action: &str,
) -> Result<(), ApiError> {
    if identity.admin {
        return Ok(());
    }
    if admin || claims.admin || claims.gate_access().admin {
        return Err(ApiError::Forbidden(format!(
            "only admins may {action} admin group policies"
        )));
    }
    if !identity.claims.is_subset_of(false, claims) {
        return Err(ApiError::Forbidden(format!(
            "cannot {action} policy with claims exceeding caller permissions"
        )));
    }
    for a in audiences {
        let ok = if identity.audiences.is_empty() {
            a == "gate"
        } else {
            identity.audiences.iter().any(|allowed| allowed == a)
        };
        if !ok {
            return Err(ApiError::Forbidden(format!(
                "cannot {action} policy with audience {a:?} exceeding caller audiences"
            )));
        }
    }
    Ok(())
}

async fn upsert_policy(
    State(state): State<AppState>,
    identity: Identity,
    Path(group): Path<String>,
    Json(req): Json<UpsertPolicyRequest>,
) -> Result<Json<Value>, ApiError> {
    identity.require(GatePermission::PoliciesWrite)?;
    let group_trimmed = group.trim();
    if group_trimmed.is_empty() || group_trimmed.len() > 128 {
        return Err(ApiError::BadRequest("invalid group name".into()));
    }
    check_policy_covered_by(
        &identity,
        req.admin,
        &req.audiences,
        &req.claims,
        "create or update",
    )?;
    if let Some(existing) = policies::get(&state.db, group_trimmed)
        .await
        .map_err(ApiError::Internal)?
    {
        check_policy_covered_by(
            &identity,
            existing.admin,
            &existing.audiences,
            &existing.claims,
            "modify",
        )?;
    }
    let row = policies::upsert(
        &state.db,
        group_trimmed,
        &req.description,
        req.admin,
        &req.audiences,
        &req.claims,
    )
    .await
    .map_err(ApiError::Internal)?;
    Ok(Json(
        serde_json::to_value(row).map_err(|e| ApiError::Internal(e.into()))?,
    ))
}

async fn delete_policy(
    State(state): State<AppState>,
    identity: Identity,
    Path(group): Path<String>,
) -> Result<StatusCode, ApiError> {
    identity.require(GatePermission::PoliciesWrite)?;
    let Some(existing) = policies::get(&state.db, &group)
        .await
        .map_err(ApiError::Internal)?
    else {
        return Err(ApiError::NotFound("group policy not found".into()));
    };
    check_policy_covered_by(
        &identity,
        existing.admin,
        &existing.audiences,
        &existing.claims,
        "delete",
    )?;
    policies::delete(&state.db, &group)
        .await
        .map_err(ApiError::Internal)?;
    Ok(StatusCode::NO_CONTENT)
}
