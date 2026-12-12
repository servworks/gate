use std::collections::BTreeMap;
use std::net::SocketAddr;

use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode, header::CONTENT_TYPE},
    response::{IntoResponse, Response},
    routing::get,
};
use oath::observability::{ReadyzResponse, is_direct_loopback};
use serde_json::json;

use crate::server::{AppState, api::ApiError, auth::Identity};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/health", get(healthz))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
}

async fn healthz() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "service": "gate",
            "version": env!("CARGO_PKG_VERSION"),
        })),
    )
}

async fn readyz(State(state): State<AppState>) -> Response {
    let db_ok = state.db.ping().await.is_ok();
    let kanidm_ok = match &state.kanidm {
        Some(k) => k.status_ok().await,
        None => true,
    };
    let mut checks = BTreeMap::new();
    checks.insert("database".into(), if db_ok { "ok" } else { "error" }.into());
    if state.kanidm.is_some() {
        checks.insert(
            "kanidm".into(),
            if kanidm_ok { "ok" } else { "error" }.into(),
        );
    }
    let (ready, payload) = ReadyzResponse::new("gate", env!("CARGO_PKG_VERSION"), checks);
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(payload)).into_response()
}

async fn metrics(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    identity: Identity,
) -> Result<Response, ApiError> {
    let peer_ip = peer.map(|Extension(ConnectInfo(addr))| addr.ip());
    let is_loopback = is_direct_loopback(peer_ip, &headers);
    if !is_loopback && !identity.admin {
        return Err(ApiError::Forbidden(
            "metrics endpoint requires direct loopback peer or admin identity".into(),
        ));
    }
    Ok((
        StatusCode::OK,
        [(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        state.metrics.render_prometheus(),
    )
        .into_response())
}
