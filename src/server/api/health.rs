use std::net::SocketAddr;

use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, State},
    http::{StatusCode, header::CONTENT_TYPE},
    response::{IntoResponse, Response},
    routing::get,
};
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
    if db_ok && kanidm_ok {
        (
            StatusCode::OK,
            Json(json!({
                "status": "ready",
                "service": "gate",
                "database": "ok",
                "kanidm": if state.kanidm.is_some() { "ok" } else { "disabled" },
            })),
        )
            .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "degraded",
                "service": "gate",
                "database": if db_ok { "ok" } else { "error" },
                "kanidm": if kanidm_ok { "ok" } else { "error" },
            })),
        )
            .into_response()
    }
}

async fn metrics(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    identity: Identity,
) -> Result<Response, ApiError> {
    let is_loopback =
        peer.is_some_and(|Extension(ConnectInfo(addr))| addr.ip().to_canonical().is_loopback());
    if !is_loopback && !identity.admin {
        return Err(ApiError::Forbidden(
            "metrics endpoint requires loopback peer or admin identity".into(),
        ));
    }
    Ok((
        StatusCode::OK,
        [(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        state.metrics.render_prometheus(),
    )
        .into_response())
}
