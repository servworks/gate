pub mod health;
pub mod policies;
pub mod portal;
pub mod schema;
pub mod tokens;

use axum::{
    Json, Router,
    http::{HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use serde_json::json;

use crate::server::{AppState, auth};

#[derive(Debug)]
pub enum ApiError {
    BadRequest(String),
    Unauthorized(String),
    Forbidden(String),
    NotFound(String),
    Conflict(String),
    TooManyRequests(String),
    Internal(anyhow::Error),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, msg) = match self {
            Self::BadRequest(m) => (StatusCode::BAD_REQUEST, "bad_request", m),
            Self::Unauthorized(m) => (StatusCode::UNAUTHORIZED, "unauthorized", m),
            Self::Forbidden(m) => (StatusCode::FORBIDDEN, "forbidden", m),
            Self::NotFound(m) => (StatusCode::NOT_FOUND, "not_found", m),
            Self::Conflict(m) => (StatusCode::CONFLICT, "conflict", m),
            Self::TooManyRequests(m) => (StatusCode::TOO_MANY_REQUESTS, "too_many_requests", m),
            Self::Internal(err) => {
                tracing::error!(error = %err, "internal API error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "internal server error".into(),
                )
            }
        };
        (
            status,
            Json(json!({
                "error": code,
                "message": msg,
            })),
        )
            .into_response()
    }
}

async fn security_headers(req: axum::extract::Request, next: Next) -> Response {
    let trace_ctx = oath::observability::TraceContext::from_headers_or_new(req.headers());
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert("cache-control", HeaderValue::from_static("no-store"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    if let Ok(tp) = HeaderValue::from_str(&trace_ctx.to_header_value()) {
        headers.insert("traceparent", tp);
    }
    resp
}

pub fn control_router(state: AppState) -> Router<AppState> {
    let api = if state.kanidm.is_none() {
        portal::routes()
    } else {
        Router::new()
    };
    let api = api
        .merge(auth::endpoints::routes())
        .route(
            "/api/v1/browser/{operation}",
            axum::routing::post(crate::server::kanidm::browser::handle)
                .layer(axum::extract::DefaultBodyLimit::max(64 * 1024)),
        )
        .merge(tokens::routes())
        .merge(policies::routes())
        .merge(schema::routes())
        .layer(middleware::from_fn(security_headers));

    Router::new()
        .merge(api)
        .merge(tokens::well_known_routes())
        .merge(health::routes())
        .with_state(state)
}
