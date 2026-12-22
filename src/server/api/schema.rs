//! OpenAPI 3.1 schema endpoint (`GET /api/v1/schema`) for `gate`.

use axum::{Json, Router, routing::get};
use serde_json::{Value, json};

use crate::server::AppState;

pub fn routes() -> Router<AppState> {
    Router::new().route("/api/v1/schema", get(openapi_schema))
}

async fn openapi_schema() -> Json<Value> {
    Json(json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Servworks Gate API",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "paths": {
            "/healthz": { "get": { "summary": "Liveness probe" } },
            "/readyz": { "get": { "summary": "Readiness probe" } },
            "/.well-known/servworks-pq-jwks.json": { "get": { "summary": "PQ JWKS discovery document" } },
            "/api/v1/schema": { "get": { "summary": "OpenAPI schema" } },
            "/api/v1/auth/whoami": { "get": { "summary": "Inspect caller identity" } },
            "/api/v1/auth/services": { "get": { "summary": "Discover Servworks service URLs" } },
            "/api/v1/auth/cli-login": { "get": { "summary": "Start CLI browser login" } },
            "/api/v1/auth/cli-exchange": { "post": { "summary": "Exchange CLI login code for PQ JWS" } },
            "/api/v1/auth/device": { "post": { "summary": "Start RFC 8628 device authorization flow" } },
            "/api/v1/auth/device/token": { "post": { "summary": "Poll device authorization for PQ JWS" } },
            "/api/v1/auth/device/info": { "get": { "summary": "Inspect pending device login request" } },
            "/api/v1/auth/device/approve": { "post": { "summary": "Approve pending device login request" } },
            "/api/v1/auth/device/deny": { "post": { "summary": "Deny pending device login request" } },
            "/api/v1/auth/ssh-keys": { "get": { "summary": "List SSH keys" }, "post": { "summary": "Register SSH key" } },
            "/api/v1/auth/ssh-keys/{id}": { "delete": { "summary": "Revoke SSH key" } },
            "/api/v1/auth/ssh/challenge": { "post": { "summary": "Request SSH login challenge" } },
            "/api/v1/auth/ssh/verify": { "post": { "summary": "Verify SSH signature and issue PQ JWS" } },
            "/api/v1/auth/forward": { "get": { "summary": "Forward-auth verification endpoint" } },
            "/api/v1/auth/token": { "post": { "summary": "Mint self-service scoped session token" } },
            "/api/v1/auth/token-exchange": { "post": { "summary": "RFC 8693 audience-scoped token exchange" } },
            "/api/v1/tokens": { "get": { "summary": "List tokens" }, "post": { "summary": "Create token (TokensWrite)" } },
            "/api/v1/tokens/revoke-all": { "post": { "summary": "Revoke all caller tokens" } },
            "/api/v1/tokens/{jti}": { "get": { "summary": "Show token" }, "delete": { "summary": "Revoke token" } },
            "/api/v1/revocations": { "get": { "summary": "List revoked token JTIs" } },
            "/api/v1/policies": { "get": { "summary": "List group policies" } },
            "/api/v1/policies/{group}": { "get": { "summary": "Get policy" }, "put": { "summary": "Upsert policy" }, "delete": { "summary": "Delete policy" } }
        }
    }))
}
