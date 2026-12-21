pub mod endpoints;
pub mod flows;
pub mod proxy;

use std::{net::SocketAddr, sync::atomic::Ordering};

use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::{HeaderMap, request::Parts},
};

use crate::server::{
    AppState,
    api::ApiError,
    db::{
        policies,
        tokens::{self, JtiStatus},
    },
    token::{GatePermission, ServworksClaims},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    Jwt,
    Kanidm,
    Proxy,
    Anonymous,
}

impl AuthMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Jwt => "jwt",
            Self::Kanidm => "kanidm",
            Self::Proxy => "proxy",
            Self::Anonymous => "anonymous",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Identity {
    pub sub: Option<String>,
    pub admin: bool,
    pub groups: Vec<String>,
    pub audiences: Vec<String>,
    pub claims: ServworksClaims,
    pub jti: Option<String>,
    pub exp: Option<u64>,
    pub auth_method: AuthMethod,
}

impl Identity {
    pub fn anonymous() -> Self {
        Self {
            sub: None,
            admin: false,
            groups: Vec::new(),
            audiences: Vec::new(),
            claims: ServworksClaims::default(),
            jti: None,
            exp: None,
            auth_method: AuthMethod::Anonymous,
        }
    }

    pub fn require_signed_in(&self) -> Result<&str, ApiError> {
        self.sub
            .as_deref()
            .ok_or_else(|| ApiError::Unauthorized("authentication required".into()))
    }

    pub fn allows(&self, perm: GatePermission) -> bool {
        self.claims.gate_access().allows(self.admin, perm)
    }

    pub fn require(&self, perm: GatePermission) -> Result<&str, ApiError> {
        let sub = self.require_signed_in()?;
        if !self.allows(perm) {
            return Err(ApiError::Forbidden("insufficient permissions".into()));
        }
        Ok(sub)
    }
}

pub fn parse_bearer_header(headers: &HeaderMap) -> Option<Result<&str, &'static str>> {
    oath::proxy::parse_bearer_header(headers)
        .map(|r| r.map_err(|()| "malformed or unsupported Authorization header"))
}

pub async fn authenticate_bearer(state: &AppState, token: &str) -> Result<Identity, ApiError> {
    let verifier = state
        .token_verifier
        .as_ref()
        .ok_or_else(|| ApiError::Unauthorized("token authentication is not configured".into()))?;
    let claims = verifier
        .verify(token)
        .map_err(|e| ApiError::Unauthorized(format!("invalid token: {e}")))?;

    if !claims.jti.is_empty() {
        match tokens::status(&state.db, &claims.jti)
            .await
            .map_err(ApiError::Internal)?
        {
            JtiStatus::Revoked => {
                return Err(ApiError::Unauthorized("token has been revoked".into()));
            }
            JtiStatus::Unknown if state.require_registered_jti => {
                return Err(ApiError::Unauthorized("token jti is not registered".into()));
            }
            JtiStatus::Active | JtiStatus::Unknown => {}
        }
        if tokens::is_revoked_chain(&state.db, &claims.jti)
            .await
            .map_err(ApiError::Internal)?
        {
            return Err(ApiError::Unauthorized("token has been revoked".into()));
        }
    }

    let audiences = claims.aud.as_ref().map(|a| a.to_vec()).unwrap_or_default();
    Ok(Identity {
        sub: Some(claims.sub),
        admin: claims.servworks.admin,
        groups: Vec::new(),
        audiences,
        claims: claims.servworks,
        jti: (!claims.jti.is_empty()).then_some(claims.jti),
        exp: Some(claims.exp),
        auth_method: AuthMethod::Jwt,
    })
}

pub(crate) async fn identity_from_groups_pub(
    state: &AppState,
    sub: String,
    groups: Vec<String>,
    base_admin: bool,
    method: AuthMethod,
) -> Result<Identity, ApiError> {
    identity_from_groups(state, sub, groups, base_admin, method).await
}

async fn identity_from_groups(
    state: &AppState,
    sub: String,
    groups: Vec<String>,
    base_admin: bool,
    method: AuthMethod,
) -> Result<Identity, ApiError> {
    let (pol_admin, audiences, mut claims) = policies::resolve_for_groups(&state.db, &groups)
        .await
        .map_err(ApiError::Internal)?;
    let admin = base_admin
        || pol_admin
        || groups
            .iter()
            .any(|g| g == &state.config.forward_auth.admin_group);
    claims.admin |= admin;
    Ok(Identity {
        sub: Some(sub),
        admin,
        groups,
        audiences,
        claims,
        jti: None,
        exp: None,
        auth_method: method,
    })
}

impl FromRequestParts<AppState> for Identity {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        // 1. Authorization header present -> strict no-fallthrough (try PQ JWS, then embedded Kanidm Bearer if configured).
        if let Some(parsed) = parse_bearer_header(&parts.headers) {
            let token = parsed.map_err(|msg| {
                state
                    .metrics
                    .auth_denied_total
                    .fetch_add(1, Ordering::Relaxed);
                ApiError::Unauthorized(msg.into())
            })?;
            match authenticate_bearer(state, token).await {
                Ok(id) => {
                    state.metrics.auth_ok_total.fetch_add(1, Ordering::Relaxed);
                    return Ok(id);
                }
                Err(jwt_err) => {
                    if let Some(ref kanidm) = state.kanidm
                        && let Some(kid) = kanidm.introspect_bearer_only(&parts.headers).await
                    {
                        let id = identity_from_groups(
                            state,
                            kid.sub,
                            kid.groups,
                            false,
                            AuthMethod::Kanidm,
                        )
                        .await?;
                        state.metrics.auth_ok_total.fetch_add(1, Ordering::Relaxed);
                        return Ok(id);
                    }
                    state
                        .metrics
                        .auth_denied_total
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(jwt_err);
                }
            }
        }

        // 2. Trusted reverse-proxy headers (UNIFIED_INTERFACES §3.2 precedence).
        if let Some(ref proxy_cfg) = state.proxy_auth {
            let peer_ip = parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|c| c.0.ip());
            match proxy::authenticate_proxy(proxy_cfg, &parts.headers, peer_ip, false) {
                Ok(Some(pid)) => {
                    let id = identity_from_groups(
                        state,
                        pid.sub,
                        pid.groups,
                        pid.admin,
                        AuthMethod::Proxy,
                    )
                    .await?;
                    state.metrics.auth_ok_total.fetch_add(1, Ordering::Relaxed);
                    return Ok(id);
                }
                Ok(None) => {}
                Err(_) => {
                    state
                        .metrics
                        .auth_denied_total
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(ApiError::BadRequest(
                        "malformed or duplicate proxy headers".into(),
                    ));
                }
            }
        }

        // Gate browser session.
        let same_origin = parts
            .headers
            .get(axum::http::header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            == Some(state.config.origin.trim_end_matches('/'));
        if (parts.method.is_safe() || same_origin)
            && let Some(ref kanidm) = state.kanidm
            && let Some(kid) = kanidm.introspect_cookie_only(&parts.headers).await
        {
            let id =
                identity_from_groups(state, kid.sub, kid.groups, false, AuthMethod::Kanidm).await?;
            state.metrics.auth_ok_total.fetch_add(1, Ordering::Relaxed);
            return Ok(id);
        }

        // 4. Anonymous.
        Ok(Identity::anonymous())
    }
}
