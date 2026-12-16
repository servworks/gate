//! Gate browser sessions and interactive directory operations.

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use kanidm_proto::constants::KSESSIONID;
use serde_json::{Value, json};
use url::Url;

use crate::server::AppState;

const SESSION: &str = "__Host-gate-id";
const STEP: &str = "__Host-gate-step";
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const UPSTREAM: StatusCode = StatusCode::BAD_GATEWAY;

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find_map(|(key, value)| (key == name && !value.is_empty()).then_some(value))
}

pub(super) fn session(headers: &HeaderMap) -> Option<&str> {
    cookie(headers, SESSION)
}

fn set_cookie(out: &mut Response, name: &str, value: &str) -> Result<(), StatusCode> {
    let age = if value.is_empty() {
        "; Max-Age=0"
    } else if name == STEP {
        "; Max-Age=300"
    } else {
        ""
    };
    let cookie = format!("{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax{age}");
    out.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| UPSTREAM)?,
    );
    Ok(())
}

pub async fn handle(
    State(state): State<AppState>,
    Path(op): Path<String>,
    headers: HeaderMap,
    Json(input): Json<Value>,
) -> Result<Response, StatusCode> {
    let origin = state.config.origin.trim_end_matches('/');
    if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(origin)
        || headers.get("x-gate-browser").and_then(|v| v.to_str().ok()) != Some("1")
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let engine = state
        .kanidm
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let url = |path: &str| engine.base_url.join(path).map_err(|_| UPSTREAM);
    let post = |path: &str| url(path).map(|u| engine.client.post(u));
    let identity = session(&headers);
    let mut request = match op.as_str() {
        "login" => {
            let name = input
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or(BAD)?;
            post("v1/auth")?.json(
                &json!({"step":{"init2":{"username":name,"issue":"token","privileged":false}}}),
            )
        }
        "step" => {
            let step = input
                .as_object()
                .filter(|v| v.len() == 1 && (v.contains_key("begin") || v.contains_key("cred")))
                .ok_or(BAD)?;
            post("v1/auth")?
                .header(
                    KSESSIONID,
                    cookie(&headers, STEP).ok_or(StatusCode::UNAUTHORIZED)?,
                )
                .json(&json!({"step":step}))
        }
        "reauth" => post("v1/reauth")?.json("token"),
        "logout" => engine.client.get(url("v1/logout")?),
        "authorize" => post("oauth2/authorise")?.json(&input),
        "permit" => post("oauth2/authorise/permit")?.json(input.as_str().ok_or(BAD)?),
        "reject" => post("oauth2/authorise/reject")?
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(
                url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("token", input.as_str().ok_or(BAD)?)
                    .finish(),
            ),
        "profile" => {
            let me = engine
                .introspect_cookie_only(&headers)
                .await
                .ok_or(StatusCode::UNAUTHORIZED)?;
            let mut target = url("v1/person")?;
            target.path_segments_mut().map_err(|_| UPSTREAM)?.extend([
                me.sub.as_str(),
                "_credential",
                "_update",
            ]);
            engine.client.get(target)
        }
        "reset" => post("v1/credential/_exchange_intent")?.json(input.as_str().ok_or(BAD)?),
        "update" | "commit" | "cancel" => post(&format!("v1/credential/_{op}"))?.json(&input),
        _ => return Err(StatusCode::NOT_FOUND),
    };
    if let Some(token) = identity
        && !matches!(op.as_str(), "login" | "step" | "reset")
    {
        request = request.bearer_auth(token);
    }
    let result = request.send().await.map_err(|_| UPSTREAM)?;
    let status = result.status();
    if op == "logout" && (status.is_success() || status == StatusCode::UNAUTHORIZED) {
        let mut out = Json(Value::Null).into_response();
        set_cookie(&mut out, SESSION, "")?;
        set_cookie(&mut out, STEP, "")?;
        return Ok(out);
    }
    if !status.is_success() {
        return Err(if status.is_client_error() {
            status
        } else {
            UPSTREAM
        });
    }
    if matches!(op.as_str(), "authorize" | "permit" | "reject")
        && let Some(location) = result.headers().get(header::LOCATION)
    {
        let target = Url::parse(location.to_str().map_err(|_| UPSTREAM)?).map_err(|_| UPSTREAM)?;
        if target.scheme() != "https"
            && !(target.scheme() == "http"
                && matches!(target.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
        {
            return Err(BAD);
        }
        return Ok(Json(json!({"redirect":target})).into_response());
    }
    let step = result.headers().get(KSESSIONID).cloned();
    let data: Value = result.json().await.map_err(|_| UPSTREAM)?;
    if matches!(op.as_str(), "login" | "step" | "reauth") {
        let state = data.get("state").ok_or(UPSTREAM)?;
        if let Some(token) = state.get("success").and_then(Value::as_str) {
            let mut out = Json(json!({"success":true})).into_response();
            set_cookie(&mut out, SESSION, token)?;
            set_cookie(&mut out, STEP, "")?;
            return Ok(out);
        }
        let mut out = Json(state).into_response();
        set_cookie(
            &mut out,
            STEP,
            step.as_ref()
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default(),
        )?;
        return Ok(out);
    }
    Ok(Json(data).into_response())
}
