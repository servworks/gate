pub mod browser;

use std::{
    net::IpAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use axum::{
    body::Body as AxumBody,
    extract::Request as AxumRequest,
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use ipnet::IpNet;
use kanidmd_core::{
    CoreHandle,
    config::{Configuration, HttpAddressInfo, ServerRole, TlsConfiguration},
    create_server_core,
};
use rcgen::generate_simple_self_signed;
use reqwest::{Certificate, Client, redirect};
use serde_json::Value;
use tokio::sync::Mutex;
use tracing_forest::ForestLayer;
use tracing_subscriber::{EnvFilter, filter::Directive, prelude::*};
use url::Url;

use crate::server::config::Config;

pub fn kanidm_tracing_filter(default: &str) -> EnvFilter {
    let mut filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default));
    for spec in [
        "kanidmd_core::https::trace=info",
        "kanidmd_core::https::middleware=info",
    ] {
        if let Ok(dir) = spec.parse::<Directive>() {
            filter = filter.add_directive(dir);
        }
    }
    filter
}

#[derive(Debug, Clone)]
pub struct KanidmIdentity {
    pub sub: String,
    pub spn: Option<String>,
    pub groups: Vec<String>,
}

#[derive(Clone)]
pub struct EmbeddedKanidm {
    base_url: Url,
    client: Client,
    handle: Arc<Mutex<Option<CoreHandle>>>,
    domain: String,
    kanidm_cfg: Arc<Configuration>,
}

const MAX_KANIDM_PROXY_BODY: usize = 1024 * 1024;

pub fn is_allowed_kanidm_path(path: &str) -> bool {
    if has_parent_dir_segment(path) {
        return false;
    }
    ["/v1/", "/oauth2/", "/scim/", "/.well-known/"]
        .iter()
        .any(|prefix| path.starts_with(prefix))
        || matches!(path, "/status" | "/oauth2")
}

fn has_parent_dir_segment(path: &str) -> bool {
    path.split('/').any(|seg| {
        let lower = seg.to_ascii_lowercase();
        seg == ".." || lower == "%2e%2e" || lower == ".%2e" || lower == "%2e."
    })
}

impl EmbeddedKanidm {
    pub fn build_kanidm_config(cfg: &Config, tls: TlsConfiguration) -> Result<Configuration> {
        let mut k = Configuration::new_for_test();
        k.address = vec![cfg.kanidm.internal_bind.to_string()];
        k.ldapbindaddress = cfg.kanidm.ldap_listen.map(|a| vec![a.to_string()]);
        k.threads = cfg.kanidm.threads.max(1);
        k.db_path = cfg.kanidm.db_path.clone();
        k.domain = cfg.domain.clone();
        k.origin = Url::parse(&cfg.origin)
            .with_context(|| format!("parsing origin URL {:?}", cfg.origin))?;
        k.role = ServerRole::WriteReplicaNoUI;
        k.http_client_address_info = HttpAddressInfo::XForwardForAllSourcesTrusted;
        k.tls_config = Some(tls);
        if let Some(ref ob) = cfg.kanidm.online_backup {
            if let Some(ref p) = ob.path {
                std::fs::create_dir_all(p)?;
            }
            k.online_backup = Some(kanidmd_core::config::OnlineBackup {
                path: ob.path.clone(),
                schedule: ob.schedule.clone(),
                versions: ob.versions,
                enabled: ob.enabled,
                ..Default::default()
            });
        }
        if let Some(ref sock) = cfg.kanidm.admin_sock {
            if let Some(parent) = sock.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            k.adminbindpath = sock.display().to_string();
        } else {
            let default_dir = cfg
                .kanidm
                .db_path
                .as_deref()
                .and_then(|p| p.parent())
                .map(Path::to_path_buf)
                .unwrap_or_else(std::env::temp_dir);
            std::fs::create_dir_all(&default_dir)?;
            let sock = default_dir.join(format!("gate-kanidm-{}.sock", std::process::id()));
            k.adminbindpath = sock.display().to_string();
        }
        Ok(k)
    }

    pub async fn start(cfg: &Config) -> Result<Self> {
        let _ = tracing_subscriber::registry()
            .with(kanidm_tracing_filter("warn"))
            .with(ForestLayer::sink())
            .try_init();
        let tls_dir = resolve_tls_dir(cfg);
        let (tls_cfg, cert_pem) = ensure_internal_tls(&tls_dir)?;

        if let Some(ref db_path) = cfg.kanidm.db_path
            && let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        let kcfg = Self::build_kanidm_config(cfg, tls_cfg)?;
        let base_url = Url::parse(&format!("https://{}", cfg.kanidm.internal_bind))
            .context("building internal kanidm URL")?;

        let root_cert = Certificate::from_pem(cert_pem.as_bytes())
            .context("parsing internal kanidm TLS certificate")?;
        let client = Client::builder()
            .add_root_certificate(root_cert)
            .redirect(redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .build()
            .context("building internal kanidm HTTP client")?;

        let core_handle = create_server_core(kcfg.clone(), false)
            .await
            .map_err(|()| anyhow!("embedded kanidmd_core failed to start"))?;

        let embedded = Self {
            base_url,
            client,
            handle: Arc::new(Mutex::new(Some(core_handle))),
            domain: cfg.domain.clone(),
            kanidm_cfg: Arc::new(kcfg),
        };

        embedded.wait_ready(Duration::from_secs(20)).await?;
        Ok(embedded)
    }

    async fn wait_ready(&self, timeout: Duration) -> Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        let url = self.base_url.join("status")?;
        loop {
            if let Ok(resp) = self.client.get(url.clone()).send().await
                && resp.status().is_success()
            {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                bail!("embedded kanidmd_core did not become ready at {url}");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    pub fn config(&self) -> &Configuration {
        &self.kanidm_cfg
    }

    pub async fn status_ok(&self) -> bool {
        let Ok(url) = self.base_url.join("status") else {
            return false;
        };
        self.client
            .get(url)
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
    }

    pub async fn shutdown(&self) {
        let mut guard = self.handle.lock().await;
        if let Some(mut handle) = guard.take() {
            handle.shutdown().await;
        }
    }

    /// Validates an incoming Kanidm Bearer token ONLY (never forwards Cookie) via embedded `/v1/self`.
    pub async fn introspect_bearer_only(&self, headers: &HeaderMap) -> Option<KanidmIdentity> {
        let auth = headers.get(axum::http::header::AUTHORIZATION)?;
        let url = self.base_url.join("v1/self").ok()?;
        let resp = self
            .client
            .get(url)
            .header(reqwest::header::AUTHORIZATION, auth.as_bytes())
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let val: Value = resp.json().await.ok()?;
        parse_kanidm_entry(&val, &self.domain)
    }

    pub async fn introspect_cookie_only(&self, headers: &HeaderMap) -> Option<KanidmIdentity> {
        let session = browser::session(headers)?;
        let mut auth = HeaderMap::new();
        auth.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {session}")).ok()?,
        );
        self.introspect_bearer_only(&auth).await
    }

    pub async fn proxy_request(
        &self,
        req: AxumRequest,
        peer_ip: IpAddr,
        trusted_nets: &[IpNet],
    ) -> Response {
        let (parts, body) = req.into_parts();
        if has_parent_dir_segment(parts.uri.path()) {
            return StatusCode::NOT_FOUND.into_response();
        }
        let path_and_query = parts
            .uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");
        if !path_and_query.starts_with('/') {
            return (StatusCode::BAD_REQUEST, "invalid proxy target URI").into_response();
        }
        let target_str = format!(
            "{}{}",
            self.base_url.as_str().trim_end_matches('/'),
            path_and_query
        );
        let Ok(target_url) = Url::parse(&target_str) else {
            return (StatusCode::BAD_REQUEST, "invalid proxy target URI").into_response();
        };
        if target_url.origin() != self.base_url.origin()
            || !is_allowed_kanidm_path(target_url.path())
        {
            return StatusCode::NOT_FOUND.into_response();
        }
        let Ok(method) = reqwest::Method::from_bytes(parts.method.as_str().as_bytes()) else {
            return (StatusCode::BAD_REQUEST, "invalid HTTP method").into_response();
        };

        let body_bytes = match Limited::new(body, MAX_KANIDM_PROXY_BODY).collect().await {
            Ok(collected) => collected.to_bytes(),
            Err(err) => {
                if err.is::<LengthLimitError>() {
                    return (StatusCode::PAYLOAD_TOO_LARGE, "request body too large")
                        .into_response();
                }
                return (StatusCode::BAD_REQUEST, "failed to read request body").into_response();
            }
        };

        let client_ip = oath::proxy::resolve_client_ip(Some(peer_ip), &parts.headers, trusted_nets);
        let discovery = target_url.path().contains("/.well-known/")
            && (target_url.path().contains("openid-configuration")
                || target_url.path().contains("oauth-authorization-server"));
        let mut upstream = self.client.request(method, target_url);
        for (name, value) in &parts.headers {
            if is_hop_by_hop(name.as_str())
                || name.as_str().eq_ignore_ascii_case("x-forwarded-for")
                || name.as_str().eq_ignore_ascii_case("forwarded")
                || name.as_str().eq_ignore_ascii_case("x-real-ip")
            {
                continue;
            }
            if let Ok(rn) = reqwest::header::HeaderName::from_bytes(name.as_str().as_bytes())
                && let Ok(rv) = reqwest::header::HeaderValue::from_bytes(value.as_bytes())
            {
                upstream = upstream.header(rn, rv);
            }
        }
        upstream = upstream.header("x-forwarded-for", client_ip.to_string());
        if !body_bytes.is_empty() {
            upstream = upstream.body(body_bytes);
        }

        let resp = match upstream.send().await {
            Ok(r) => r,
            Err(err) => {
                tracing::error!(error = %err, "embedded kanidm proxy error");
                return (StatusCode::BAD_GATEWAY, "embedded kanidm unavailable").into_response();
            }
        };

        let status =
            StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        let mut out_headers = HeaderMap::new();
        for (name, value) in resp.headers() {
            if is_hop_by_hop(name.as_str()) {
                continue;
            }
            if let Ok(an) = HeaderName::from_bytes(name.as_str().as_bytes())
                && let Ok(av) = HeaderValue::from_bytes(value.as_bytes())
            {
                out_headers.append(an, av);
            }
        }
        let resp_bytes = match resp.bytes().await {
            Ok(b) => b,
            Err(err) => {
                tracing::error!(error = %err, "reading embedded kanidm response");
                return (StatusCode::BAD_GATEWAY, "embedded kanidm stream error").into_response();
            }
        };

        if discovery && status.is_success() {
            let Ok(mut document) = serde_json::from_slice::<Value>(&resp_bytes) else {
                return StatusCode::BAD_GATEWAY.into_response();
            };
            let Ok(endpoint) = self.kanidm_cfg.origin.join("/auth/authorize") else {
                return StatusCode::BAD_GATEWAY.into_response();
            };
            if let Some(value) = document.get_mut("authorization_endpoint") {
                *value = Value::String(endpoint.to_string());
            }
            out_headers.remove("content-length");
            out_headers.remove("etag");
            return (status, out_headers, axum::Json(document)).into_response();
        }
        let mut response = Response::new(AxumBody::from(resp_bytes));
        *response.status_mut() = status;
        *response.headers_mut() = out_headers;
        response
    }
}

pub fn parse_kanidm_entry(entry: &Value, domain: &str) -> Option<KanidmIdentity> {
    let attrs = entry
        .get("youare")
        .unwrap_or(entry)
        .get("attrs")?
        .as_object()?;
    let spn = attrs
        .get("spn")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    let name = attrs
        .get("name")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned)
        .or_else(|| {
            spn.as_deref()
                .map(|s| s.split('@').next().unwrap_or(s).to_owned())
        })?;
    if name.trim().is_empty() {
        return None;
    }
    let suffix = format!("@{domain}");
    let mut groups = Vec::new();
    if let Some(arr) = attrs.get("memberof").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(raw) = item.as_str() {
                let clean = raw.strip_suffix(&suffix).unwrap_or(raw);
                let short = clean.split('@').next().unwrap_or(clean).trim();
                if !short.is_empty() {
                    groups.push(short.to_owned());
                }
            }
        }
    }
    Some(KanidmIdentity {
        sub: name,
        spn,
        groups,
    })
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
    )
}

fn resolve_tls_dir(cfg: &Config) -> PathBuf {
    if let Some(ref dir) = cfg.kanidm.tls_dir {
        return dir.clone();
    }
    if let Some(ref db_path) = cfg.kanidm.db_path
        && let Some(parent) = db_path.parent()
    {
        return parent.join("internal-tls");
    }
    std::env::temp_dir().join(format!("gate-internal-tls-{}", std::process::id()))
}

fn ensure_internal_tls(dir: &Path) -> Result<(TlsConfiguration, String)> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("creating internal TLS dir {}", dir.display()))?;
    let chain = dir.join("chain.pem");
    let key = dir.join("key.pem");

    if chain.exists() && key.exists() {
        let cert_pem = std::fs::read_to_string(&chain)?;
        return Ok((
            TlsConfiguration {
                chain,
                key,
                client_ca: None,
            },
            cert_pem,
        ));
    }

    let cert = generate_simple_self_signed(vec![
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
        "::1".to_owned(),
    ])
    .context("generating internal loopback TLS certificate")?;
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    std::fs::write(&chain, &cert_pem)?;
    std::fs::write(&key, &key_pem)?;
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
    Ok((
        TlsConfiguration {
            chain,
            key,
            client_ca: None,
        },
        cert_pem,
    ))
}
