//! Shared observability, logging format, `/readyz`, `/metrics` loopback guard, W3C `traceparent`, OTLP, and JSON error envelope helpers.

use std::collections::BTreeMap;
use std::net::IpAddr;

use rand::Rng;
use serde::{Deserialize, Serialize};

/// Canonical structured log format selected via `<PREFIX>_LOG_FORMAT` (or legacy `<PREFIX>_JSON_LOGS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Pretty,
    Json,
}

/// Resolves log format from `<PREFIX>_LOG_FORMAT` (`json` | `pretty`), falling back to `<PREFIX>_JSON_LOGS`.
pub fn resolve_log_format(env_prefix: &str) -> LogFormat {
    let fmt_key = format!("{env_prefix}_LOG_FORMAT");
    if let Ok(val) = std::env::var(&fmt_key) {
        if val.trim().eq_ignore_ascii_case("json") {
            return LogFormat::Json;
        }
        return LogFormat::Pretty;
    }
    let legacy_key = format!("{env_prefix}_JSON_LOGS");
    if let Ok(val) = std::env::var(&legacy_key)
        && matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "json"
        )
    {
        return LogFormat::Json;
    }
    LogFormat::Pretty
}

/// Returns optional OTLP gRPC endpoint from `<PREFIX>_OTLP_ENDPOINT` (or `OTEL_EXPORTER_OTLP_ENDPOINT`).
pub fn otlp_endpoint(env_prefix: &str) -> Option<String> {
    let key = format!("{env_prefix}_OTLP_ENDPOINT");
    std::env::var(&key)
        .ok()
        .or_else(|| std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Uniform JSON API error envelope (`UNIFIED_INTERFACES.md §9`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    pub error: String,
    pub message: String,
}

impl ErrorEnvelope {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            error: code.into(),
            message: message.into(),
        }
    }
}

/// Uniform `/readyz` response envelope across Servworks services.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadyzResponse {
    pub status: String,
    pub service: String,
    pub version: String,
    pub checks: BTreeMap<String, String>,
}

impl ReadyzResponse {
    pub fn new(
        service: impl Into<String>,
        version: impl Into<String>,
        checks: BTreeMap<String, String>,
    ) -> (bool, Self) {
        let ready = checks.values().all(|v| v == "ok");
        let resp = Self {
            status: if ready { "ready" } else { "degraded" }.into(),
            service: service.into(),
            version: version.into(),
            checks,
        };
        (ready, resp)
    }
}

/// Returns `true` only when `peer` is a direct loopback client (no `X-Forwarded-For` / `Forwarded` headers).
#[cfg(feature = "http")]
pub fn is_direct_loopback(peer: Option<IpAddr>, headers: &http::HeaderMap) -> bool {
    let Some(ip) = peer else {
        return false;
    };
    if !ip.to_canonical().is_loopback() {
        return false;
    }
    !headers.contains_key("x-forwarded-for") && !headers.contains_key("forwarded")
}

/// W3C Trace Context (`traceparent`) value (`00-<trace_id>-<parent_id>-<flags>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceContext {
    pub trace_id: String,
    pub parent_id: String,
    pub flags: u8,
}

impl TraceContext {
    /// Generates a new root W3C `traceparent` context with sampled flag `01`.
    pub fn new_root() -> Self {
        let mut trace_bytes = [0u8; 16];
        let mut span_bytes = [0u8; 8];
        rand::rng().fill_bytes(&mut trace_bytes);
        rand::rng().fill_bytes(&mut span_bytes);
        if trace_bytes == [0u8; 16] {
            trace_bytes[15] = 1;
        }
        if span_bytes == [0u8; 8] {
            span_bytes[7] = 1;
        }
        Self {
            trace_id: hex::encode(trace_bytes),
            parent_id: hex::encode(span_bytes),
            flags: 1,
        }
    }

    /// Parses a W3C `traceparent` header value (`00-<32hex>-<16hex>-<2hex>`).
    pub fn parse(raw: &str) -> Option<Self> {
        let parts: Vec<&str> = raw.trim().split('-').collect();
        if parts.len() != 4 || parts[0] != "00" {
            return None;
        }
        let trace_id = parts[1].to_ascii_lowercase();
        let parent_id = parts[2].to_ascii_lowercase();
        if trace_id.len() != 32
            || parent_id.len() != 16
            || !trace_id.bytes().all(|b| b.is_ascii_hexdigit())
            || !parent_id.bytes().all(|b| b.is_ascii_hexdigit())
            || trace_id.bytes().all(|b| b == b'0')
            || parent_id.bytes().all(|b| b == b'0')
        {
            return None;
        }
        let flags = u8::from_str_radix(parts[3], 16).ok()?;
        Some(Self {
            trace_id,
            parent_id,
            flags,
        })
    }

    /// Creates a child span context preserving `trace_id` and `flags`.
    pub fn child(&self) -> Self {
        let mut span_bytes = [0u8; 8];
        rand::rng().fill_bytes(&mut span_bytes);
        if span_bytes == [0u8; 8] {
            span_bytes[7] = 1;
        }
        Self {
            trace_id: self.trace_id.clone(),
            parent_id: hex::encode(span_bytes),
            flags: self.flags,
        }
    }

    /// Formats as a canonical W3C `traceparent` header value.
    pub fn to_header_value(&self) -> String {
        format!("00-{}-{}-{:02x}", self.trace_id, self.parent_id, self.flags)
    }

    /// Extracts an incoming `traceparent` header or starts a fresh root trace context.
    #[cfg(feature = "http")]
    pub fn from_headers_or_new(headers: &http::HeaderMap) -> Self {
        headers
            .get("traceparent")
            .and_then(|v| v.to_str().ok())
            .and_then(Self::parse)
            .unwrap_or_else(Self::new_root)
    }
}

/// Optional OpenTelemetry OTLP gRPC tracer provider when compiled with feature `otlp`.
#[cfg(feature = "otlp")]
pub fn build_otlp_tracer_provider(
    service_name: &str,
    env_prefix: &str,
) -> anyhow::Result<Option<opentelemetry_sdk::trace::SdkTracerProvider>> {
    use opentelemetry_otlp::WithExportConfig;
    use opentelemetry_sdk::{Resource, trace::SdkTracerProvider};

    let Some(endpoint) = otlp_endpoint(env_prefix) else {
        return Ok(None);
    };
    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_tonic()
        .with_endpoint(endpoint)
        .build()?;
    let provider = SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_resource(
            Resource::builder()
                .with_service_name(service_name.to_owned())
                .build(),
        )
        .build();
    Ok(Some(provider))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_envelope_serializes_standard_shape() {
        let env = ErrorEnvelope::new("unauthorized", "missing bearer token");
        let val = serde_json::to_value(&env).unwrap();
        assert_eq!(val["error"], "unauthorized");
        assert_eq!(val["message"], "missing bearer token");
    }

    #[test]
    fn traceparent_roundtrip_and_child_propagation() {
        let root = TraceContext::new_root();
        let hdr = root.to_header_value();
        let parsed = TraceContext::parse(&hdr).unwrap();
        assert_eq!(parsed, root);
        let child = parsed.child();
        assert_eq!(child.trace_id, root.trace_id);
        assert_ne!(child.parent_id, root.parent_id);
        assert!(
            TraceContext::parse("00-00000000000000000000000000000000-0102030405060708-01")
                .is_none()
        );
    }

    #[cfg(feature = "http")]
    #[test]
    fn direct_loopback_rejects_forwarded_headers() {
        let mut hdrs = http::HeaderMap::new();
        let lo = Some("127.0.0.1".parse().unwrap());
        assert!(is_direct_loopback(lo, &hdrs));
        hdrs.insert("x-forwarded-for", http::HeaderValue::from_static("1.2.3.4"));
        assert!(!is_direct_loopback(lo, &hdrs));
    }

    #[test]
    fn readyz_response_tracks_checks() {
        let mut checks = BTreeMap::new();
        checks.insert("database".into(), "ok".into());
        let (ok, resp) = ReadyzResponse::new("gate", "0.4.0", checks);
        assert!(ok);
        assert_eq!(resp.status, "ready");
    }
}
