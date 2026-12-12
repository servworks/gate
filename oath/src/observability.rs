//! Shared observability, logging format, OTLP env, and JSON error envelope helpers.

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
}
