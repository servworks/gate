use std::time::Duration;

use anyhow::{Context, Result};
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use serde_json::{Value, json};

use crate::{
    client::{encode_path_segment, http::ApiClient},
    server::token::{ServworksClaims, TokenAlg},
};

#[derive(Debug, Subcommand)]
pub enum TokenCommand {
    /// List recorded tokens
    #[command(alias = "list")]
    Ls,
    /// Show one recorded token by jti
    #[command(aliases = ["get", "info", "view"])]
    Show { jti: String },
    /// Create a token for any subject via POST /api/v1/tokens (requires tokens:write)
    #[command(aliases = ["add", "new"])]
    Create {
        #[arg(long)]
        sub: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, value_parser = humantime::parse_duration)]
        ttl: Option<Duration>,
        #[arg(long)]
        alg: Option<TokenAlg>,
        #[arg(long = "aud")]
        audiences: Vec<String>,
        #[arg(long)]
        claims_json: Option<String>,
    },
    /// Mint a cross-service PQ JWS token from the current authenticated session
    Mint {
        #[arg(long)]
        name: Option<String>,
        #[arg(long, value_parser = humantime::parse_duration)]
        ttl: Option<Duration>,
        #[arg(long)]
        alg: Option<TokenAlg>,
        #[arg(long = "aud")]
        audiences: Vec<String>,
        #[arg(long)]
        claims_json: Option<String>,
    },
    /// Revoke a token by jti (updates global denylist and notifies webhooks)
    #[command(aliases = ["rm", "delete", "remove"])]
    Revoke { jti: String },
    /// Revoke all tokens belonging to the current authenticated subject
    #[command(name = "revoke-all")]
    RevokeAll,
    /// Fetch the global revocation denylist feed
    Revocations {
        #[arg(long)]
        since: Option<i64>,
    },
    /// Fetch public verify-only PQ JWKS discovery document
    Jwks,
}

pub async fn run(api: &ApiClient, global: &GlobalArgs, cmd: TokenCommand) -> Result<()> {
    match cmd {
        TokenCommand::Ls => {
            let val = api.get_json("/api/v1/tokens").await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["JTI", "SUBJECT", "NAME", "ALG", "EXPIRES", "REVOKED"]);
                if let Some(arr) = val.get("tokens").and_then(Value::as_array) {
                    for row in arr {
                        t.row([
                            row["jti"].as_str().unwrap_or("-"),
                            row["subject"].as_str().unwrap_or("-"),
                            row["name"].as_str().unwrap_or("-"),
                            row["alg"].as_str().unwrap_or("-"),
                            &row["expires_at"].to_string(),
                            if row["revoked"].as_bool().unwrap_or(false) {
                                "yes"
                            } else {
                                "no"
                            },
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        TokenCommand::Show { jti } => {
            let enc = encode_path_segment(&jti);
            let val = api.get_json(&format!("/api/v1/tokens/{enc}")).await?;
            emit_output(global, &val, |fmt| {
                let revoked_str = if val["revoked"].as_bool().unwrap_or(false) {
                    val["revoked_at"]
                        .as_i64()
                        .map(|t| t.to_string())
                        .unwrap_or_else(|| "yes".into())
                } else {
                    "no".into()
                };
                print_kv(
                    &[
                        ("JTI", val["jti"].as_str().unwrap_or("-").to_owned()),
                        ("Subject", val["subject"].as_str().unwrap_or("-").to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        ("Alg", val["alg"].as_str().unwrap_or("-").to_owned()),
                        ("Expires", val["expires_at"].to_string()),
                        ("Revoked", revoked_str),
                    ],
                    fmt,
                );
            })
        }
        TokenCommand::Create {
            sub,
            name,
            ttl,
            alg,
            audiences,
            claims_json,
        } => {
            let mut body = json!({ "sub": sub });
            if let Some(n) = name {
                body["name"] = json!(n);
            }
            if let Some(d) = ttl {
                body["ttl_seconds"] = json!(d.as_secs());
            }
            if let Some(a) = alg {
                body["alg"] = json!(a.as_str());
            }
            if !audiences.is_empty() {
                body["audiences"] = json!(audiences);
            }
            if let Some(raw) = claims_json {
                let parsed: ServworksClaims =
                    serde_json::from_str(&raw).context("parsing --claims-json")?;
                body["claims"] = serde_json::to_value(parsed)?;
            }
            let val = api.post_json("/api/v1/tokens", &body).await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Token", val["token"].as_str().unwrap_or("-").to_owned()),
                        ("JTI", val["jti"].as_str().unwrap_or("-").to_owned()),
                        ("Subject", val["sub"].as_str().unwrap_or("-").to_owned()),
                        ("Alg", val["alg"].as_str().unwrap_or("-").to_owned()),
                        ("Expires", val["expires_at"].to_string()),
                    ],
                    fmt,
                );
            })
        }
        TokenCommand::Mint {
            name,
            ttl,
            alg,
            audiences,
            claims_json,
        } => {
            let mut body = json!({});
            if let Some(n) = name {
                body["name"] = json!(n);
            }
            if let Some(d) = ttl {
                body["ttl_seconds"] = json!(d.as_secs());
            }
            if let Some(a) = alg {
                body["alg"] = json!(a.as_str());
            }
            if !audiences.is_empty() {
                body["audiences"] = json!(audiences);
            }
            if let Some(raw) = claims_json {
                let parsed: ServworksClaims =
                    serde_json::from_str(&raw).context("parsing --claims-json")?;
                body["claims"] = serde_json::to_value(parsed)?;
            }
            let val = api.post_json("/api/v1/auth/token", &body).await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Token", val["token"].as_str().unwrap_or("-").to_owned()),
                        ("JTI", val["jti"].as_str().unwrap_or("-").to_owned()),
                        ("Subject", val["sub"].as_str().unwrap_or("-").to_owned()),
                        ("Alg", val["alg"].as_str().unwrap_or("-").to_owned()),
                        ("Expires", val["expires_at"].to_string()),
                    ],
                    fmt,
                );
            })
        }
        TokenCommand::Revoke { jti } => {
            let enc = encode_path_segment(&jti);
            api.delete(&format!("/api/v1/tokens/{enc}")).await?;
            let out = json!({ "revoked": jti });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Revoked", jti)], fmt);
            })
        }
        TokenCommand::RevokeAll => {
            let val = api
                .post_json("/api/v1/tokens/revoke-all", &json!({}))
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Subject", val["subject"].as_str().unwrap_or("-").to_owned()),
                        ("Revoked", val["revoked_count"].to_string()),
                    ],
                    fmt,
                );
            })
        }
        TokenCommand::Revocations { since } => {
            let path = match since {
                Some(s) => format!("/api/v1/revocations?since={s}"),
                None => "/api/v1/revocations".into(),
            };
            let val = api.get_json(&path).await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["JTI", "SUBJECT", "REVOKED_AT"]);
                if let Some(arr) = val.get("revoked").and_then(Value::as_array) {
                    for row in arr {
                        t.row([
                            row["jti"].as_str().unwrap_or("-"),
                            row["subject"].as_str().unwrap_or("-"),
                            &row["revoked_at"].to_string(),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        TokenCommand::Jwks => {
            let val = api.get_json("/.well-known/servworks-pq-jwks.json").await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("Issuer", val["issuer"].as_str().unwrap_or("-").to_owned()),
                        (
                            "ML-DSA-65 Key",
                            val["mldsa65_public_key"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
    }
}
