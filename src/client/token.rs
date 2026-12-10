use std::time::Duration;

use anyhow::{Context, Result};
use clap::Subcommand;
use serde_json::json;

use crate::{
    client::http::{ApiClient, print_json},
    server::token::{ServworksClaims, TokenAlg},
};

#[derive(Debug, Subcommand)]
pub enum TokenCommand {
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
    /// List recorded tokens
    List,
    /// Revoke a token by jti (updates global denylist and notifies webhooks)
    Revoke { jti: String },
    /// Fetch the global revocation denylist feed
    Revocations {
        #[arg(long)]
        since: Option<i64>,
    },
    /// Fetch public verify-only PQ JWKS discovery document
    Jwks,
}

pub async fn run(api: &ApiClient, cmd: TokenCommand) -> Result<()> {
    match cmd {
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
            print_json(&val)
        }
        TokenCommand::List => {
            let val = api.get_json("/api/v1/tokens").await?;
            print_json(&val)
        }
        TokenCommand::Revoke { jti } => {
            api.delete(&format!("/api/v1/tokens/{jti}")).await?;
            eprintln!("Revoked token {jti}");
            Ok(())
        }
        TokenCommand::Revocations { since } => {
            let path = match since {
                Some(s) => format!("/api/v1/revocations?since={s}"),
                None => "/api/v1/revocations".into(),
            };
            let val = api.get_json(&path).await?;
            print_json(&val)
        }
        TokenCommand::Jwks => {
            let val = api.get_json("/.well-known/servworks-pq-jwks.json").await?;
            print_json(&val)
        }
    }
}
