use anyhow::{Context, Result};
use clap::Subcommand;
use serde_json::json;

use crate::{
    client::http::{ApiClient, print_json},
    server::token::ServworksClaims,
};

#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// List all group -> Servworks claims policies
    List,
    /// Show one group policy
    Get { group: String },
    /// Create or update a group policy
    Set {
        group: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long)]
        admin: bool,
        #[arg(long = "aud")]
        audiences: Vec<String>,
        #[arg(long)]
        claims_json: Option<String>,
    },
    /// Delete a group policy
    Delete { group: String },
}

pub async fn run(api: &ApiClient, cmd: PolicyCommand) -> Result<()> {
    match cmd {
        PolicyCommand::List => {
            let val = api.get_json("/api/v1/policies").await?;
            print_json(&val)
        }
        PolicyCommand::Get { group } => {
            let val = api.get_json(&format!("/api/v1/policies/{group}")).await?;
            print_json(&val)
        }
        PolicyCommand::Set {
            group,
            description,
            admin,
            audiences,
            claims_json,
        } => {
            let claims: ServworksClaims = match claims_json {
                Some(raw) => serde_json::from_str(&raw).context("parsing --claims-json")?,
                None => ServworksClaims::default(),
            };
            let val = api
                .put_json(
                    &format!("/api/v1/policies/{group}"),
                    &json!({
                        "description": description,
                        "admin": admin,
                        "audiences": audiences,
                        "claims": claims,
                    }),
                )
                .await?;
            print_json(&val)
        }
        PolicyCommand::Delete { group } => {
            api.delete(&format!("/api/v1/policies/{group}")).await?;
            eprintln!("Deleted policy for group {group}");
            Ok(())
        }
    }
}
