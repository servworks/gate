use anyhow::{Context, Result};
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use serde_json::{Value, json};

use crate::{
    client::{encode_path_segment, http::ApiClient},
    server::token::ServworksClaims,
};

#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// List all group -> Servworks claims policies
    #[command(alias = "list")]
    Ls,
    /// Show one group policy
    #[command(aliases = ["get", "info", "view"])]
    Show { group: String },
    /// Create or update a group policy
    #[command(aliases = ["edit", "update"])]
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
    #[command(aliases = ["delete", "remove"])]
    Rm { group: String },
}

pub async fn run(api: &ApiClient, global: &GlobalArgs, cmd: PolicyCommand) -> Result<()> {
    match cmd {
        PolicyCommand::Ls => {
            let val = api.get_json("/api/v1/policies").await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["GROUP", "ADMIN", "AUDIENCES", "DESCRIPTION"]);
                if let Some(arr) = val.get("policies").and_then(Value::as_array) {
                    for row in arr {
                        let auds = row["audiences"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(Value::as_str)
                                    .collect::<Vec<_>>()
                                    .join(",")
                            })
                            .unwrap_or_default();
                        t.row([
                            row["group_name"].as_str().unwrap_or("-"),
                            if row["admin"].as_bool().unwrap_or(false) {
                                "true"
                            } else {
                                "false"
                            },
                            &auds,
                            row["description"].as_str().unwrap_or(""),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        PolicyCommand::Show { group } => {
            let enc = encode_path_segment(&group);
            let val = api.get_json(&format!("/api/v1/policies/{enc}")).await?;
            emit_output(global, &val, |fmt| {
                let auds = val["audiences"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                print_kv(
                    &[
                        (
                            "Group",
                            val["group_name"].as_str().unwrap_or("-").to_owned(),
                        ),
                        ("Admin", val["admin"].as_bool().unwrap_or(false).to_string()),
                        ("Audiences", auds),
                        (
                            "Description",
                            val["description"].as_str().unwrap_or("").to_owned(),
                        ),
                        ("Claims", val["claims"].to_string()),
                    ],
                    fmt,
                );
            })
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
            let enc = encode_path_segment(&group);
            let val = api
                .put_json(
                    &format!("/api/v1/policies/{enc}"),
                    &json!({
                        "description": description,
                        "admin": admin,
                        "audiences": audiences,
                        "claims": claims,
                    }),
                )
                .await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        (
                            "Group",
                            val["group_name"].as_str().unwrap_or("-").to_owned(),
                        ),
                        ("Admin", val["admin"].as_bool().unwrap_or(false).to_string()),
                        (
                            "Description",
                            val["description"].as_str().unwrap_or("").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        PolicyCommand::Rm { group } => {
            let enc = encode_path_segment(&group);
            api.delete(&format!("/api/v1/policies/{enc}")).await?;
            let out = json!({ "deleted": group });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Deleted policy", group)], fmt);
            })
        }
    }
}
