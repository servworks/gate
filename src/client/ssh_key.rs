use std::{io::Read, path::PathBuf};

use anyhow::{Context, Result};
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use serde_json::{Value, json};

use crate::{
    client::{encode_path_segment, http::ApiClient},
    server::token::ServworksClaims,
};

#[derive(Debug, Subcommand)]
pub enum SshKeyCommand {
    /// Register an OpenSSH public key for `gate auth login --ssh`
    #[command(aliases = ["create", "new"])]
    Add {
        name: String,
        /// Path to public key file, or `-` to read from stdin
        pubkey: PathBuf,
        #[arg(long = "aud")]
        audiences: Vec<String>,
        #[arg(long)]
        claims_json: Option<String>,
    },
    /// List registered SSH keys
    #[command(alias = "list")]
    Ls,
    /// Revoke a registered SSH key by ID
    #[command(aliases = ["revoke", "delete", "remove"])]
    Rm { id: String },
}

pub async fn run(api: &ApiClient, global: &GlobalArgs, cmd: SshKeyCommand) -> Result<()> {
    match cmd {
        SshKeyCommand::Add {
            name,
            pubkey,
            audiences,
            claims_json,
        } => {
            let key_text = if pubkey.as_os_str() == "-" {
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf)?;
                buf.trim().to_owned()
            } else {
                std::fs::read_to_string(&pubkey)
                    .with_context(|| format!("reading public key {}", pubkey.display()))?
                    .trim()
                    .to_owned()
            };
            let mut body = json!({ "name": name, "public_key": key_text });
            if !audiences.is_empty() {
                body["audiences"] = json!(audiences);
            }
            if let Some(raw) = claims_json {
                let parsed: ServworksClaims =
                    serde_json::from_str(&raw).context("parsing --claims-json")?;
                body["claims"] = serde_json::to_value(parsed)?;
            }
            let val = api.post_json("/api/v1/auth/ssh-keys", &body).await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        ("ID", val["id"].as_str().unwrap_or("-").to_owned()),
                        ("Name", val["name"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Fingerprint",
                            val["fingerprint"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        SshKeyCommand::Ls => {
            let val = api.get_json("/api/v1/auth/ssh-keys").await?;
            emit_output(global, &val, |fmt| {
                let mut t = Table::new(&["ID", "NAME", "SUBJECT", "FINGERPRINT"]);
                if let Some(arr) = val.get("ssh_keys").and_then(Value::as_array) {
                    for row in arr {
                        t.row([
                            row["id"].as_str().unwrap_or("-"),
                            row["name"].as_str().unwrap_or("-"),
                            row["subject"].as_str().unwrap_or("-"),
                            row["fingerprint"].as_str().unwrap_or("-"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        SshKeyCommand::Rm { id } => {
            let enc = encode_path_segment(&id);
            api.delete(&format!("/api/v1/auth/ssh-keys/{enc}")).await?;
            let out = json!({ "revoked": id });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Revoked SSH key", id)], fmt);
            })
        }
    }
}
