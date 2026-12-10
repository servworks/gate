use std::{io::Read, path::PathBuf};

use anyhow::{Context, Result};
use clap::Subcommand;
use serde_json::json;

use crate::client::http::{ApiClient, print_json};

#[derive(Debug, Subcommand)]
pub enum SshKeyCommand {
    /// Register an OpenSSH public key for `gate login --ssh`
    Add {
        name: String,
        /// Path to public key file, or `-` to read from stdin
        pubkey: PathBuf,
    },
    /// List registered SSH keys
    List,
    /// Revoke a registered SSH key by ID
    Revoke { id: String },
}

pub async fn run(api: &ApiClient, cmd: SshKeyCommand) -> Result<()> {
    match cmd {
        SshKeyCommand::Add { name, pubkey } => {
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
            let val = api
                .post_json(
                    "/api/v1/auth/ssh-keys",
                    &json!({ "name": name, "public_key": key_text }),
                )
                .await?;
            print_json(&val)
        }
        SshKeyCommand::List => {
            let val = api.get_json("/api/v1/auth/ssh-keys").await?;
            print_json(&val)
        }
        SshKeyCommand::Revoke { id } => {
            api.delete(&format!("/api/v1/auth/ssh-keys/{id}")).await?;
            eprintln!("Revoked SSH key {id}");
            Ok(())
        }
    }
}
