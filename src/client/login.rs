use anyhow::{Context, Result};
use clap::Subcommand;
use oath::{
    cli::{
        AuthLoginArgs, AuthLogoutArgs, AuthProfileCommand, GlobalArgs, Table, emit_output,
        print_kv, print_whoami_human, run_standard_login, run_standard_logout,
        run_standard_migrate_secrets, run_standard_profile, run_standard_status,
    },
    client::{ApiClient, ServiceDirectory},
};
use serde_json::{Value, json};

use crate::{
    client::{
        config::GATE_APP,
        ssh_key::{self, SshKeyCommand},
        token::{self, TokenCommand},
    },
    server::token::{ServworksClaims, TokenAlg},
};

#[derive(Debug, Subcommand)]
pub enum AuthCommand {
    /// Authenticate and store credentials in XDG state storage
    Login(AuthLoginArgs),
    /// Remove local credentials (and optionally revoke remotely or clear SSO)
    Logout(AuthLogoutArgs),
    /// Show the authenticated identity on the selected server
    Whoami,
    /// Show local auth status, credential backend, and server reachability
    Status,
    /// Manage named server profiles
    Profile {
        #[command(subcommand)]
        command: AuthProfileCommand,
    },
    /// Manage registered SSH keys for `gate auth login --ssh`
    #[command(name = "ssh-key")]
    SshKey {
        #[command(subcommand)]
        command: SshKeyCommand,
    },
    /// Mint, create, list, and revoke cross-service PQ JWS tokens
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    /// Exchange the current Gate token for a scoped single-audience service token
    Exchange {
        #[arg(long = "aud", alias = "audience")]
        audience: String,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long, value_parser = humantime::parse_duration)]
        ttl: Option<std::time::Duration>,
        #[arg(long)]
        alg: Option<TokenAlg>,
        #[arg(long)]
        claims_json: Option<String>,
    },
    /// Test the forward-auth decision endpoint (/api/v1/auth/forward)
    Forward,
    /// Manage the shared Servworks service URL directory (~/.config/servworks/services.toml)
    Service {
        #[command(subcommand)]
        command: ServiceDirCommand,
    },
    /// Move legacy plaintext tokens out of ~/.config into XDG state storage
    #[command(name = "migrate-secrets")]
    MigrateSecrets,
}

#[derive(Debug, Subcommand)]
pub enum ServiceDirCommand {
    /// List configured Servworks service URLs
    #[command(alias = "list")]
    Ls,
    /// Set a service URL in ~/.config/servworks/services.toml
    Set { name: String, url: String },
    /// Sync service URLs and issuer from Gate's /api/v1/auth/services endpoint
    Sync,
}

pub async fn run_auth(global: &GlobalArgs, cmd: AuthCommand) -> Result<()> {
    match cmd {
        AuthCommand::Login(args) => {
            run_standard_login(GATE_APP, global, &args, "servworks-login:gate", true).await
        }
        AuthCommand::Logout(args) => run_standard_logout(GATE_APP, global, &args).await,
        AuthCommand::Whoami => {
            let api = global.api_client(GATE_APP, "gate").await?;
            run_whoami(&api, global).await
        }
        AuthCommand::Status => run_standard_status(GATE_APP, global, "gate").await,
        AuthCommand::Profile { command } => run_standard_profile(GATE_APP, global, &command),
        AuthCommand::SshKey { command } => {
            let api = global.api_client(GATE_APP, "gate").await?;
            ssh_key::run(&api, global, command).await
        }
        AuthCommand::Token { command } => {
            let api = global.api_client(GATE_APP, "gate").await?;
            token::run(&api, global, command).await
        }
        AuthCommand::Exchange {
            audience,
            scope,
            ttl,
            alg,
            claims_json,
        } => {
            let api = global.api_client(GATE_APP, "gate").await?;
            let mut body = json!({
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "audience": audience,
            });
            if let Some(sc) = scope {
                body["scope"] = json!(sc);
            }
            if let Some(d) = ttl {
                body["ttl_seconds"] = json!(d.as_secs());
            }
            if let Some(a) = alg {
                body["alg"] = json!(a.as_str());
            }
            if let Some(raw) = claims_json {
                let parsed: ServworksClaims =
                    serde_json::from_str(&raw).context("parsing --claims-json")?;
                body["claims"] = serde_json::to_value(parsed)?;
            }
            let val = api.post_json("/api/v1/auth/token-exchange", &body).await?;
            emit_output(global, &val, |fmt| {
                print_kv(
                    &[
                        (
                            "Token",
                            val["token"].as_str().unwrap_or_default().to_owned(),
                        ),
                        ("JTI", val["jti"].as_str().unwrap_or("-").to_owned()),
                        ("Alg", val["alg"].as_str().unwrap_or("-").to_owned()),
                        ("Expires in", format!("{}s", val["expires_in"])),
                    ],
                    fmt,
                );
            })
        }
        AuthCommand::Forward => {
            let api = global.api_client(GATE_APP, "gate").await?;
            let resp = api
                .request(reqwest::Method::GET, "/api/v1/auth/forward")?
                .send()
                .await
                .context("calling /api/v1/auth/forward")?;
            let status = resp.status().as_u16();
            let user = resp
                .headers()
                .get("x-forwarded-user")
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
            let groups = resp
                .headers()
                .get("x-forwarded-groups")
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
            let out = json!({
                "status": status,
                "allowed": status == 200,
                "x_forwarded_user": user,
                "x_forwarded_groups": groups,
            });
            emit_output(global, &out, |fmt| {
                print_kv(
                    &[
                        ("Status", status.to_string()),
                        ("Allowed", (status == 200).to_string()),
                        ("User", user.unwrap_or_else(|| "-".into())),
                        ("Groups", groups.unwrap_or_else(|| "-".into())),
                    ],
                    fmt,
                );
            })
        }
        AuthCommand::Service { command } => run_service_dir(global, command).await,
        AuthCommand::MigrateSecrets => run_standard_migrate_secrets(GATE_APP, global),
    }
}

async fn run_service_dir(global: &GlobalArgs, cmd: ServiceDirCommand) -> Result<()> {
    let path = ServiceDirectory::default_path()?;
    match cmd {
        ServiceDirCommand::Ls => {
            let dir = ServiceDirectory::load(&path)?;
            emit_output(global, &dir, |fmt| {
                let mut t = Table::new(&["SERVICE", "URL"]);
                if let Some(ref iss) = dir.issuer {
                    t.row(["issuer", iss.as_str()]);
                }
                for (name, url) in &dir.services {
                    t.row([name.as_str(), url.as_str()]);
                }
                t.print(fmt);
            })
        }
        ServiceDirCommand::Set { name, url } => {
            let mut dir = ServiceDirectory::load(&path)?;
            dir.services
                .insert(name.clone(), url.trim_end_matches('/').to_owned());
            dir.save(&path)?;
            let out = json!({ "service": name, "url": url, "path": path.display().to_string() });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Service", name), ("URL", url)], fmt);
            })
        }
        ServiceDirCommand::Sync => {
            let api = global.api_client(GATE_APP, "gate").await?;
            let val: Value = api.get_json("/api/v1/auth/services").await?;
            let mut dir = ServiceDirectory::load(&path)?;
            if let Some(iss) = val.get("issuer").and_then(Value::as_str) {
                dir.issuer = Some(iss.to_owned());
            }
            if let Some(svcs) = val.get("services").and_then(Value::as_object) {
                for (k, v) in svcs {
                    if let Some(u) = v.as_str() {
                        dir.services.insert(k.clone(), u.to_owned());
                    }
                }
            }
            dir.save(&path)?;
            emit_output(global, &dir, |fmt| {
                let mut t = Table::new(&["SERVICE", "URL"]);
                if let Some(ref iss) = dir.issuer {
                    t.row(["issuer", iss.as_str()]);
                }
                for (name, url) in &dir.services {
                    t.row([name.as_str(), url.as_str()]);
                }
                t.print(fmt);
            })
        }
    }
}

pub async fn run_whoami(api: &ApiClient, global: &GlobalArgs) -> Result<()> {
    let val = api.get_json("/api/v1/auth/whoami").await?;
    emit_output(global, &val, |fmt| print_whoami_human(&val, fmt))
}
