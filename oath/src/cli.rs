//! Shared CLI arguments, output formatting, exit codes, and unified `auth` subcommand helpers.

use std::{io, path::PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, CommandFactory, Subcommand, ValueEnum};
use clap_complete::{Shell, generate};
use reqwest::StatusCode;
use serde::Serialize;
use serde_json::{Value, json};
use url::Url;

use crate::{
    client::{
        ApiClient, ClientApp, ClientConfig, HttpApiError, OathSessionStore, ServerProfile,
        ServiceDirectory, resolve_direct_token, run_device_login, run_ssh_login, run_web_login,
    },
    credentials::{CredentialStore, migrate_legacy_config_secrets},
    token::unix_now,
};

pub const EXIT_OK: i32 = 0;
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_USAGE: i32 = 2;
pub const EXIT_UNAUTHORIZED: i32 = 3;
pub const EXIT_FORBIDDEN: i32 = 4;
pub const EXIT_NOT_FOUND: i32 = 5;
pub const EXIT_CONFLICT: i32 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum OutputFormat {
    #[default]
    Table,
    Json,
    Plain,
}

#[derive(Debug, Clone, Default, Args)]
pub struct GlobalArgs {
    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    pub json: bool,

    /// Output format (table, json, plain)
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Table)]
    pub format: OutputFormat,

    /// Config file path (client or server depending on subcommand)
    #[arg(short = 'f', long, global = true)]
    pub config: Option<PathBuf>,

    /// Named server profile to use
    #[arg(long, global = true)]
    pub server: Option<String>,

    /// Explicit server URL override
    #[arg(long, global = true)]
    pub url: Option<String>,

    /// Explicit bearer token override
    #[arg(long, global = true)]
    pub token: Option<String>,

    /// Suppress non-essential output
    #[arg(short = 'q', long, global = true)]
    pub quiet: bool,

    /// Disable ANSI color output
    #[arg(long, global = true)]
    pub no_color: bool,
}

impl GlobalArgs {
    pub fn effective_format(&self) -> OutputFormat {
        if self.json {
            OutputFormat::Json
        } else {
            self.format
        }
    }

    pub fn is_json(&self) -> bool {
        self.effective_format() == OutputFormat::Json
    }

    pub fn client_config_path(&self, app: ClientApp) -> Result<PathBuf> {
        if let Some(ref p) = self.config {
            return Ok(p.clone());
        }
        app.default_config_path()
    }

    pub fn load_selected(&self, app: ClientApp) -> Result<(String, ServerProfile, PathBuf)> {
        let cfg_path = self.client_config_path(app)?;
        let cfg = ClientConfig::load(&cfg_path)?;
        let (name, prof) = cfg.selected_with_overrides(
            app,
            self.server.as_deref(),
            self.url.as_deref(),
            self.token.as_deref(),
        )?;
        if prof.token.is_some()
            && self.token.is_none()
            && std::env::var(app.env_token())
                .ok()
                .filter(|s| !s.is_empty())
                .is_none()
            && !self.quiet
        {
            eprintln!(
                "warning: legacy plaintext token found in {}; run `{} auth migrate-secrets`",
                cfg_path.display(),
                app.name
            );
        }
        Ok((name, prof, cfg_path))
    }

    pub async fn api_client(&self, app: ClientApp, audience: &str) -> Result<ApiClient> {
        let (name, prof, _) = self.load_selected(app)?;
        ApiClient::from_profile_async(app, &name, &prof, audience).await
    }
}

pub fn exit_code_for_error(err: &anyhow::Error) -> i32 {
    if let Some(http_err) = err.downcast_ref::<HttpApiError>() {
        return match http_err.status {
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => EXIT_USAGE,
            StatusCode::UNAUTHORIZED => EXIT_UNAUTHORIZED,
            StatusCode::FORBIDDEN => EXIT_FORBIDDEN,
            StatusCode::NOT_FOUND => EXIT_NOT_FOUND,
            StatusCode::CONFLICT => EXIT_CONFLICT,
            _ => EXIT_ERROR,
        };
    }
    let msg = format!("{err:#}").to_ascii_lowercase();
    if msg.contains("401 unauthorized") || msg.contains("authentication required") {
        EXIT_UNAUTHORIZED
    } else if msg.contains("403 forbidden") || msg.contains("forbidden:") {
        EXIT_FORBIDDEN
    } else if msg.contains("404 not found") || msg.contains("not found") {
        EXIT_NOT_FOUND
    } else if msg.contains("409 conflict") {
        EXIT_CONFLICT
    } else {
        EXIT_ERROR
    }
}

pub struct Table {
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
}

impl Table {
    pub fn new(headers: &[&str]) -> Self {
        Self {
            headers: headers.iter().map(|s| (*s).to_owned()).collect(),
            rows: Vec::new(),
        }
    }

    pub fn row(&mut self, cells: impl IntoIterator<Item = impl Into<String>>) {
        self.rows.push(cells.into_iter().map(Into::into).collect());
    }

    pub fn render(&self, format: OutputFormat) -> String {
        if self.rows.is_empty() && format == OutputFormat::Plain {
            return String::new();
        }
        if format == OutputFormat::Plain {
            return self
                .rows
                .iter()
                .map(|r| r.join("\t"))
                .collect::<Vec<_>>()
                .join("\n");
        }
        let cols = self.headers.len();
        let mut widths = self.headers.iter().map(String::len).collect::<Vec<_>>();
        for r in &self.rows {
            for (i, cell) in r.iter().enumerate() {
                if i < cols {
                    widths[i] = widths[i].max(cell.len());
                }
            }
        }
        let mut out = String::new();
        for (i, h) in self.headers.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            if i + 1 < cols {
                out.push_str(&format!("{:<width$}", h, width = widths[i]));
            } else {
                out.push_str(h);
            }
        }
        for r in &self.rows {
            out.push('\n');
            for (i, cell) in r.iter().enumerate() {
                if i > 0 {
                    out.push_str("  ");
                }
                if i + 1 < cols && i < widths.len() {
                    out.push_str(&format!("{:<width$}", cell, width = widths[i]));
                } else {
                    out.push_str(cell);
                }
            }
        }
        out
    }

    pub fn print(&self, format: OutputFormat) {
        let rendered = self.render(format);
        if !rendered.is_empty() {
            println!("{rendered}");
        }
    }
}

pub fn print_kv(pairs: &[(&str, String)], format: OutputFormat) {
    if format == OutputFormat::Plain {
        for (k, v) in pairs {
            println!("{k}\t{v}");
        }
        return;
    }
    let width = pairs.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    for (k, v) in pairs {
        println!("{:<width$}  {v}", format!("{k}:"), width = width + 1);
    }
}

pub fn emit_output<T: Serialize>(
    global: &GlobalArgs,
    value: &T,
    human: impl FnOnce(OutputFormat),
) -> Result<()> {
    if global.is_json() {
        println!("{}", serde_json::to_string_pretty(value)?);
    } else if !global.quiet {
        human(global.effective_format());
    }
    Ok(())
}

pub fn print_completions<C: CommandFactory>(bin_name: &str, shell: Shell) {
    let mut cmd = C::command();
    generate(shell, &mut cmd, bin_name, &mut io::stdout());
}

#[derive(Debug, Clone, Args)]
pub struct AuthLoginArgs {
    /// Profile name (default: "default")
    pub name: Option<String>,
    /// Server base URL (optional if configured in services.toml)
    pub url: Option<String>,
    /// Optional token (or `-` to read from stdin)
    pub token: Option<String>,
    /// Authenticate via browser redirect flow
    #[arg(long, conflicts_with_all = ["ssh", "device"])]
    pub web: bool,
    /// Authenticate via SSH key / SSH_AUTH_SOCK challenge-response
    #[arg(long, conflicts_with_all = ["web", "device"])]
    pub ssh: bool,
    /// Authenticate via RFC 8628 device authorization flow
    #[arg(long, conflicts_with_all = ["web", "ssh"])]
    pub device: bool,
    /// SSH identity file (private key or `.pub` for SSH agent signing)
    #[arg(short = 'i', long)]
    pub identity: Option<PathBuf>,
    /// Gate issuer URL for shared SSO token exchange
    #[arg(long)]
    pub issuer: Option<String>,
    /// Allow plain http:// for non-loopback hosts
    #[arg(long)]
    pub insecure_http: bool,
    /// Make this profile the default server
    #[arg(long)]
    pub set_default: bool,
}

#[derive(Debug, Clone, Args)]
pub struct AuthLogoutArgs {
    /// Profile name to log out (defaults to active profile)
    pub name: Option<String>,
    /// Also clear shared Gate SSO session for this profile's issuer
    #[arg(long)]
    pub sso: bool,
    /// Attempt to revoke current token on the server before deleting locally
    #[arg(long)]
    pub revoke: bool,
}

#[derive(Debug, Clone, Subcommand)]
pub enum AuthProfileCommand {
    /// List configured server profiles
    #[command(alias = "list")]
    Ls,
    /// Show details of a server profile
    #[command(alias = "get", alias = "info")]
    Show { name: Option<String> },
    /// Set the default server profile
    Use { name: String },
    /// Remove a server profile and its stored token
    #[command(alias = "delete", alias = "remove")]
    Rm { name: String },
}

pub async fn run_standard_login(
    app: ClientApp,
    global: &GlobalArgs,
    args: &AuthLoginArgs,
    ssh_namespace: &str,
    save_as_sso_issuer: bool,
) -> Result<()> {
    let profile_name = args.name.clone().unwrap_or_else(|| "default".to_owned());
    let raw_url = match args.url.as_deref() {
        Some(u) => u.to_owned(),
        None => {
            let dir = ServiceDirectory::load_default().unwrap_or_default();
            dir.url_for(app.name)
                .map(ToOwned::to_owned)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "server URL required; pass `{} auth login <name> <url>`",
                        app.name
                    )
                })?
        }
    };
    let url = Url::parse(&raw_url).with_context(|| format!("invalid URL {raw_url:?}"))?;
    let base = url.as_str().trim_end_matches('/');

    let token = if args.web {
        Some(run_web_login(&url).await?)
    } else if args.ssh {
        Some(run_ssh_login(&url, ssh_namespace, args.identity.as_deref()).await?)
    } else if args.device {
        let dev_url = Url::parse(&format!("{base}/oauth2/device_authorization"))?;
        let tok_url = Url::parse(&format!("{base}/oauth2/token"))?;
        Some(run_device_login(&dev_url, &tok_url, app.name, Some("openid profile")).await?)
    } else {
        resolve_direct_token(app, args.token.as_deref())?
    };

    let cfg_path = global.client_config_path(app)?;
    let mut cfg = ClientConfig::load(&cfg_path)?;
    let mut profile = ServerProfile::new(url.clone(), None, args.insecure_http)?;
    let effective_issuer = args.issuer.clone().or_else(|| {
        if save_as_sso_issuer {
            Some(base.to_owned())
        } else {
            ServiceDirectory::load_default().ok().and_then(|d| d.issuer)
        }
    });
    profile.issuer = effective_issuer.clone();
    let store = CredentialStore::new(cfg.credential_helper.as_ref());

    if let Some(ref tok) = token {
        store.set_profile_token(app.name, &profile_name, None, tok, Some(base))?;
        if save_as_sso_issuer {
            store.set_issuer_session(base, tok)?;
            OathSessionStore::save_default_jwt(base, tok)?;
        } else if let Some(ref iss) = args.issuer {
            store.set_issuer_session(iss, tok)?;
            OathSessionStore::save_default_jwt(iss, tok)?;
        }
    }

    let make_default = args.set_default || cfg.default_server.is_none();
    cfg.servers.insert(profile_name.clone(), profile);
    if make_default {
        cfg.default_server = Some(profile_name.clone());
    }
    cfg.save(&cfg_path)?;

    let out = json!({
        "profile": profile_name,
        "url": base,
        "default": make_default,
        "authenticated": token.is_some(),
        "credential_store": store.helper_name(),
        "config": cfg_path.display().to_string(),
    });
    emit_output(global, &out, |fmt| {
        print_kv(
            &[
                ("Profile", profile_name.clone()),
                ("URL", base.to_owned()),
                ("Store", store.helper_name().to_owned()),
                ("Config", cfg_path.display().to_string()),
            ],
            fmt,
        );
    })
}

pub async fn run_standard_logout(
    app: ClientApp,
    global: &GlobalArgs,
    args: &AuthLogoutArgs,
) -> Result<()> {
    let cfg_path = global.client_config_path(app)?;
    let cfg = ClientConfig::load(&cfg_path)?;
    let name = args
        .name
        .clone()
        .or_else(|| global.server.clone())
        .or_else(|| cfg.default_server.clone())
        .unwrap_or_else(|| "default".to_owned());
    let prof = cfg.servers.get(&name);
    let helper = prof
        .and_then(|p| p.credential_helper.as_ref())
        .or(cfg.credential_helper.as_ref());
    let store = CredentialStore::new(helper);

    let mut revoked = false;
    if args.revoke
        && let Some(p) = prof
        && let Ok(client) = ApiClient::from_profile_async(app, &name, p, app.name).await
        && let Ok(who) = client.get_json("/api/v1/auth/whoami").await
        && let Some(jti) = who.get("jti").and_then(Value::as_str)
    {
        revoked = client
            .delete(&format!("/api/v1/tokens/{jti}"))
            .await
            .is_ok();
    }

    let removed_profile = store.delete_profile_token(
        app.name,
        &name,
        prof.and_then(|p| p.credential_key.as_deref()),
    )?;
    let mut removed_sso = false;
    if args.sso
        && let Some(iss) = prof.and_then(|p| p.issuer.as_deref()).or_else(|| {
            (app.name == "gate")
                .then(|| prof.map(|p| p.url.as_str()))
                .flatten()
        })
    {
        removed_sso = store.delete_issuer_session(iss)?;
        let _ = OathSessionStore::remove_default(iss);
    }

    let out = json!({
        "profile": name,
        "token_removed": removed_profile,
        "sso_removed": removed_sso,
        "revoked": revoked,
    });
    emit_output(global, &out, |fmt| {
        print_kv(
            &[
                ("Profile", name.clone()),
                ("Token removed", removed_profile.to_string()),
                ("SSO cleared", removed_sso.to_string()),
                ("Revoked", revoked.to_string()),
            ],
            fmt,
        );
    })
}

pub fn run_standard_profile(
    app: ClientApp,
    global: &GlobalArgs,
    cmd: &AuthProfileCommand,
) -> Result<()> {
    let cfg_path = global.client_config_path(app)?;
    let mut cfg = ClientConfig::load(&cfg_path)?;
    match cmd {
        AuthProfileCommand::Ls => {
            let items: Vec<Value> = cfg
                .servers
                .iter()
                .map(|(name, p)| {
                    json!({
                        "name": name,
                        "url": p.url.as_str(),
                        "default": cfg.default_server.as_deref() == Some(name.as_str()),
                        "issuer": p.issuer,
                    })
                })
                .collect();
            emit_output(global, &items, |fmt| {
                let mut t = Table::new(&["NAME", "URL", "DEFAULT", "ISSUER"]);
                for (name, p) in &cfg.servers {
                    t.row([
                        name.as_str(),
                        p.url.as_str(),
                        if cfg.default_server.as_deref() == Some(name.as_str()) {
                            "*"
                        } else {
                            ""
                        },
                        p.issuer.as_deref().unwrap_or("-"),
                    ]);
                }
                t.print(fmt);
            })
        }
        AuthProfileCommand::Show { name } => {
            let key = name
                .as_deref()
                .or(global.server.as_deref())
                .or(cfg.default_server.as_deref())
                .ok_or_else(|| anyhow::anyhow!("no profile specified and no default configured"))?;
            let p = cfg
                .servers
                .get(key)
                .ok_or_else(|| anyhow::anyhow!("server profile {key:?} not found"))?;
            let out = json!({
                "name": key,
                "url": p.url.as_str(),
                "default": cfg.default_server.as_deref() == Some(key),
                "issuer": p.issuer,
                "insecure_http": p.insecure_http,
            });
            emit_output(global, &out, |fmt| {
                print_kv(
                    &[
                        ("Name", key.to_owned()),
                        ("URL", p.url.as_str().to_owned()),
                        (
                            "Default",
                            (cfg.default_server.as_deref() == Some(key)).to_string(),
                        ),
                        ("Issuer", p.issuer.clone().unwrap_or_else(|| "-".into())),
                    ],
                    fmt,
                );
            })
        }
        AuthProfileCommand::Use { name } => {
            cfg.set_default(name)?;
            cfg.save(&cfg_path)?;
            let out = json!({ "default_server": name });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Default profile", name.clone())], fmt);
            })
        }
        AuthProfileCommand::Rm { name } => {
            let prof = cfg.servers.get(name).cloned();
            if !cfg.remove_profile(name) {
                bail!("server profile {name:?} not found");
            }
            cfg.save(&cfg_path)?;
            let store = CredentialStore::new(
                prof.as_ref()
                    .and_then(|p| p.credential_helper.as_ref())
                    .or(cfg.credential_helper.as_ref()),
            );
            let _ = store.delete_profile_token(
                app.name,
                name,
                prof.as_ref().and_then(|p| p.credential_key.as_deref()),
            );
            let out = json!({ "removed": name });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Removed profile", name.clone())], fmt);
            })
        }
    }
}

pub async fn run_standard_status(
    app: ClientApp,
    global: &GlobalArgs,
    audience: &str,
) -> Result<()> {
    let (name, prof, cfg_path) = global.load_selected(app)?;
    let store = CredentialStore::new(prof.credential_helper.as_ref());
    let token = prof.resolved_token_async(app, &name, audience).await?;
    let mut subject = None;
    let mut expires_in: Option<i64> = None;
    let mut reachable = false;
    if let Some(ref tok) = token {
        let (exp, sub) = crate::client::decode_jwt_exp_sub(tok);
        subject = sub;
        expires_in = Some((exp as i64) - (unix_now() as i64));
    }
    if let Ok(client) = ApiClient::from_profile_async(app, &name, &prof, audience).await {
        reachable = client.get_json("/api/v1/auth/whoami").await.is_ok()
            || client.get_json("/healthz").await.is_ok();
    }
    let out = json!({
        "app": app.name,
        "profile": name,
        "url": prof.url.as_str(),
        "issuer": prof.issuer,
        "credential_store": store.helper_name(),
        "config": cfg_path.display().to_string(),
        "authenticated": token.is_some(),
        "subject": subject,
        "expires_in_secs": expires_in,
        "reachable": reachable,
    });
    emit_output(global, &out, |fmt| {
        print_kv(
            &[
                ("App", app.name.to_owned()),
                ("Profile", name),
                ("URL", prof.url.as_str().to_owned()),
                ("Issuer", prof.issuer.unwrap_or_else(|| "-".into())),
                ("Store", store.helper_name().to_owned()),
                ("Subject", subject.unwrap_or_else(|| "anonymous".into())),
                (
                    "Expires",
                    expires_in
                        .map(|s| format!("{s}s"))
                        .unwrap_or_else(|| "-".into()),
                ),
                ("Reachable", reachable.to_string()),
            ],
            fmt,
        );
    })
}

pub fn run_standard_migrate_secrets(app: ClientApp, global: &GlobalArgs) -> Result<()> {
    let cfg_path = global.client_config_path(app)?;
    let cfg = ClientConfig::load(&cfg_path)?;
    let store = CredentialStore::new(cfg.credential_helper.as_ref());
    let report = migrate_legacy_config_secrets(app, &cfg_path, &store)?;
    emit_output(global, &report, |fmt| {
        print_kv(
            &[
                (
                    "Migrated profiles",
                    if report.migrated_profiles.is_empty() {
                        "none".into()
                    } else {
                        report.migrated_profiles.join(", ")
                    },
                ),
                (
                    "Migrated SSO issuers",
                    if report.migrated_issuers.is_empty() {
                        "none".into()
                    } else {
                        report.migrated_issuers.join(", ")
                    },
                ),
                ("Config cleaned", report.config_rewritten.to_string()),
                (
                    "Legacy sessions removed",
                    report.legacy_sessions_removed.to_string(),
                ),
            ],
            fmt,
        );
    })
}

pub fn print_whoami_human(val: &Value, fmt: OutputFormat) {
    let sub = val
        .get("sub")
        .or_else(|| val.get("username"))
        .and_then(Value::as_str)
        .unwrap_or("anonymous")
        .to_owned();
    let admin = val
        .get("admin")
        .or_else(|| val.get("is_admin"))
        .and_then(Value::as_bool)
        .map(|b| b.to_string())
        .unwrap_or_else(|| "false".into());
    let mut rows = vec![("Subject", sub), ("Admin", admin)];
    if let Some(jti) = val.get("jti").and_then(Value::as_str) {
        rows.push(("JTI", jti.to_owned()));
    }
    if let Some(exp) = val.get("exp").and_then(Value::as_u64) {
        rows.push(("Expires", exp.to_string()));
    }
    if let Some(groups) = val.get("groups").and_then(Value::as_array) {
        let joined = groups
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        if !joined.is_empty() {
            rows.push(("Groups", joined));
        }
    }
    print_kv(&rows, fmt);
}
