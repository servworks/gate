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
        ApiClient, ClientApp, ClientConfig, HttpApiError, ServerProfile, ServiceDirectory,
        decode_jwt_jti, resolve_direct_token, run_gate_device_login_with_ttl, run_ssh_login,
        run_web_login, validate_server_url,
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
    #[arg(id = "global_json", long = "json", global = true)]
    pub json: bool,

    /// Output format (table, json, plain)
    #[arg(
        id = "global_format",
        long = "format",
        global = true,
        value_enum,
        default_value_t = OutputFormat::Table
    )]
    pub format: OutputFormat,

    /// Config file path (client or server depending on subcommand)
    #[arg(id = "global_config", short = 'f', long = "config", global = true)]
    pub config: Option<PathBuf>,

    /// Named server profile to use
    #[arg(id = "global_server", long = "server", global = true)]
    pub server: Option<String>,

    /// Explicit server URL override
    #[arg(id = "global_url", long = "url", global = true)]
    pub url: Option<String>,

    /// Explicit bearer token override
    #[arg(id = "global_token", long = "token", global = true)]
    pub token: Option<String>,

    /// Suppress non-essential output
    #[arg(id = "global_quiet", short = 'q', long = "quiet", global = true)]
    pub quiet: bool,

    /// Disable ANSI color output
    #[arg(id = "global_no_color", long = "no-color", global = true)]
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
        let mut widths = self
            .headers
            .iter()
            .map(|h| h.chars().count())
            .collect::<Vec<_>>();
        for r in &self.rows {
            for (i, cell) in r.iter().enumerate() {
                if i < cols {
                    widths[i] = widths[i].max(cell.chars().count());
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
    let width = pairs
        .iter()
        .map(|(k, _)| k.chars().count())
        .max()
        .unwrap_or(0);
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
    let mut buf = Vec::new();
    generate(shell, &mut cmd, bin_name, &mut buf);
    let mut out = io::stdout().lock();
    if let Err(err) = io::Write::write_all(&mut out, &buf)
        && err.kind() != io::ErrorKind::BrokenPipe
    {
        eprintln!("error writing completions: {err}");
    }
}

#[derive(Debug, Clone, Args)]
pub struct AuthLoginArgs {
    /// Profile name (default: "default")
    pub name: Option<String>,
    /// Server base URL (optional if configured in services.toml)
    pub url: Option<String>,
    /// Optional token (or `-` to read from stdin)
    pub token: Option<String>,
    /// Read bearer token from stdin
    #[arg(long, conflicts_with_all = ["web", "ssh", "device"])]
    pub token_stdin: bool,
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
    /// Requested token lifetime for `--device` login (e.g. `1h`, `7d`, `30d`)
    #[arg(long)]
    pub ttl: Option<String>,
    /// Make this profile the default server
    #[arg(long)]
    pub set_default: bool,
}

impl AuthLoginArgs {
    /// Parses `--ttl` (`30d`, `12h`, `45m`, `3600s`, or bare seconds) into seconds.
    pub fn ttl_seconds(&self) -> Result<Option<u64>> {
        match self.ttl.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Ok(Some(parse_ttl_secs(raw)?)),
            None => Ok(None),
        }
    }
}

pub fn parse_ttl_secs(raw: &str) -> Result<u64> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        bail!("ttl cannot be empty");
    }
    let (num_str, mult) = if let Some(v) = s.strip_suffix('w') {
        (v, 7 * 86_400u64)
    } else if let Some(v) = s.strip_suffix('d') {
        (v, 86_400u64)
    } else if let Some(v) = s.strip_suffix('h') {
        (v, 3_600u64)
    } else if let Some(v) = s.strip_suffix('m') {
        (v, 60u64)
    } else if let Some(v) = s.strip_suffix('s') {
        (v, 1u64)
    } else {
        (s.as_str(), 1u64)
    };
    let n: u64 = num_str
        .parse()
        .with_context(|| format!("invalid --ttl duration {raw:?} (expected e.g. 1h, 7d, 30d)"))?;
    if n == 0 {
        bail!("--ttl must be greater than zero");
    }
    n.checked_mul(mult)
        .ok_or_else(|| anyhow::anyhow!("--ttl duration {raw:?} overflows"))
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

fn encode_path_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for b in segment.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

pub async fn run_standard_login(
    app: ClientApp,
    global: &GlobalArgs,
    args: &AuthLoginArgs,
    ssh_namespace: &str,
    save_as_sso_issuer: bool,
) -> Result<()> {
    let env_server = std::env::var(app.env_server())
        .ok()
        .filter(|s| !s.trim().is_empty());
    let profile_name = args
        .name
        .clone()
        .or_else(|| global.server.clone())
        .or(env_server)
        .unwrap_or_else(|| "default".to_owned());
    let env_url = std::env::var(app.env_url())
        .ok()
        .filter(|s| !s.trim().is_empty());
    let raw_url = match args
        .url
        .as_deref()
        .or(global.url.as_deref())
        .or(env_url.as_deref())
    {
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
    validate_server_url(&url, args.insecure_http)?;
    let base = url.as_str().trim_end_matches('/');

    let requested_ttl = args.ttl_seconds()?;
    let single_service_device = args.device && !save_as_sso_issuer;
    let token = if args.web {
        Some(run_web_login(&url).await?)
    } else if args.ssh {
        Some(run_ssh_login(&url, ssh_namespace, args.identity.as_deref()).await?)
    } else if args.device {
        if save_as_sso_issuer {
            Some(run_gate_device_login_with_ttl(&url, app.name, requested_ttl).await?)
        } else {
            let issuer_raw = args
                .issuer
                .clone()
                .or_else(|| {
                    std::env::var("GATE_URL")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                })
                .or_else(|| ServiceDirectory::load_default().ok().and_then(|d| d.issuer))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "--device requires a Gate issuer URL; pass `--issuer <gate-url>` or run `gate auth service sync`"
                    )
                })?;
            let issuer_url = Url::parse(&issuer_raw)
                .with_context(|| format!("invalid Gate issuer URL {issuer_raw:?}"))?;
            validate_server_url(&issuer_url, args.insecure_http)?;
            Some(run_gate_device_login_with_ttl(&issuer_url, app.name, requested_ttl).await?)
        }
    } else if args.token_stdin {
        if args.token.is_some() {
            bail!("--token-stdin cannot be combined with a positional token argument");
        }
        resolve_direct_token(app, Some("-"))?
    } else if args.token.is_some() {
        resolve_direct_token(app, args.token.as_deref())?
    } else if let Some(ref gtok) = global.token
        && !gtok.trim().is_empty()
    {
        Some(gtok.trim().to_owned())
    } else {
        resolve_direct_token(app, None)?
    };

    let cfg_path = global.client_config_path(app)?;
    let mut cfg = ClientConfig::load(&cfg_path)?;
    let mut profile = ServerProfile::new(url.clone(), None, args.insecure_http)?;
    let effective_issuer = if single_service_device {
        None
    } else {
        args.issuer.clone().or_else(|| {
            if save_as_sso_issuer {
                Some(base.to_owned())
            } else {
                ServiceDirectory::load_default().ok().and_then(|d| d.issuer)
            }
        })
    };
    profile.issuer = effective_issuer.clone();
    let store = CredentialStore::new(cfg.credential_helper.as_ref());

    if let Some(ref tok) = token {
        store.set_profile_token(app.name, &profile_name, None, tok, Some(base))?;
        if save_as_sso_issuer {
            store.set_issuer_session(base, tok)?;
        }
    }

    let make_default = args.set_default || cfg.default_server.is_none();
    cfg.servers.insert(profile_name.clone(), profile);
    if make_default {
        cfg.default_server = Some(profile_name.clone());
    }
    cfg.save_for(app, &cfg_path)?;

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
    let env_server = std::env::var(app.env_server())
        .ok()
        .filter(|s| !s.trim().is_empty());
    let name = args
        .name
        .clone()
        .or_else(|| global.server.clone())
        .or(env_server)
        .or_else(|| cfg.default_server.clone())
        .unwrap_or_else(|| "default".to_owned());
    let prof = cfg.servers.get(&name);
    let helper = prof
        .and_then(|p| p.credential_helper.as_ref())
        .or(cfg.credential_helper.as_ref());
    let store = CredentialStore::new(helper);

    let issuer_url = prof
        .and_then(|p| p.issuer.clone())
        .or_else(|| {
            (app.name == "gate").then(|| {
                prof.map(|p| p.url.as_str().to_owned())
                    .or_else(|| global.url.clone())
            })?
        })
        .or_else(|| ServiceDirectory::load_default().ok().and_then(|d| d.issuer));

    let mut revoked = false;
    if args.revoke {
        let mut effective_prof = prof.cloned();
        if let Some(ref url_override) = global.url
            && let Ok(parsed) = Url::parse(url_override)
        {
            let insecure = crate::client::is_loopback_host(parsed.host_str());
            if let Ok(mut p) = ServerProfile::new(parsed, global.token.clone(), insecure) {
                p.credential_helper = helper.cloned();
                effective_prof = Some(p);
            }
        } else if let (Some(p), Some(tok)) = (effective_prof.as_mut(), global.token.as_ref()) {
            p.token = Some(tok.clone());
        }
        if let Some(p) = effective_prof.as_mut()
            && p.credential_helper.is_none()
        {
            p.credential_helper = helper.cloned();
        }

        if let Some(ref p) = effective_prof
            && let Ok(client) = ApiClient::from_profile_async(app, &name, p, app.name).await
            && let Ok(who) = client.get_json("/api/v1/auth/whoami").await
            && let Some(jti) = who.get("jti").and_then(Value::as_str)
        {
            let enc = encode_path_segment(jti);
            revoked = client
                .delete(&format!("/api/v1/tokens/{enc}"))
                .await
                .is_ok();
        }

        if args.sso
            && let Some(ref iss) = issuer_url
            && let Ok(iss_parsed) = Url::parse(iss)
            && validate_server_url(&iss_parsed, prof.is_some_and(|p| p.insecure_http)).is_ok()
        {
            let iss_tok = store
                .get_issuer_session(iss)
                .ok()
                .flatten()
                .map(|r| r.token);
            if let Some(tok) = iss_tok
                && let Ok(iss_client) = ApiClient::from_token(iss_parsed, Some(tok.clone()))
            {
                let jti = match decode_jwt_jti(&tok) {
                    Some(j) => Some(j),
                    None => iss_client
                        .get_json("/api/v1/auth/whoami")
                        .await
                        .ok()
                        .and_then(|w| w.get("jti").and_then(Value::as_str).map(ToOwned::to_owned)),
                };
                if let Some(jti) = jti {
                    let enc = encode_path_segment(&jti);
                    if iss_client
                        .delete(&format!("/api/v1/tokens/{enc}"))
                        .await
                        .is_ok()
                    {
                        revoked = true;
                    }
                }
            }
        }
    }

    let removed_profile = store.delete_profile_token(
        app.name,
        &name,
        prof.and_then(|p| p.credential_key.as_deref()),
    )?;
    let mut removed_sso = false;
    if args.sso
        && let Some(ref iss) = issuer_url
    {
        removed_sso = store.delete_issuer_session(iss)?;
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
            let env_server = std::env::var(app.env_server())
                .ok()
                .filter(|s| !s.trim().is_empty());
            let key = name
                .as_deref()
                .or(global.server.as_deref())
                .or(env_server.as_deref())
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
            cfg.save_for(app, &cfg_path)?;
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
            cfg.save_for(app, &cfg_path)?;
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
    let mut sso_expired = false;
    let mut reachable = false;
    if let Some(ref tok) = token {
        let (exp, sub) = crate::client::decode_jwt_exp_sub(tok);
        subject = sub;
        expires_in = exp.map(|e| (e as i64) - (unix_now() as i64));
    } else if let Some(ref iss) = prof.issuer
        && let Ok(Some(rec)) = store.peek_issuer_session(iss)
    {
        subject = rec.subject;
        expires_in = rec.expires_at.map(|e| (e as i64) - (unix_now() as i64));
        sso_expired = expires_in.is_some_and(|s| s <= 0);
    }
    if let Ok(client) = ApiClient::from_token(prof.url.clone(), token.clone()) {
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
        "sso_expired": sso_expired,
        "subject": subject,
        "expires_in_secs": expires_in,
        "reachable": reachable,
    });
    emit_output(global, &out, |fmt| {
        let expires_display = match expires_in {
            Some(s) if s <= 0 => format!("expired ({s}s; run `gate auth login --device`)"),
            Some(s) => format!("{s}s"),
            None => "-".into(),
        };
        print_kv(
            &[
                ("App", app.name.to_owned()),
                ("Profile", name),
                ("URL", prof.url.as_str().to_owned()),
                ("Issuer", prof.issuer.unwrap_or_else(|| "-".into())),
                ("Store", store.helper_name().to_owned()),
                ("Subject", subject.unwrap_or_else(|| "anonymous".into())),
                ("Expires", expires_display),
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
                ("Config cleaned", report.config_rewritten.to_string()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct DummyCli {
        #[command(flatten)]
        global: GlobalArgs,
        #[command(subcommand)]
        cmd: DummySub,
    }

    #[derive(Debug, Subcommand)]
    enum DummySub {
        Set {
            url: String,
            format: String,
            token: Option<String>,
        },
        Login(AuthLoginArgs),
    }

    #[test]
    fn global_args_ids_do_not_collide_with_subcommand_args() {
        DummyCli::command().debug_assert();
        let parsed = DummyCli::try_parse_from([
            "dummy",
            "--json",
            "set",
            "https://example.test",
            "pem",
            "sub-tok",
        ])
        .unwrap();
        assert!(parsed.global.json);
        match parsed.cmd {
            DummySub::Set { url, format, token } => {
                assert_eq!(url, "https://example.test");
                assert_eq!(format, "pem");
                assert_eq!(token.as_deref(), Some("sub-tok"));
            }
            _ => panic!("expected Set"),
        }
    }

    #[tokio::test]
    async fn run_standard_login_validates_url_before_invoking_flow() {
        let app = ClientApp::new("gate", "GATE");
        let global = GlobalArgs::default();
        let args = AuthLoginArgs {
            name: Some("prod".into()),
            url: Some("http://auth.example.com".into()),
            token: None,
            token_stdin: false,
            web: true,
            ssh: false,
            device: false,
            identity: None,
            issuer: None,
            insecure_http: false,
            ttl: None,
            set_default: false,
        };
        let err = run_standard_login(app, &global, &args, "servworks-login:gate", true)
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("refusing plain http://"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn table_render_uses_char_width_not_byte_len() {
        let mut t = Table::new(&["NAME", "VAL"]);
        t.row(["αβ", "1"]);
        t.row(["ab", "2"]);
        let rendered = t.render(OutputFormat::Table);
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[1].chars().count(), lines[2].chars().count());
    }

    #[test]
    fn parse_ttl_secs_supports_units_and_rejects_zero() {
        assert_eq!(parse_ttl_secs("30d").unwrap(), 30 * 86_400);
        assert_eq!(parse_ttl_secs("2w").unwrap(), 14 * 86_400);
        assert_eq!(parse_ttl_secs("12h").unwrap(), 12 * 3_600);
        assert_eq!(parse_ttl_secs("45m").unwrap(), 45 * 60);
        assert_eq!(parse_ttl_secs("3600").unwrap(), 3600);
        assert!(parse_ttl_secs("0").is_err());
        assert!(parse_ttl_secs("bad").is_err());
    }
}
