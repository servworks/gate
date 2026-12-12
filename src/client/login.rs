use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::Args;
use url::Url;

use crate::client::{
    config::{ClientConfig, GATE_APP, ServerProfile, validate_server_url},
    http::{ApiClient, print_json},
};

#[derive(Debug, Args)]
pub struct LoginArgs {
    /// Profile name for this server
    pub name: String,
    /// Server base URL (e.g. https://auth.servworks.dev)
    pub url: String,
    /// Token value, or `-` to read from stdin
    pub token: Option<String>,
    /// Authenticate via browser passkey/OIDC login flow
    #[arg(long, conflicts_with = "ssh")]
    pub web: bool,
    /// Authenticate via registered SSH key challenge-response
    #[arg(long, conflicts_with = "web")]
    pub ssh: bool,
    /// Path to SSH private key for `--ssh`
    #[arg(long)]
    pub identity: Option<PathBuf>,
    /// Allow plain http:// for non-loopback hosts
    #[arg(long)]
    pub insecure_http: bool,
    /// Set this server profile as the default
    #[arg(long)]
    pub set_default: bool,
}

pub async fn run_login(cfg_path: &Path, args: LoginArgs) -> Result<()> {
    let base_url = Url::parse(&args.url).with_context(|| format!("parsing URL {:?}", args.url))?;
    validate_server_url(&base_url, args.insecure_http)?;

    let token = if args.web {
        Some(oath::client::run_web_login(&base_url).await?)
    } else if args.ssh {
        Some(
            oath::client::run_ssh_login(
                &base_url,
                "servworks-login:gate",
                args.identity.as_deref(),
            )
            .await?,
        )
    } else {
        oath::client::resolve_direct_token(GATE_APP, args.token.as_deref())?
    };

    let mut cfg = ClientConfig::load(cfg_path)?;
    let issuer_key = base_url.as_str().trim_end_matches('/').to_owned();
    let token_for_sso = token.clone();
    let profile = ServerProfile::new(base_url, token, args.insecure_http)?;
    let is_first = cfg.servers.is_empty();
    cfg.servers.insert(args.name.clone(), profile);
    if args.set_default || is_first {
        cfg.default_server = Some(args.name.clone());
    }
    cfg.save(cfg_path)?;
    if let Some(tok) = token_for_sso
        && crate::client::config::default_config_path().ok().as_deref() == Some(cfg_path)
        && let Ok(store_path) = oath::client::OathSessionStore::default_path()
    {
        let (exp, sub) = decode_jwt_exp_sub(&tok);
        let _ =
            oath::client::OathSessionStore::save_session(&store_path, &issuer_key, tok, exp, sub);
    }
    eprintln!(
        "Logged in to server '{}' ({})",
        args.name,
        cfg_path.display()
    );
    Ok(())
}

fn decode_jwt_exp_sub(token: &str) -> (u64, Option<String>) {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let Some(payload_b64) = token.split('.').nth(1) else {
        return (oath::token::unix_now() + 86_400, None);
    };
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(payload_b64) else {
        return (oath::token::unix_now() + 86_400, None);
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return (oath::token::unix_now() + 86_400, None);
    };
    let exp = val
        .get("exp")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| oath::token::unix_now() + 86_400);
    let sub = val
        .get("sub")
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned);
    (exp, sub)
}

pub fn run_use(cfg_path: &Path, name: &str) -> Result<()> {
    let mut cfg = ClientConfig::load(cfg_path)?;
    cfg.set_default(name)?;
    cfg.save(cfg_path)?;
    eprintln!("Switched default server to '{name}'");
    Ok(())
}

pub async fn run_whoami(api: &ApiClient) -> Result<()> {
    let val = api.get_json("/api/v1/auth/whoami").await?;
    print_json(&val)
}
