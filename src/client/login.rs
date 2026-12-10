use std::{
    io::{self, IsTerminal, Read, Write},
    net::SocketAddr,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use clap::Args;
use reqwest::{Client, redirect};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use url::Url;

use crate::client::{
    config::{ClientConfig, ServerProfile, validate_server_url},
    http::{ApiClient, parse_json_response, print_json},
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
        Some(run_web_login(&base_url).await?)
    } else if args.ssh {
        Some(run_ssh_login(&base_url, args.identity.as_deref()).await?)
    } else {
        resolve_direct_token(args.token.as_deref())?
    };

    let mut cfg = ClientConfig::load(cfg_path)?;
    let profile = ServerProfile::new(base_url, token, args.insecure_http)?;
    let is_first = cfg.servers.is_empty();
    cfg.servers.insert(args.name.clone(), profile);
    if args.set_default || is_first {
        cfg.default_server = Some(args.name.clone());
    }
    cfg.save(cfg_path)?;
    eprintln!(
        "Logged in to server '{}' ({})",
        args.name,
        cfg_path.display()
    );
    Ok(())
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

fn resolve_direct_token(arg: Option<&str>) -> Result<Option<String>> {
    if let Some(raw) = arg {
        if raw == "-" {
            let mut buf = String::new();
            io::stdin().read_to_string(&mut buf)?;
            let trimmed = buf.trim().to_owned();
            if trimmed.is_empty() {
                bail!("no token read from stdin");
            }
            return Ok(Some(trimmed));
        }
        eprintln!("warning: passing tokens on the command line may expose them in shell history");
        return Ok(Some(raw.trim().to_owned()));
    }
    if let Ok(env_tok) = std::env::var("GATE_TOKEN") {
        let t = env_tok.trim();
        if !t.is_empty() {
            return Ok(Some(t.to_owned()));
        }
    }
    if io::stdin().is_terminal() {
        let entered = read_hidden_line("Token (leave empty for anonymous): ")?;
        if !entered.is_empty() {
            return Ok(Some(entered));
        }
    }
    Ok(None)
}

fn read_hidden_line(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let fd = io::stdin().as_raw_fd();
    let mut orig: libc::termios = unsafe { std::mem::zeroed() };
    let has_tty = unsafe { libc::tcgetattr(fd, &mut orig) } == 0;
    if has_tty {
        let mut no_echo = orig;
        no_echo.c_lflag &= !libc::ECHO;
        unsafe {
            libc::tcsetattr(fd, libc::TCSANOW, &no_echo);
        }
    }
    let mut line = String::new();
    let read_res = io::stdin().read_line(&mut line);
    if has_tty {
        unsafe {
            libc::tcsetattr(fd, libc::TCSANOW, &orig);
        }
        eprintln!();
    }
    read_res?;
    Ok(line.trim().to_owned())
}

async fn run_web_login(base_url: &Url) -> Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_addr: SocketAddr = listener.local_addr()?;
    let mut state_bytes = [0u8; 24];
    rand::fill(&mut state_bytes);
    let state = URL_SAFE_NO_PAD.encode(state_bytes);
    let callback = format!("http://{local_addr}/callback");

    let mut login_url = Url::parse(&format!(
        "{}/api/v1/auth/cli-login",
        base_url.as_str().trim_end_matches('/')
    ))?;
    login_url
        .query_pairs_mut()
        .append_pair("callback", &callback)
        .append_pair("state", &state);

    eprintln!("Open this URL in your browser to authenticate:\n  {login_url}");
    let _ = Command::new("xdg-open").arg(login_url.as_str()).spawn();

    let (mut stream, _) = listener.accept().await?;
    let mut buf = vec![0u8; 4096];
    let n = stream.read(&mut buf).await?;
    let req_line = String::from_utf8_lossy(&buf[..n]);
    let target = req_line
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .ok_or_else(|| anyhow!("malformed callback HTTP request"))?;
    let parsed = Url::parse(&format!("http://127.0.0.1{target}"))?;
    let mut code = None;
    let mut returned_state = None;
    for (k, v) in parsed.query_pairs() {
        if k == "code" {
            code = Some(v.into_owned());
        } else if k == "state" {
            returned_state = Some(v.into_owned());
        }
    }
    let _ = stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nAuthenticated. You may close this tab.\n")
        .await;

    let code = code.ok_or_else(|| anyhow!("missing code in callback"))?;
    if returned_state.as_deref() != Some(state.as_str()) {
        bail!("state mismatch in browser callback");
    }

    let client = Client::builder()
        .redirect(redirect::Policy::none())
        .build()?;
    let resp = client
        .post(format!(
            "{}/api/v1/auth/cli-exchange",
            base_url.as_str().trim_end_matches('/')
        ))
        .json(&json!({ "code": code, "state": state }))
        .send()
        .await?;
    let val: Value = parse_json_response(resp).await?;
    val["token"]
        .as_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| anyhow!("missing token in cli-exchange response"))
}

async fn run_ssh_login(base_url: &Url, identity: Option<&Path>) -> Result<String> {
    let key_path = match identity {
        Some(p) => p.to_path_buf(),
        None => default_ssh_key_path()?,
    };
    let pub_path = PathBuf::from(format!("{}.pub", key_path.display()));
    let public_key = std::fs::read_to_string(&pub_path)
        .with_context(|| format!("reading SSH public key {}", pub_path.display()))?
        .trim()
        .to_owned();

    let client = Client::builder()
        .redirect(redirect::Policy::none())
        .build()?;
    let ch_resp = client
        .post(format!(
            "{}/api/v1/auth/ssh/challenge",
            base_url.as_str().trim_end_matches('/')
        ))
        .json(&json!({}))
        .send()
        .await?;
    let ch_val: Value = parse_json_response(ch_resp).await?;
    let challenge_id = ch_val["challenge_id"]
        .as_str()
        .ok_or_else(|| anyhow!("missing challenge_id"))?;
    let challenge = ch_val["challenge"]
        .as_str()
        .ok_or_else(|| anyhow!("missing challenge"))?;
    let namespace = ch_val["namespace"]
        .as_str()
        .unwrap_or("servworks-login:gate");

    let tmp = tempfile::tempdir()?;
    let msg_path = tmp.path().join("challenge.txt");
    std::fs::write(&msg_path, challenge.as_bytes())?;
    let status = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(&key_path)
        .args(["-n", namespace])
        .arg(&msg_path)
        .status()
        .context("running ssh-keygen -Y sign")?;
    if !status.success() {
        bail!("ssh-keygen -Y sign failed");
    }
    let sig_pem = std::fs::read_to_string(tmp.path().join("challenge.txt.sig"))?;

    let verify_resp = client
        .post(format!(
            "{}/api/v1/auth/ssh/verify",
            base_url.as_str().trim_end_matches('/')
        ))
        .json(&json!({
            "challenge_id": challenge_id,
            "public_key": public_key,
            "signature": sig_pem,
        }))
        .send()
        .await?;
    let val: Value = parse_json_response(verify_resp).await?;
    val["token"]
        .as_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| anyhow!("missing token in ssh/verify response"))
}

fn default_ssh_key_path() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").ok_or_else(|| anyhow!("HOME is not set"))?;
    let ssh_dir = PathBuf::from(home).join(".ssh");
    for candidate in ["id_ed25519", "id_ecdsa", "id_rsa"] {
        let p = ssh_dir.join(candidate);
        if p.exists() {
            return Ok(p);
        }
    }
    bail!("no default SSH key found in ~/.ssh; pass --identity <path>")
}
