use std::{
    collections::BTreeMap,
    io::Write,
    net::SocketAddr,
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

use gate::server::{
    AppState,
    config::{
        AuthConfig, Config, DatabaseConfig, ForwardAuthConfig, KanidmConfig, RevocationConfig,
        TokenAuthConfig,
    },
    serve::build_router,
    token::{ServworksClaims, generate_mldsa65_keypair_b64},
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

fn gate_bin() -> &'static str {
    env!("CARGO_BIN_EXE_gate")
}

fn run_gate(
    xdg_config: &Path,
    xdg_state: &Path,
    xdg_runtime: &Path,
    cfg_path: &Path,
    args: &[&str],
    stdin_data: Option<&str>,
) -> String {
    let mut cmd = Command::new(gate_bin());
    cmd.env("GATE_CONFIG", cfg_path)
        .env("XDG_CONFIG_HOME", xdg_config)
        .env("XDG_STATE_HOME", xdg_state)
        .env("XDG_RUNTIME_DIR", xdg_runtime)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().expect("spawn gate binary");
    if let Some(data) = stdin_data {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(data.as_bytes())
            .unwrap();
    }
    let out = child.wait_with_output().expect("wait gate");
    assert!(
        out.status.success(),
        "gate {:?} failed ({:?})\nstdout: {}\nstderr: {}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8(out.stdout).expect("utf8 stdout")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_end_to_end_login_ssh_policies_tokens_and_rbac() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (seed, pk_b64) = generate_mldsa65_keypair_b64();
    let mldsa_path = dir.path().join("mldsa65.key");
    std::fs::write(&mldsa_path, &seed).unwrap();

    let cfg = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        origin: "https://auth.servworks.dev".into(),
        domain: "auth.servworks.dev".into(),
        allowed_hosts: vec![],
        tls: None,
        database: DatabaseConfig {
            url: format!("sqlite://{}", dir.path().join("gate.db").display()),
        },
        kanidm: KanidmConfig::default(),
        auth: AuthConfig {
            token: Some(TokenAuthConfig {
                mldsa65_secret_file: Some(mldsa_path),
                issuer: Some("https://auth.servworks.dev/".into()),
                audience: Some("gate".into()),
                max_ttl: Duration::from_secs(86400),
                ..TokenAuthConfig::default()
            }),
            proxy: None,
        },
        forward_auth: ForwardAuthConfig::default(),
        revocation: RevocationConfig::default(),
        backup: Default::default(),
        policies: BTreeMap::new(),
    };
    let state = AppState::initialize(cfg).await.unwrap();
    let (admin_jwt, _, _) = state
        .token_verifier
        .as_ref()
        .unwrap()
        .issue(
            "ops".into(),
            Duration::from_secs(3600),
            vec!["gate".into()],
            ServworksClaims {
                admin: true,
                ..ServworksClaims::default()
            },
            None,
        )
        .unwrap();

    // Non-admin with tokens_write and policies_write (must NOT escalate to admin or bank admin)
    let (delegated_jwt, _, _) = state
        .token_verifier
        .as_ref()
        .unwrap()
        .issue(
            "helper".into(),
            Duration::from_secs(3600),
            vec!["gate".into(), "desk".into()],
            ServworksClaims {
                admin: false,
                gate: Some(oath::claims::GateAccess {
                    admin: false,
                    tokens_read: true,
                    tokens_write: true,
                    tokens_revoke: true,
                    policies_read: true,
                    policies_write: true,
                    ..Default::default()
                }),
                desk: Some(oath::claims::DeskAccess {
                    create_project: true,
                    projects: BTreeMap::new(),
                }),
                ..ServworksClaims::default()
            },
            None,
        )
        .unwrap();

    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let base = format!("http://{addr}");
    let xdg_cfg = dir.path().join("xdg_config");
    let xdg_state = dir.path().join("xdg_state");
    let xdg_run = dir.path().join("xdg_run");
    let cli_cfg = xdg_cfg.join("gate/config.toml");

    // 1. Login via stdin, profile use, whoami (--json and human), verify ZERO secrets in config.toml.
    run_gate(
        &xdg_cfg,
        &xdg_state,
        &xdg_run,
        &cli_cfg,
        &["auth", "login", "local", &base, "-", "--set-default"],
        Some(&format!("{admin_jwt}\n")),
    );
    let raw_cfg = std::fs::read_to_string(&cli_cfg).unwrap();
    assert!(
        !raw_cfg.contains(&admin_jwt),
        "token leaked into ~/.config/gate/config.toml!"
    );
    let state_tokens = std::fs::read_to_string(xdg_state.join("oath/tokens.toml")).unwrap();
    assert!(
        state_tokens.contains(&admin_jwt),
        "token must live in XDG_STATE_HOME/oath/tokens.toml"
    );

    run_gate(
        &xdg_cfg,
        &xdg_state,
        &xdg_run,
        &cli_cfg,
        &["auth", "profile", "use", "local"],
        None,
    );
    let who: Value = serde_json::from_str(&run_gate(
        &xdg_cfg,
        &xdg_state,
        &xdg_run,
        &cli_cfg,
        &["--json", "auth", "whoami"],
        None,
    ))
    .unwrap();
    assert_eq!(who["sub"], "ops");
    assert_eq!(who["admin"], true);
    let who_human = run_gate(&xdg_cfg, &xdg_state, &xdg_run, &cli_cfg, &["whoami"], None);
    assert!(who_human.contains("ops"));

    // 2. SSH key register + `gate auth login --ssh` + ls + rm.
    let key_path = dir.path().join("id_ed25519");
    assert!(
        Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-f"])
            .arg(&key_path)
            .status()
            .unwrap()
            .success()
    );
    let pub_path = dir.path().join("id_ed25519.pub");
    let added: Value = serde_json::from_str(&run_gate(
        &xdg_cfg,
        &xdg_state,
        &xdg_run,
        &cli_cfg,
        &[
            "--json",
            "auth",
            "ssh-key",
            "add",
            "dev",
            pub_path.to_str().unwrap(),
        ],
        None,
    ))
    .unwrap();
    let ssh_id = added["id"].as_str().unwrap().to_owned();
    assert!(
        run_gate(
            &xdg_cfg,
            &xdg_state,
            &xdg_run,
            &cli_cfg,
            &["auth", "ssh-key", "ls"],
            None,
        )
        .contains(&ssh_id)
    );
    run_gate(
        &xdg_cfg,
        &xdg_state,
        &xdg_run,
        &cli_cfg,
        &[
            "auth",
            "login",
            "ssh-prof",
            &base,
            "--ssh",
            "--identity",
            key_path.to_str().unwrap(),
        ],
        None,
    );
    let ssh_who: Value = serde_json::from_str(&run_gate(
        &xdg_cfg,
        &xdg_state,
        &xdg_run,
        &cli_cfg,
        &["--json", "--server", "ssh-prof", "auth", "whoami"],
        None,
    ))
    .unwrap();
    assert_eq!(ssh_who["sub"], "ops");
    run_gate(
        &xdg_cfg,
        &xdg_state,
        &xdg_run,
        &cli_cfg,
        &["auth", "ssh-key", "rm", &ssh_id],
        None,
    );

    // 3. Policy CRUD.
    let pol: Value = serde_json::from_str(&run_gate(
        &xdg_cfg,
        &xdg_state,
        &xdg_run,
        &cli_cfg,
        &[
            "--json",
            "policy",
            "set",
            "silo_ops",
            "--description",
            "Silo operators",
            "--aud",
            "silo",
            "--claims-json",
            r#"{"silo":{"create_bucket":true,"buckets":{"*":{"read":true,"write":true,"delete":false,"admin":false}}}}"#,
        ],
        None,
    ))
    .unwrap();
    assert_eq!(pol["group_name"], "silo_ops");
    assert!(
        run_gate(
            &xdg_cfg,
            &xdg_state,
            &xdg_run,
            &cli_cfg,
            &["policy", "ls"],
            None
        )
        .contains("silo_ops")
    );
    let got_pol: Value = serde_json::from_str(&run_gate(
        &xdg_cfg,
        &xdg_state,
        &xdg_run,
        &cli_cfg,
        &["--json", "policy", "show", "silo_ops"],
        None,
    ))
    .unwrap();
    assert_eq!(got_pol["claims"]["silo"]["create_bucket"], true);
    run_gate(
        &xdg_cfg,
        &xdg_state,
        &xdg_run,
        &cli_cfg,
        &["policy", "rm", "silo_ops"],
        None,
    );

    // 4. Token JWKS + mint + show + create + exchange + revoke + revocations + schema.
    let jwks: Value = serde_json::from_str(&run_gate(
        &xdg_cfg,
        &xdg_state,
        &xdg_run,
        &cli_cfg,
        &["--json", "auth", "token", "jwks"],
        None,
    ))
    .unwrap();
    assert_eq!(jwks["mldsa65_public_key"], pk_b64);

    let minted: Value = serde_json::from_str(&run_gate(
        &xdg_cfg,
        &xdg_state,
        &xdg_run,
        &cli_cfg,
        &[
            "--json", "auth", "token", "mint", "--name", "cli-mint", "--ttl", "10m", "--alg",
            "mldsa65", "--aud", "silo", "--aud", "gate",
        ],
        None,
    ))
    .unwrap();
    let jti = minted["jti"].as_str().unwrap().to_owned();
    let shown: Value = serde_json::from_str(&run_gate(
        &xdg_cfg,
        &xdg_state,
        &xdg_run,
        &cli_cfg,
        &["--json", "auth", "token", "show", &jti],
        None,
    ))
    .unwrap();
    assert_eq!(shown["jti"], jti);
    run_gate(
        &xdg_cfg,
        &xdg_state,
        &xdg_run,
        &cli_cfg,
        &["auth", "token", "revoke", &jti],
        None,
    );
    assert!(
        run_gate(
            &xdg_cfg,
            &xdg_state,
            &xdg_run,
            &cli_cfg,
            &["auth", "token", "revocations"],
            None,
        )
        .contains(&jti)
    );

    let exchanged: Value = serde_json::from_str(&run_gate(
        &xdg_cfg,
        &xdg_state,
        &xdg_run,
        &cli_cfg,
        &[
            "--json", "auth", "exchange", "--aud", "desk", "--scope", "readonly",
        ],
        None,
    ))
    .unwrap();
    assert!(exchanged["access_token"].as_str().is_some());

    let schema: Value = serde_json::from_str(&run_gate(
        &xdg_cfg,
        &xdg_state,
        &xdg_run,
        &cli_cfg,
        &["system", "schema"],
        None,
    ))
    .unwrap();
    assert_eq!(schema["openapi"], "3.1.0");

    // 5. RBAC privilege escalation checks via HTTP.
    let http = reqwest::Client::new();
    let esc_token = http
        .post(format!("{base}/api/v1/tokens"))
        .bearer_auth(&delegated_jwt)
        .json(&json!({
            "sub": "evil",
            "claims": { "admin": true }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(esc_token.status(), reqwest::StatusCode::FORBIDDEN);

    let esc_pol = http
        .put(format!("{base}/api/v1/policies/elevated"))
        .bearer_auth(&delegated_jwt)
        .json(&json!({
            "description": "try escalate",
            "admin": true,
            "audiences": ["gate"],
            "claims": { "admin": true }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(esc_pol.status(), reqwest::StatusCode::FORBIDDEN);

    let bad_aud_exchange = http
        .post(format!("{base}/api/v1/auth/token-exchange"))
        .bearer_auth(&delegated_jwt)
        .json(&json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "audience": "bank"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_aud_exchange.status(), reqwest::StatusCode::FORBIDDEN);
}
