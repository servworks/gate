use std::{
    collections::BTreeMap,
    io::Write,
    net::SocketAddr,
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
use serde_json::Value;
use tokio::net::TcpListener;

fn gate_bin() -> &'static str {
    env!("CARGO_BIN_EXE_gate")
}

fn run_gate(cfg_path: &std::path::Path, args: &[&str], stdin_data: Option<&str>) -> String {
    let mut cmd = Command::new(gate_bin());
    cmd.env("GATE_CONFIG", cfg_path)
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
async fn cli_end_to_end_login_ssh_policies_and_tokens() {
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
                default_alg: None,
                hs512_secret_file: None,
                mldsa65_secret_file: Some(mldsa_path),
                mldsa65_pubkey_file: None,
                hs256_secret_file: None,
                issuer: Some("https://auth.servworks.dev/".into()),
                audience: Some("gate".into()),
                require_registered_jti: false,
                default_ttl: Duration::from_secs(3600),
                max_ttl: Duration::from_secs(86400),
            }),
            proxy: None,
        },
        forward_auth: ForwardAuthConfig::default(),
        revocation: RevocationConfig::default(),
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
    let cli_cfg = dir.path().join("client/config.toml");

    // 1. Login via stdin, use, whoami.
    run_gate(
        &cli_cfg,
        &["login", "local", &base, "-", "--set-default"],
        Some(&format!("{admin_jwt}\n")),
    );
    run_gate(&cli_cfg, &["use", "local"], None);
    let who: Value = serde_json::from_str(&run_gate(&cli_cfg, &["whoami"], None)).unwrap();
    assert_eq!(who["sub"], "ops");
    assert_eq!(who["admin"], true);

    // 2. SSH key register + `gate login --ssh` + list + revoke.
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
        &cli_cfg,
        &["ssh-key", "add", "dev", pub_path.to_str().unwrap()],
        None,
    ))
    .unwrap();
    let ssh_id = added["id"].as_str().unwrap().to_owned();
    assert!(run_gate(&cli_cfg, &["ssh-key", "list"], None).contains(&ssh_id));
    run_gate(
        &cli_cfg,
        &[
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
        &cli_cfg,
        &["--server", "ssh-prof", "whoami"],
        None,
    ))
    .unwrap();
    assert_eq!(ssh_who["sub"], "ops");
    run_gate(&cli_cfg, &["ssh-key", "revoke", &ssh_id], None);

    // 3. Policy CRUD.
    let pol: Value = serde_json::from_str(&run_gate(
        &cli_cfg,
        &[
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
    assert!(run_gate(&cli_cfg, &["policy", "list"], None).contains("silo_ops"));
    let got_pol: Value =
        serde_json::from_str(&run_gate(&cli_cfg, &["policy", "get", "silo_ops"], None)).unwrap();
    assert_eq!(got_pol["claims"]["silo"]["create_bucket"], true);
    run_gate(&cli_cfg, &["policy", "delete", "silo_ops"], None);

    // 4. Token JWKS + mint + list + revoke + revocations feed.
    let jwks: Value = serde_json::from_str(&run_gate(&cli_cfg, &["token", "jwks"], None)).unwrap();
    assert_eq!(jwks["mldsa65_public_key"], pk_b64);

    let minted: Value = serde_json::from_str(&run_gate(
        &cli_cfg,
        &[
            "token", "mint", "--name", "cli-mint", "--ttl", "10m", "--alg", "mldsa65", "--aud",
            "silo", "--aud", "gate",
        ],
        None,
    ))
    .unwrap();
    let jti = minted["jti"].as_str().unwrap().to_owned();
    assert!(run_gate(&cli_cfg, &["token", "list"], None).contains(&jti));
    run_gate(&cli_cfg, &["token", "revoke", &jti], None);
    assert!(run_gate(&cli_cfg, &["token", "revocations"], None).contains(&jti));
}
