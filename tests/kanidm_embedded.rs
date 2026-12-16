use std::{collections::BTreeMap, net::SocketAddr, time::Duration};

use gate::server::{
    AppState,
    config::{
        AuthConfig, Config, DatabaseConfig, ForwardAuthConfig, KanidmConfig, RevocationConfig,
        TokenAuthConfig,
    },
    serve::build_router,
    token::generate_mldsa65_keypair_b64,
};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn embedded_kanidmd_core_boots_proxies_and_shuts_down_cleanly() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (seed, _pk) = generate_mldsa65_keypair_b64();
    let mldsa_path = dir.path().join("mldsa65.key");
    std::fs::write(&mldsa_path, &seed).unwrap();

    // Pick a free ephemeral loopback port for embedded kanidmd_core.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let kanidm_addr = probe.local_addr().unwrap();
    drop(probe);

    let cfg = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        origin: "https://auth.example.test".into(),
        domain: "auth.example.test".into(),
        allowed_hosts: vec![],
        tls: None,
        database: DatabaseConfig {
            url: format!("sqlite://{}", dir.path().join("gate.db").display()),
        },
        kanidm: KanidmConfig {
            enabled: true,
            db_path: Some(dir.path().join("kanidm.db")),
            internal_bind: kanidm_addr,
            ldap_listen: None,
            admin_sock: Some(dir.path().join("kanidm-admin.sock")),
            tls_dir: Some(dir.path().join("internal-tls")),
            threads: 2,
            service_token_file: None,
            online_backup: None,
        },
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
    let app = build_router(state.clone());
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
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. /readyz confirms BOTH database and embedded kanidmd_core are healthy.
    let ready = client.get(format!("{base}/readyz")).send().await.unwrap();
    assert_eq!(ready.status(), StatusCode::OK);
    let ready_body: Value = ready.json().await.unwrap();
    assert_eq!(ready_body["status"], "ready");
    assert_eq!(ready_body["checks"]["kanidm"], "ok");

    // 2. /status proxies transparently to embedded kanidmd_core.
    let status = client.get(format!("{base}/status")).send().await.unwrap();
    assert_eq!(status.status(), StatusCode::OK);

    // 3. /v1/self (unauthenticated) proxies to embedded kanidmd_core and returns 401.
    let self_resp = client.get(format!("{base}/v1/self")).send().await.unwrap();
    assert_eq!(self_resp.status(), StatusCode::UNAUTHORIZED);

    for path in [
        "/ui/login",
        "/ui/oauth2",
        "/ui/apps",
        "/pkg/style.js",
        "/manifest.webmanifest",
        "/portal",
    ] {
        let response = client.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
    let browser = |op: &str| {
        client
            .post(format!("{base}/api/v1/browser/{op}"))
            .header("origin", "https://auth.example.test")
            .header("x-gate-browser", "1")
    };
    let foreign = client
        .post(format!("{base}/api/v1/browser/login"))
        .header("origin", "https://other.example.test")
        .header("x-gate-browser", "1")
        .json("idm_admin")
        .send()
        .await
        .unwrap();
    assert_eq!(foreign.status(), StatusCode::FORBIDDEN);
    let no_step = browser("step")
        .json(&json!({"begin":"password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(no_step.status(), StatusCode::UNAUTHORIZED);

    let config_file = dir.path().join("test.toml");
    std::fs::write(
        &config_file,
        format!(
            r#"
domain="auth.example.test"
origin="https://auth.example.test"
listen="127.0.0.1:8443"
[database]
url="sqlite://{}/gate.db"
[kanidm]
enabled=true
admin-sock="{}/kanidm-admin.sock"
[auth.token]
mldsa65-secret-file="{}/mldsa65.key"
issuer="https://auth.servworks.dev/"
audience="gate"
"#,
            dir.path().display(),
            dir.path().display(),
            dir.path().display()
        ),
    )
    .unwrap();
    let recovery = std::process::Command::new(env!("CARGO_BIN_EXE_gate"))
        .args([
            "admin",
            "kanidm",
            "recover-account",
            "idm_admin",
            "--json",
            "-f",
        ])
        .arg(&config_file)
        .output()
        .unwrap();
    assert!(recovery.status.success());
    let fixture: Value = serde_json::from_slice(&recovery.stdout).unwrap();
    let login = browser("login").json("idm_admin").send().await.unwrap();
    assert!(login.status().is_success());
    let extract = |response: &reqwest::Response, name: &str| {
        let value = response
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|c| c.starts_with(name))
            .unwrap();
        assert!(value.contains("Secure; HttpOnly; SameSite=Lax") && !value.contains("Domain="));
        value.split(';').next().unwrap().to_string()
    };
    let step = extract(&login, "__Host-gate-step=");
    let begin = browser("step")
        .header("cookie", step)
        .json(&json!({"begin":"password"}))
        .send()
        .await
        .unwrap();
    let step = extract(&begin, "__Host-gate-step=");
    let success = browser("step")
        .header("cookie", step)
        .json(&json!({"cred":{"password":fixture["password"]}}))
        .send()
        .await
        .unwrap();
    let session = extract(&success, "__Host-gate-id=");
    assert!(success.json::<Value>().await.unwrap() == json!({"success":true}));
    let who = client
        .get(format!("{base}/api/v1/auth/whoami"))
        .header("cookie", &session)
        .send()
        .await
        .unwrap();
    assert_eq!(who.json::<Value>().await.unwrap()["sub"], "idm_admin");
    let out = browser("logout")
        .header("cookie", session)
        .json(&Value::Null)
        .send()
        .await
        .unwrap();
    assert!(out.status().is_success());
    assert!(extract(&out, "__Host-gate-id=").ends_with('='));

    if let Some(ref kanidm) = state.kanidm {
        kanidm.shutdown().await;
    }
}
