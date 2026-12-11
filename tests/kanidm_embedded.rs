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
use serde_json::Value;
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
            enable_ui: false,
            threads: 2,
            service_token_file: None,
            online_backup: None,
        },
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
    assert_eq!(ready_body["kanidm"], "ok");

    // 2. /status proxies transparently to embedded kanidmd_core.
    let status = client.get(format!("{base}/status")).send().await.unwrap();
    assert_eq!(status.status(), StatusCode::OK);

    // 3. /v1/self (unauthenticated) proxies to embedded kanidmd_core and returns 401.
    let self_resp = client.get(format!("{base}/v1/self")).send().await.unwrap();
    assert_eq!(self_resp.status(), StatusCode::UNAUTHORIZED);

    // 4. Clean shutdown of embedded kanidmd_core.
    if let Some(ref kanidm) = state.kanidm {
        kanidm.shutdown().await;
    }
}
