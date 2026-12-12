use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{Router, body::Bytes, http::HeaderMap, routing::post};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use gate::server::{
    AppState,
    config::{
        AuthConfig, Config, DatabaseConfig, ForwardAuthConfig, KanidmConfig, RevocationConfig,
        RevocationWebhookConfig, TokenAuthConfig,
    },
    serve::build_router,
};
use oath::{
    claims::{ServworksClaims, SiloAccess, SiloBucketPermissions},
    client::{OathSessionStore, ServerProfile, TokenExchanger},
    token::{
        REVOCATION_SIGNATURE_HEADER, RevocationFeed, TokenAlg, TokenVerifier,
        generate_mldsa65_keypair_b64, verify_revocation_webhook,
    },
};

#[tokio::test]
async fn jwks_token_exchange_subset_enforcement_and_signed_revocation() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();

    let (seed, _pk) = generate_mldsa65_keypair_b64();
    let mldsa_path = dir.path().join("mldsa65.key");
    std::fs::write(&mldsa_path, &seed).unwrap();

    let wh_secret = "super-secret-revocation-hmac-key";
    let wh_secret_path = dir.path().join("wh.secret");
    std::fs::write(&wh_secret_path, wh_secret).unwrap();

    // Local revocation webhook receiver validating X-Oath-Signature-256.
    type HookLog = Arc<Mutex<Vec<(Option<String>, Vec<u8>)>>>;
    let received: HookLog = Arc::new(Mutex::new(Vec::new()));
    let rec_clone = Arc::clone(&received);
    let wh_app = Router::new().route(
        "/api/v1/internal/revocations",
        post(move |headers: HeaderMap, body: Bytes| {
            let store = Arc::clone(&rec_clone);
            async move {
                let sig = headers
                    .get(REVOCATION_SIGNATURE_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                store.lock().unwrap().push((sig, body.to_vec()));
                StatusCode::NO_CONTENT
            }
        }),
    );
    let wh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wh_addr = wh_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(wh_listener, wh_app).await;
    });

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
        revocation: RevocationConfig {
            webhooks: vec![RevocationWebhookConfig {
                url: format!("http://{wh_addr}/api/v1/internal/revocations"),
                bearer_token_file: None,
                secret_file: Some(wh_secret_path),
            }],
        },
        backup: Default::default(),
        policies: BTreeMap::new(),
    };

    let state = AppState::initialize(cfg).await.unwrap();
    let mut alice_silo = SiloAccess::default();
    alice_silo.buckets.insert(
        "logs".into(),
        SiloBucketPermissions {
            read: true,
            write: false,
            delete: false,
            admin: false,
        },
    );
    let alice_claims = ServworksClaims {
        silo: Some(alice_silo),
        ..Default::default()
    };
    let (alice_jwt, alice_parsed, _) = state
        .token_verifier
        .as_ref()
        .unwrap()
        .issue(
            "alice".into(),
            Duration::from_secs(1800),
            vec!["gate".into(), "silo".into()],
            alice_claims,
            Some(TokenAlg::MlDsa65),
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
    let http = reqwest::Client::new();

    // 1. Dynamic PQ JWKS discovery verifies alice_jwt with ZERO local key files.
    let dynamic_verifier = TokenVerifier::from_materials(
        None,
        None,
        None,
        None,
        Some("https://auth.servworks.dev/".into()),
        Some("silo".into()),
    )
    .unwrap();
    assert!(!dynamic_verifier.has_any_verifier());
    let loaded = dynamic_verifier
        .refresh_jwks(&http, &format!("{base}/.well-known/servworks-pq-jwks.json"))
        .await
        .unwrap();
    assert_eq!(loaded, 1);
    assert_eq!(dynamic_verifier.verify(&alice_jwt).unwrap().sub, "alice");

    // 2. Non-admin caller cannot escalate sibling silo claims on /api/v1/auth/token.
    let escalate_resp = http
        .post(format!("{base}/api/v1/auth/token"))
        .bearer_auth(&alice_jwt)
        .json(&json!({
            "audiences": ["silo"],
            "claims": {
                "silo": {
                    "buckets": {
                        "logs": { "read": true, "write": true }
                    }
                }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(escalate_resp.status(), StatusCode::FORBIDDEN);

    // 3. RFC 8693 token exchange narrows audience to "silo" and caps TTL.
    let exchanger = TokenExchanger::new(
        format!("{base}/api/v1/auth/token-exchange"),
        alice_jwt.clone(),
        "silo",
        Some(300),
    )
    .unwrap();
    let exchanged = exchanger.get_token().await.unwrap();
    let ex_claims = dynamic_verifier.verify(&exchanged).unwrap();
    assert_eq!(ex_claims.sub, "alice");
    assert!(ex_claims.exp <= alice_parsed.exp);
    assert!(ex_claims.aud.unwrap().contains("silo"));

    // Attempting to exchange for an unpermitted audience fails with 403.
    let bad_aud = http
        .post(format!("{base}/api/v1/auth/token-exchange"))
        .json(&json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": alice_jwt,
            "audience": "bank"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_aud.status(), StatusCode::FORBIDDEN);

    // 4. Revoking the exchanged token delivers a signed X-Oath-Signature-256 webhook
    //    and populates GET /api/v1/revocations matching oath::token::RevocationFeed.
    let rev = http
        .delete(format!("{base}/api/v1/tokens/{}", ex_claims.jti))
        .bearer_auth(&alice_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(rev.status(), StatusCode::NO_CONTENT);
    tokio::time::sleep(Duration::from_millis(150)).await;

    {
        let hooks = received.lock().unwrap();
        assert_eq!(hooks.len(), 1);
        let (ref sig, ref body) = hooks[0];
        let sig_str = sig
            .as_deref()
            .expect("expected X-Oath-Signature-256 header");
        assert!(verify_revocation_webhook(
            wh_secret.as_bytes(),
            body,
            sig_str
        ));
        let payload: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(payload["jti"], ex_claims.jti);
    }

    let feed: RevocationFeed = http
        .get(format!("{base}/api/v1/revocations"))
        .bearer_auth(&alice_jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(feed.revoked.iter().any(|e| e.jti == ex_claims.jti));

    // 5. Issuer-keyed SSO session store round-trip.
    let sess_path = dir.path().join("sessions.toml");
    OathSessionStore::save_session(
        &sess_path,
        "https://auth.servworks.dev/",
        exchanged.clone(),
        ex_claims.exp,
        Some("alice".into()),
    )
    .unwrap();
    let loaded_store = OathSessionStore::load(&sess_path).unwrap();
    assert_eq!(
        loaded_store
            .get_valid("https://auth.servworks.dev")
            .unwrap()
            .token,
        exchanged
    );
    let profile =
        ServerProfile::new("http://127.0.0.1:8080".parse().unwrap(), None, false).unwrap();
    assert!(profile.issuer.is_none());

    // 6. Healthz, /health alias, whoami issuer, form-encoded token exchange, and loopback metrics.
    let hz: Value = http
        .get(format!("{base}/healthz"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(hz["status"], "ok");
    assert_eq!(hz["service"], "gate");
    assert!(hz["version"].as_str().is_some_and(|v| !v.is_empty()));

    let h_alias = http.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(h_alias.status(), StatusCode::OK);

    let who: Value = http
        .get(format!("{base}/api/v1/auth/whoami"))
        .bearer_auth(&alice_jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(who["issuer"], "https://auth.servworks.dev/");

    // Form-encoded RFC 8693 token exchange works cleanly.
    let form_ex = http
        .post(format!("{base}/api/v1/auth/token-exchange"))
        .form(&[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", alice_jwt.as_str()),
            ("audience", "silo"),
            ("ttl_seconds", "120"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(form_ex.status(), StatusCode::OK);

    // Non-admin caller cannot register SSH key with escalated audience.
    let escalated_ssh = http
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&alice_jwt)
        .json(&serde_json::json!({
            "name": "esc-key",
            "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@local",
            "audiences": ["warp"],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(escalated_ssh.status(), StatusCode::FORBIDDEN);

    let m_resp = http.get(format!("{base}/metrics")).send().await.unwrap();
    assert_eq!(m_resp.status(), StatusCode::OK);
    let m_body = m_resp.text().await.unwrap();
    assert!(m_body.contains("gate_tokens_minted_total"));
}

#[tokio::test]
async fn s3_backup_upload_supports_static_and_ephemeral_credentials() {
    use axum::{body::Bytes, extract::Path, http::HeaderMap, routing::put};
    use gate::server::backup::{S3BackupConfig, upload_backup_file};

    let dir = tempfile::tempdir().unwrap();
    let backup_file = dir.path().join("kanidm-backup.json");
    std::fs::write(&backup_file, b"{\"backup\":true}").unwrap();

    type CapturedUpload = (String, String, Option<String>, Vec<u8>);
    let captured: Arc<Mutex<Vec<CapturedUpload>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_put = Arc::clone(&captured);

    let mock_app = Router::new()
        .route(
            "/api/v1/auth/s3-credentials",
            post(|headers: HeaderMap| async move {
                assert_eq!(
                    headers.get("authorization").and_then(|v| v.to_str().ok()),
                    Some("Bearer test-oath-token")
                );
                axum::Json(serde_json::json!({
                    "access_key_id": "SILT_EPHEMERAL_KEY",
                    "secret_access_key": "ephemeral-secret-key",
                    "session_token": "ephemeral-sess-tok",
                }))
            }),
        )
        .route(
            "/{bucket}/{*key}",
            put(
                move |Path((bucket, key)): Path<(String, String)>,
                      headers: HeaderMap,
                      body: Bytes| {
                    let cap = Arc::clone(&cap_put);
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let sec = headers
                            .get("x-amz-security-token")
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned);
                        cap.lock().unwrap().push((
                            format!("{bucket}/{key}"),
                            auth,
                            sec,
                            body.to_vec(),
                        ));
                        StatusCode::OK
                    }
                },
            ),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_app).await;
    });

    let ak_path = dir.path().join("ak");
    let sk_path = dir.path().join("sk");
    let tok_path = dir.path().join("tok");
    std::fs::write(&ak_path, "STATIC_AK\n").unwrap();
    std::fs::write(&sk_path, "STATIC_SK\n").unwrap();
    std::fs::write(&tok_path, "test-oath-token\n").unwrap();

    let static_cfg = S3BackupConfig {
        endpoint: format!("http://{addr}"),
        bucket: "backups".into(),
        prefix: "gate".into(),
        region: "us-east-1".into(),
        force_path_style: true,
        access_key_file: Some(ak_path),
        secret_key_file: Some(sk_path),
        credentials_url: None,
        token_file: None,
        ..Default::default()
    };
    upload_backup_file(&static_cfg, &backup_file, "snap-1.json")
        .await
        .unwrap();

    let eph_cfg = S3BackupConfig {
        endpoint: format!("http://{addr}"),
        bucket: "backups".into(),
        prefix: "gate".into(),
        region: "us-east-1".into(),
        force_path_style: true,
        access_key_file: None,
        secret_key_file: None,
        credentials_url: Some(format!("http://{addr}/api/v1/auth/s3-credentials")),
        token_file: Some(tok_path),
        ..Default::default()
    };
    upload_backup_file(&eph_cfg, &backup_file, "snap-2.json")
        .await
        .unwrap();

    let entries = captured.lock().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].0, "backups/gate/snap-1.json");
    assert!(entries[0].1.contains("Credential=STATIC_AK/"));
    assert!(entries[0].2.is_none());
    assert_eq!(entries[0].3, b"{\"backup\":true}");

    assert_eq!(entries[1].0, "backups/gate/snap-2.json");
    assert!(entries[1].1.contains("Credential=SILT_EPHEMERAL_KEY/"));
    assert_eq!(entries[1].2.as_deref(), Some("ephemeral-sess-tok"));
    assert_eq!(entries[1].3, b"{\"backup\":true}");
}

#[tokio::test]
async fn portal_revoke_all_readyz_and_metrics_proxy_guard() {
    let dir = tempfile::tempdir().unwrap();
    let (sk_b64, _pk_b64) = gate::server::token::generate_mldsa65_keypair_b64();
    let key_path = dir.path().join("mldsa65.key");
    std::fs::write(&key_path, format!("{sk_b64}\n")).unwrap();

    let cfg: gate::server::config::Config = toml::from_str(&format!(
        r#"
listen = "127.0.0.1:0"
origin = "https://auth.test"
domain = "auth.test"

[database]
url = "sqlite://{}/gate.db"

[auth.token]
mldsa65-secret-file = "{}"
issuer = "https://auth.test/"
audience = "gate"
"#,
        dir.path().display(),
        key_path.display()
    ))
    .unwrap();
    let state = gate::server::AppState::initialize(cfg).await.unwrap();
    let verifier = state.token_verifier.as_ref().unwrap();
    let (tok1, c1, _) = verifier
        .issue(
            "alice".into(),
            std::time::Duration::from_secs(600),
            vec!["gate".into()],
            gate::server::token::ServworksClaims::default(),
            None,
        )
        .unwrap();
    let (_tok2, c2, _) = verifier
        .issue(
            "alice".into(),
            std::time::Duration::from_secs(600),
            vec!["gate".into()],
            gate::server::token::ServworksClaims::default(),
            None,
        )
        .unwrap();
    gate::server::db::tokens::insert(
        &state.db,
        &c1.jti,
        "t1",
        "alice",
        "ML-DSA-65",
        &["gate".into()],
        c1.exp as i64,
    )
    .await
    .unwrap();
    gate::server::db::tokens::insert(
        &state.db,
        &c2.jti,
        "t2",
        "alice",
        "ML-DSA-65",
        &["gate".into()],
        c2.exp as i64,
    )
    .await
    .unwrap();

    let router = gate::server::serve::build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::new();
    let portal = client
        .get(format!("http://{addr}/portal"))
        .send()
        .await
        .unwrap();
    assert_eq!(portal.status(), reqwest::StatusCode::OK);
    assert!(portal.headers().contains_key("traceparent"));

    let readyz: serde_json::Value = client
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(readyz["status"], "ready");
    assert_eq!(readyz["checks"]["database"], "ok");
    assert!(readyz["version"].as_str().is_some_and(|v| !v.is_empty()));

    let direct_metrics = client
        .get(format!("http://{addr}/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(direct_metrics.status(), reqwest::StatusCode::OK);

    let proxied_metrics = client
        .get(format!("http://{addr}/metrics"))
        .header("x-forwarded-for", "203.0.113.9")
        .send()
        .await
        .unwrap();
    assert_eq!(proxied_metrics.status(), reqwest::StatusCode::FORBIDDEN);

    let rev_all: serde_json::Value = client
        .post(format!("http://{addr}/api/v1/tokens/revoke-all"))
        .bearer_auth(&tok1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rev_all["revoked_count"], 2);
}
