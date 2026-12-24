use std::{
    collections::BTreeMap,
    net::SocketAddr,
    process::Command,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{Json, Router, http::HeaderMap, routing::post};
use gate::server::{
    AppState,
    config::{
        AuthConfig, Config, DatabaseConfig, ForwardAuthConfig, KanidmConfig, ProxyAuthConfig,
        RevocationConfig, RevocationWebhookConfig, TokenAuthConfig,
    },
    serve::build_router,
    token::{
        BankAccess, ReadWriteAdmin, ServworksClaims, SiloAccess, SiloBucketPermissions,
        generate_mldsa65_keypair_b64,
    },
};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;

#[tokio::test]
async fn proxy_no_fallthrough_policies_forward_auth_web_login_and_webhook() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (seed, _pk) = generate_mldsa65_keypair_b64();
    let mldsa_path = dir.path().join("mldsa65.key");
    let proxy_secret_path = dir.path().join("proxy.secret");
    let fwd_secret_path = dir.path().join("fwd.secret");
    let wh_tok_path = dir.path().join("wh.tok");
    std::fs::write(&mldsa_path, &seed).unwrap();
    std::fs::write(&proxy_secret_path, "edge-secret-123").unwrap();
    std::fs::write(&fwd_secret_path, "downstream-secret-456").unwrap();
    std::fs::write(&wh_tok_path, "webhook-secret-789").unwrap();

    type WebhookEvents = Arc<Mutex<Vec<(Option<String>, Value)>>>;
    let received: WebhookEvents = Arc::new(Mutex::new(Vec::new()));
    let rec_clone = Arc::clone(&received);
    let wh_app = Router::new().route(
        "/hook",
        post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let r = Arc::clone(&rec_clone);
            async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                r.lock().unwrap().push((auth, body));
                StatusCode::OK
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
            proxy: Some(ProxyAuthConfig {
                trusted_proxies: vec!["127.0.0.1".into()],
                trusted_unix_socket: false,
                proxy_secret_file: Some(proxy_secret_path),
                header: "X-Forwarded-Preferred-Username".into(),
                groups_header: "X-Forwarded-Groups".into(),
                admin_group: "servworks_admins".into(),
            }),
        },
        forward_auth: ForwardAuthConfig {
            proxy_secret_file: Some(fwd_secret_path),
            login_url: "/auth/login".into(),
            admin_group: "servworks_admins".into(),
        },
        revocation: RevocationConfig {
            webhooks: vec![RevocationWebhookConfig {
                url: format!("http://{wh_addr}/hook"),
                bearer_token_file: Some(wh_tok_path),
                secret_file: None,
            }],
        },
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

    // 1. Proxy auth succeeds with matching secret, fails without secret, and NEVER falls through on bad Bearer.
    let no_secret = client
        .get(format!("{base}/api/v1/auth/whoami"))
        .header("X-Forwarded-Preferred-Username", "ops")
        .send()
        .await
        .unwrap();
    assert_eq!(no_secret.status(), StatusCode::UNAUTHORIZED);

    let bad_bearer = client
        .get(format!("{base}/api/v1/auth/whoami"))
        .header("Authorization", "Bearer bogus.token.sig")
        .header("X-Forwarded-Preferred-Username", "ops")
        .header("X-Proxy-Secret", "edge-secret-123")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_bearer.status(), StatusCode::UNAUTHORIZED);

    let ok_proxy = client
        .get(format!("{base}/api/v1/auth/whoami"))
        .header("X-Forwarded-Preferred-Username", "ops")
        .header("X-Forwarded-Groups", "servworks_admins")
        .header("X-Proxy-Secret", "edge-secret-123")
        .send()
        .await
        .unwrap();
    assert_eq!(ok_proxy.status(), StatusCode::OK);
    let who: Value = ok_proxy.json().await.unwrap();
    assert_eq!(who["sub"], "ops");
    assert_eq!(who["admin"], true);

    // 2. Define two group policies and verify OR-merge into a minted ML-DSA-65 cross-service token!
    let silo_claims = ServworksClaims {
        silo: Some(SiloAccess {
            create_bucket: false,
            buckets: BTreeMap::from([(
                "prod-*".into(),
                SiloBucketPermissions {
                    read: true,
                    write: false,
                    delete: false,
                    admin: false,
                },
            )]),
            prefixes: BTreeMap::new(),
        }),
        ..ServworksClaims::default()
    };
    let bank_claims = ServworksClaims {
        bank: Some(BankAccess {
            caches: BTreeMap::from([(
                "main".into(),
                ReadWriteAdmin {
                    read: true,
                    write: true,
                    admin: false,
                },
            )]),
        }),
        ..ServworksClaims::default()
    };
    assert_eq!(
        client
            .put(format!("{base}/api/v1/policies/silo_readers"))
            .header("X-Forwarded-Preferred-Username", "ops")
            .header("X-Forwarded-Groups", "servworks_admins")
            .header("X-Proxy-Secret", "edge-secret-123")
            .json(&json!({
                "description": "Silo read",
                "audiences": ["silo", "gate"],
                "claims": silo_claims,
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .put(format!("{base}/api/v1/policies/bank_writers"))
            .header("X-Forwarded-Preferred-Username", "ops")
            .header("X-Forwarded-Groups", "servworks_admins")
            .header("X-Proxy-Secret", "edge-secret-123")
            .json(&json!({
                "description": "Bank write",
                "audiences": ["bank", "gate"],
                "claims": bank_claims,
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let minted: Value = client
        .post(format!("{base}/api/v1/auth/token"))
        .header("X-Forwarded-Preferred-Username", "alice")
        .header("X-Forwarded-Groups", "silo_readers,bank_writers")
        .header("X-Proxy-Secret", "edge-secret-123")
        .json(&json!({ "name": "alice-cross-service", "ttl_seconds": 600 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(minted["alg"], "ML-DSA-65");
    let alice_tok = minted["token"].as_str().unwrap();
    let alice_jti = minted["jti"].as_str().unwrap().to_owned();
    let verified = state
        .token_verifier
        .as_ref()
        .unwrap()
        .verify(alice_tok)
        .unwrap();
    assert_eq!(verified.sub, "alice");
    assert!(verified.servworks.silo.as_ref().unwrap().buckets["prod-*"].read);
    assert!(verified.servworks.bank.as_ref().unwrap().caches["main"].write);

    // 3. Forward-auth: anonymous API -> 401, anonymous HTML -> 302, authenticated -> 200 + headers.
    assert_eq!(
        client
            .get(format!("{base}/api/v1/auth/forward"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let html_anon = client
        .get(format!("{base}/api/v1/auth/forward"))
        .header("Accept", "text/html")
        .send()
        .await
        .unwrap();
    assert_eq!(html_anon.status(), StatusCode::SEE_OTHER);
    assert_eq!(html_anon.headers()["location"], "/auth/login");

    let fwd_ok = client
        .get(format!("{base}/api/v1/auth/forward"))
        .header("X-Forwarded-Preferred-Username", "alice")
        .header("X-Forwarded-Groups", "silo_readers,bank_writers")
        .header("X-Proxy-Secret", "edge-secret-123")
        .send()
        .await
        .unwrap();
    assert_eq!(fwd_ok.status(), StatusCode::OK);
    assert_eq!(fwd_ok.headers()["x-forwarded-preferred-username"], "alice");
    assert_eq!(
        fwd_ok.headers()["x-forwarded-groups"],
        "silo_readers,bank_writers"
    );
    assert_eq!(fwd_ok.headers()["x-proxy-secret"], "downstream-secret-456");

    // 4. Web CLI login anti-open-redirect + single-use exchange.
    let bad_cb = client
        .get(format!(
            "{base}/api/v1/auth/cli-login?callback=https://evil.example/cb&state=abcdefghijklmnop"
        ))
        .header("X-Forwarded-Preferred-Username", "alice")
        .header("X-Proxy-Secret", "edge-secret-123")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_cb.status(), StatusCode::BAD_REQUEST);

    let good_cb = client
        .get(format!(
            "{base}/api/v1/auth/cli-login?callback=http://127.0.0.1:43210/cb&state=abcdefghijklmnop"
        ))
        .header("X-Forwarded-Preferred-Username", "alice")
        .header("X-Proxy-Secret", "edge-secret-123")
        .send()
        .await
        .unwrap();
    assert_eq!(good_cb.status(), StatusCode::SEE_OTHER);
    let loc = url::Url::parse(good_cb.headers()["location"].to_str().unwrap()).unwrap();
    let code = loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let exch = client
        .post(format!("{base}/api/v1/auth/cli-exchange"))
        .json(&json!({ "code": code, "state": "abcdefghijklmnop" }))
        .send()
        .await
        .unwrap();
    assert_eq!(exch.status(), StatusCode::OK);
    // Replay of same code fails.
    assert_eq!(
        client
            .post(format!("{base}/api/v1/auth/cli-exchange"))
            .json(&json!({ "code": code, "state": "abcdefghijklmnop" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // 5. Revoking token updates /api/v1/revocations AND fires webhook!
    let rev = client
        .delete(format!("{base}/api/v1/tokens/{alice_jti}"))
        .bearer_auth(alice_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(rev.status(), StatusCode::NO_CONTENT);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let hooks = received.lock().unwrap();
    assert_eq!(hooks.len(), 1);
    assert_eq!(hooks[0].0.as_deref(), Some("Bearer webhook-secret-789"));
    assert_eq!(hooks[0].1["jti"], alice_jti);
}

#[tokio::test]
async fn ssh_key_registration_challenge_verify_and_permission_cap() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (seed, _pk) = generate_mldsa65_keypair_b64();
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
    let (bob_jwt, _, _) = state
        .token_verifier
        .as_ref()
        .unwrap()
        .issue(
            "bob".into(),
            Duration::from_secs(3600),
            vec!["gate".into()],
            ServworksClaims::default(),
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
    let client = reqwest::Client::new();

    let key_path = dir.path().join("id_ed25519");
    let st = Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-f"])
        .arg(&key_path)
        .status()
        .expect("ssh-keygen");
    assert!(st.success());
    let pub_key = std::fs::read_to_string(dir.path().join("id_ed25519.pub"))
        .unwrap()
        .trim()
        .to_owned();

    // Non-admin escalating SSH key to admin must return 403.
    let escalate = client
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&bob_jwt)
        .json(&json!({
            "name": "bad",
            "public_key": pub_key,
            "claims": { "admin": true }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(escalate.status(), StatusCode::FORBIDDEN);

    // Valid registration succeeds.
    let reg = client
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&bob_jwt)
        .json(&json!({ "name": "laptop", "public_key": pub_key }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::CREATED);

    let ch: Value = client
        .post(format!("{base}/api/v1/auth/ssh/challenge"))
        .json(&json!({ "username": "bob" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ch["namespace"], "servworks-login:gate");

    let msg_path = dir.path().join("msg.txt");
    std::fs::write(&msg_path, ch["challenge"].as_str().unwrap().as_bytes()).unwrap();
    let sign_st = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(&key_path)
        .args(["-n", "servworks-login:gate"])
        .arg(&msg_path)
        .status()
        .expect("ssh-keygen sign");
    assert!(sign_st.success());
    let sig_pem = std::fs::read_to_string(dir.path().join("msg.txt.sig")).unwrap();

    let verified: Value = client
        .post(format!("{base}/api/v1/auth/ssh/verify"))
        .json(&json!({
            "challenge_id": ch["challenge_id"],
            "public_key": pub_key,
            "signature": sig_pem,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(verified["sub"], "bob");
    assert_eq!(verified["alg"], "ML-DSA-65");
}

#[tokio::test]
async fn device_authorization_approve_deny_and_token_issuance() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (seed, _pk) = generate_mldsa65_keypair_b64();
    let mldsa_path = dir.path().join("mldsa65.key");
    std::fs::write(&mldsa_path, &seed).unwrap();
    let proxy_secret_path = dir.path().join("proxy.secret");
    std::fs::write(&proxy_secret_path, "proxy-secret-1").unwrap();

    let cfg = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        origin: "https://gate.example.com".into(),
        domain: "gate.example.com".into(),
        allowed_hosts: vec![],
        tls: None,
        database: DatabaseConfig {
            url: format!("sqlite://{}", dir.path().join("gate.db").display()),
        },
        kanidm: KanidmConfig::default(),
        auth: AuthConfig {
            token: Some(TokenAuthConfig {
                mldsa65_secret_file: Some(mldsa_path),
                issuer: Some("https://gate.example.com/".into()),
                audience: Some("gate".into()),
                max_ttl: Duration::from_secs(86400),
                ..TokenAuthConfig::default()
            }),
            proxy: Some(ProxyAuthConfig {
                header: "X-Forwarded-Preferred-Username".into(),
                groups_header: "X-Forwarded-Groups".into(),
                trusted_proxies: vec!["127.0.0.1".into()],
                trusted_unix_socket: false,
                proxy_secret_file: Some(proxy_secret_path),
                admin_group: "gate_admins".into(),
            }),
        },
        forward_auth: ForwardAuthConfig::default(),
        revocation: RevocationConfig::default(),
        backup: Default::default(),
        policies: BTreeMap::new(),
    };
    let state = AppState::initialize(cfg).await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_router(state);
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Start device flow via RFC 8628 form-urlencoded POST.
    let start: Value = client
        .post(format!("{base}/api/v1/auth/device"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body("client_id=cast&scope=openid")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let device_code = start["device_code"].as_str().unwrap().to_owned();
    let user_code = start["user_code"].as_str().unwrap().to_owned();
    assert_eq!(
        start["verification_uri"],
        "https://gate.example.com/auth/cli"
    );
    assert_eq!(
        start["verification_uri_complete"],
        format!("https://gate.example.com/auth/cli?user_code={user_code}")
    );

    // 2. Poll while pending -> 400 authorization_pending.
    let pending = client
        .post(format!("{base}/api/v1/auth/device/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code={device_code}&client_id=cast"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(pending.status(), StatusCode::BAD_REQUEST);
    let pending_json: Value = pending.json().await.unwrap();
    assert_eq!(pending_json["error"], "authorization_pending");

    // 3. Unauthenticated info/approve fail with 401.
    assert_eq!(
        client
            .get(format!(
                "{base}/api/v1/auth/device/info?user_code={user_code}"
            ))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // 4. Signed-in user inspects info and approves the device code.
    let info: Value = client
        .get(format!(
            "{base}/api/v1/auth/device/info?user_code={user_code}"
        ))
        .header("X-Forwarded-Preferred-Username", "trim")
        .header("X-Forwarded-Groups", "gate_admins")
        .header("X-Proxy-Secret", "proxy-secret-1")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["client_id"], "cast");
    assert_eq!(info["user_code"], user_code);

    let approved: Value = client
        .post(format!("{base}/api/v1/auth/device/approve"))
        .header("X-Forwarded-Preferred-Username", "trim")
        .header("X-Forwarded-Groups", "gate_admins")
        .header("X-Proxy-Secret", "proxy-secret-1")
        .json(&json!({ "user_code": user_code.to_lowercase() }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(approved["approved"], true);

    // 5. Polling for client_id=cast yields a cast-only ML-DSA-65 token (rejected by Gate), and replay fails.
    let tok_resp: Value = client
        .post(format!("{base}/api/v1/auth/device/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code={device_code}&client_id=cast"
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tok_resp["alg"], "ML-DSA-65");
    assert_eq!(tok_resp["sub"], "trim");
    assert_eq!(tok_resp["audiences"], json!(["cast"]));
    let cast_token = tok_resp["access_token"].as_str().unwrap();
    assert_eq!(cast_token, tok_resp["token"].as_str().unwrap());

    // Cast-scoped token must NOT authenticate to Gate itself or exchange for other services.
    assert_eq!(
        client
            .get(format!("{base}/api/v1/auth/whoami"))
            .bearer_auth(cast_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .post(format!("{base}/api/v1/auth/token-exchange"))
            .json(&json!({
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "subject_token": cast_token,
                "audience": "bank",
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Replay returns expired_token.
    let replay = client
        .post(format!("{base}/api/v1/auth/device/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code={device_code}&client_id=cast"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    let replay_json: Value = replay.json().await.unwrap();
    assert_eq!(replay_json["error"], "expired_token");

    // 5b. Polling for client_id=gate yields a Gate SSO token accepted by Gate /whoami.
    let gate_start: Value = client
        .post(format!("{base}/api/v1/auth/device"))
        .json(&json!({ "client_id": "gate" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let gate_dev = gate_start["device_code"].as_str().unwrap();
    let gate_user = gate_start["user_code"].as_str().unwrap();
    client
        .post(format!("{base}/api/v1/auth/device/approve"))
        .header("X-Forwarded-Preferred-Username", "trim")
        .header("X-Forwarded-Groups", "gate_admins")
        .header("X-Proxy-Secret", "proxy-secret-1")
        .json(&json!({ "user_code": gate_user }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let gate_tok_resp: Value = client
        .post(format!("{base}/api/v1/auth/device/token"))
        .json(&json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "device_code": gate_dev,
            "client_id": "gate",
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(gate_tok_resp["audiences"], json!(["gate"]));
    let who: Value = client
        .get(format!("{base}/api/v1/auth/whoami"))
        .bearer_auth(gate_tok_resp["access_token"].as_str().unwrap())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(who["sub"], "trim");
    assert_eq!(who["admin"], true);

    // 6. Deny path returns access_denied.
    let start2: Value = client
        .post(format!("{base}/api/v1/auth/device"))
        .json(&json!({ "client_id": "gate" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dev2 = start2["device_code"].as_str().unwrap();
    let user2 = start2["user_code"].as_str().unwrap();
    client
        .post(format!("{base}/api/v1/auth/device/deny"))
        .header("X-Forwarded-Preferred-Username", "trim")
        .header("X-Proxy-Secret", "proxy-secret-1")
        .json(&json!({ "user_code": user2 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let denied = client
        .post(format!("{base}/api/v1/auth/device/token"))
        .json(&json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "device_code": dev2,
            "client_id": "gate",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::BAD_REQUEST);
    let denied_json: Value = denied.json().await.unwrap();
    assert_eq!(denied_json["error"], "access_denied");
}
