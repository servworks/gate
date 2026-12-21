use std::{
    collections::BTreeMap,
    net::SocketAddr,
    process::Command,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{Json, Router, routing::post};
use gate::server::{
    AppState,
    config::{
        AuthConfig, Config, DatabaseConfig, ForwardAuthConfig, KanidmConfig, ProxyAuthConfig,
        RevocationConfig, RevocationWebhookConfig, TokenAuthConfig,
    },
    db::{DbPool, tokens},
    serve::build_router,
    token::{
        BankAccess, DeskAccess, DeskProjectPermissions, GateAccess, ReadWriteAdmin,
        ServworksClaims, SiloAccess, SiloBucketPermissions, generate_mldsa65_keypair_b64,
    },
};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;

fn base_config(dir: &std::path::Path, mldsa_path: std::path::PathBuf) -> Config {
    Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        origin: "https://auth.servworks.dev".into(),
        domain: "auth.servworks.dev".into(),
        allowed_hosts: vec![],
        tls: None,
        database: DatabaseConfig {
            url: format!("sqlite://{}", dir.join("gate.db").display()),
        },
        kanidm: KanidmConfig::default(),
        auth: AuthConfig {
            token: Some(TokenAuthConfig {
                mldsa65_secret_file: Some(mldsa_path),
                issuer: Some("https://auth.servworks.dev/".into()),
                audience: Some("gate".into()),
                default_ttl: Duration::from_secs(600),
                max_ttl: Duration::from_secs(86400),
                ..TokenAuthConfig::default()
            }),
            proxy: None,
        },
        forward_auth: ForwardAuthConfig::default(),
        revocation: RevocationConfig::default(),
        backup: Default::default(),
        policies: BTreeMap::new(),
    }
}

#[tokio::test]
async fn legacy_sqlite_db_migrates_parent_jti_column() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("legacy.db");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE tokens (
                jti TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                subject TEXT NOT NULL,
                alg TEXT NOT NULL,
                audiences_json TEXT NOT NULL DEFAULT '[]',
                expires_at INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                revoked_at INTEGER,
                created_at INTEGER NOT NULL
            );
            INSERT INTO tokens (jti, name, subject, alg, audiences_json, expires_at, revoked, created_at)
            VALUES ('legacy-1', 'old', 'alice', 'ML-DSA-65', '[\"gate\"]', 9999999999, 0, 1000);",
        )
        .unwrap();
    }

    let pool = DbPool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    let rec = tokens::get(&pool, "legacy-1").await.unwrap().unwrap();
    assert_eq!(rec.subject, "alice");
    assert!(rec.parent_jti.is_none());

    tokens::insert_with_parent(
        &pool,
        "child-1",
        "child",
        "alice",
        "ML-DSA-65",
        &["gate".into()],
        9_999_999_999,
        Some("legacy-1"),
    )
    .await
    .unwrap();
    let child = tokens::get(&pool, "child-1").await.unwrap().unwrap();
    assert_eq!(child.parent_jti.as_deref(), Some("legacy-1"));
}

#[tokio::test]
async fn transitive_parent_jti_revocation_cascade_and_ssh_key_invalidation() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (seed, _pk) = generate_mldsa65_keypair_b64();
    let mldsa_path = dir.path().join("mldsa65.key");
    std::fs::write(&mldsa_path, &seed).unwrap();

    let hook_jtis: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let hook_ref = Arc::clone(&hook_jtis);
    let wh_app = Router::new().route(
        "/hook",
        post(move |Json(body): Json<Value>| {
            let log = Arc::clone(&hook_ref);
            async move {
                if let Some(j) = body.get("jti").and_then(Value::as_str) {
                    log.lock().unwrap().push(j.to_owned());
                }
                StatusCode::NO_CONTENT
            }
        }),
    );
    let wh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wh_addr = wh_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(wh_listener, wh_app).await;
    });

    let mut cfg = base_config(dir.path(), mldsa_path);
    cfg.revocation.webhooks.push(RevocationWebhookConfig {
        url: format!("http://{wh_addr}/hook"),
        bearer_token_file: None,
        secret_file: None,
    });
    let state = AppState::initialize(cfg).await.unwrap();
    let (t1_jwt, t1_claims, _) = state
        .token_verifier
        .as_ref()
        .unwrap()
        .issue(
            "alice".into(),
            Duration::from_secs(3600),
            vec!["gate".into(), "silo".into()],
            ServworksClaims::default(),
            None,
        )
        .unwrap();
    tokens::insert(
        &state.db,
        &t1_claims.jti,
        "root",
        "alice",
        "ML-DSA-65",
        &["gate".into(), "silo".into()],
        t1_claims.exp as i64,
    )
    .await
    .unwrap();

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
    let http = reqwest::Client::new();

    // T1 -> T2 (minted session token)
    let t2: Value = http
        .post(format!("{base}/api/v1/auth/token"))
        .bearer_auth(&t1_jwt)
        .json(&json!({ "name": "child-session", "ttl_seconds": 600 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let t2_jwt = t2["token"].as_str().unwrap().to_owned();
    let t2_jti = t2["jti"].as_str().unwrap().to_owned();

    // T1 -> exchanged T3
    let t3: Value = http
        .post(format!("{base}/api/v1/auth/token-exchange"))
        .bearer_auth(&t1_jwt)
        .json(&json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "audience": "silo",
            "ttl_seconds": 300
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let t3_jti = t3["jti"].as_str().unwrap().to_owned();

    // T2 -> SSH key K1
    let key_path = dir.path().join("id_ed25519");
    assert!(
        Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-f"])
            .arg(&key_path)
            .status()
            .unwrap()
            .success()
    );
    let pub_key = std::fs::read_to_string(dir.path().join("id_ed25519.pub"))
        .unwrap()
        .trim()
        .to_owned();
    let k1 = http
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&t2_jwt)
        .json(&json!({ "name": "derived-key", "public_key": pub_key }))
        .send()
        .await
        .unwrap();
    assert_eq!(k1.status(), StatusCode::CREATED);

    // Revoke root T1 -> must cascade to T2 and T3 and invalidate K1.
    let rev = http
        .delete(format!("{base}/api/v1/tokens/{}", t1_claims.jti))
        .bearer_auth(&t1_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(rev.status(), StatusCode::NO_CONTENT);

    // T2 must now be rejected on whoami.
    let t2_who = http
        .get(format!("{base}/api/v1/auth/whoami"))
        .bearer_auth(&t2_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(t2_who.status(), StatusCode::UNAUTHORIZED);

    // T3 must also be marked revoked in DB and webhooks delivered for T1, T2, T3.
    assert!(tokens::is_revoked_chain(&state.db, &t3_jti).await.unwrap());
    tokio::time::sleep(Duration::from_millis(200)).await;
    {
        let fired = hook_jtis.lock().unwrap();
        assert!(fired.contains(&t1_claims.jti));
        assert!(fired.contains(&t2_jti));
        assert!(fired.contains(&t3_jti));
    }

    // SSH verify with K1 must fail because ancestor T1 (via parent T2) was revoked.
    let ch: Value = http
        .post(format!("{base}/api/v1/auth/ssh/challenge"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let msg_path = dir.path().join("msg.txt");
    std::fs::write(&msg_path, ch["challenge"].as_str().unwrap().as_bytes()).unwrap();
    assert!(
        Command::new("ssh-keygen")
            .args(["-Y", "sign", "-f"])
            .arg(&key_path)
            .args(["-n", "servworks-login:gate"])
            .arg(&msg_path)
            .status()
            .unwrap()
            .success()
    );
    let sig = std::fs::read_to_string(dir.path().join("msg.txt.sig")).unwrap();
    let verify_resp = http
        .post(format!("{base}/api/v1/auth/ssh/verify"))
        .json(&json!({
            "challenge_id": ch["challenge_id"],
            "public_key": pub_key,
            "signature": sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(verify_resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn ssh_verify_rejects_policy_downgrade_instead_of_escalating() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (seed, _pk) = generate_mldsa65_keypair_b64();
    let mldsa_path = dir.path().join("mldsa65.key");
    let proxy_secret_path = dir.path().join("proxy.secret");
    std::fs::write(&mldsa_path, &seed).unwrap();
    std::fs::write(&proxy_secret_path, "edge-secret").unwrap();

    let mut cfg = base_config(dir.path(), mldsa_path);
    cfg.auth.proxy = Some(ProxyAuthConfig {
        trusted_proxies: vec!["127.0.0.1".into()],
        trusted_unix_socket: false,
        proxy_secret_file: Some(proxy_secret_path),
        header: "X-Forwarded-Preferred-Username".into(),
        groups_header: "X-Forwarded-Groups".into(),
        admin_group: "servworks_admins".into(),
    });
    let state = AppState::initialize(cfg).await.unwrap();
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

    // Admin creates devs policy with silo read+write on "logs" + bank read.
    let initial_claims = ServworksClaims {
        silo: Some(SiloAccess {
            create_bucket: false,
            buckets: BTreeMap::from([(
                "logs".into(),
                SiloBucketPermissions {
                    read: true,
                    write: true,
                    delete: false,
                    admin: false,
                },
            )]),
            prefixes: BTreeMap::new(),
        }),
        bank: Some(BankAccess {
            caches: BTreeMap::from([(
                "main".into(),
                ReadWriteAdmin {
                    read: true,
                    write: false,
                    admin: false,
                },
            )]),
        }),
        ..Default::default()
    };
    assert_eq!(
        http.put(format!("{base}/api/v1/policies/devs"))
            .header("X-Forwarded-Preferred-Username", "ops")
            .header("X-Forwarded-Groups", "servworks_admins")
            .header("X-Proxy-Secret", "edge-secret")
            .json(&json!({
                "description": "devs",
                "audiences": ["silo", "bank", "gate"],
                "claims": initial_claims,
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Alice (in devs) registers a narrowly-scoped SSH key with ONLY silo logs write.
    let key_path = dir.path().join("id_ed25519");
    assert!(
        Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-f"])
            .arg(&key_path)
            .status()
            .unwrap()
            .success()
    );
    let pub_key = std::fs::read_to_string(dir.path().join("id_ed25519.pub"))
        .unwrap()
        .trim()
        .to_owned();
    let reg = http
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .header("X-Forwarded-Preferred-Username", "alice")
        .header("X-Forwarded-Groups", "devs")
        .header("X-Proxy-Secret", "edge-secret")
        .json(&json!({
            "name": "silo-only",
            "public_key": pub_key,
            "audiences": ["silo"],
            "claims": {
                "silo": { "buckets": { "logs": { "read": true, "write": true } } }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::CREATED);

    // Admin downgrades devs policy: removes silo write, keeps bank read (and even adds desk).
    let downgraded = ServworksClaims {
        silo: Some(SiloAccess {
            create_bucket: false,
            buckets: BTreeMap::from([(
                "logs".into(),
                SiloBucketPermissions {
                    read: true,
                    write: false,
                    delete: false,
                    admin: false,
                },
            )]),
            prefixes: BTreeMap::new(),
        }),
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
        ..Default::default()
    };
    assert_eq!(
        http.put(format!("{base}/api/v1/policies/devs"))
            .header("X-Forwarded-Preferred-Username", "ops")
            .header("X-Forwarded-Groups", "servworks_admins")
            .header("X-Proxy-Secret", "edge-secret")
            .json(&json!({
                "description": "devs downgraded",
                "audiences": ["silo", "bank", "gate"],
                "claims": downgraded,
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // SSH verify MUST reject with 403 instead of replacing key claims with broader bank write!
    let ch: Value = http
        .post(format!("{base}/api/v1/auth/ssh/challenge"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let msg_path = dir.path().join("msg.txt");
    std::fs::write(&msg_path, ch["challenge"].as_str().unwrap().as_bytes()).unwrap();
    assert!(
        Command::new("ssh-keygen")
            .args(["-Y", "sign", "-f"])
            .arg(&key_path)
            .args(["-n", "servworks-login:gate"])
            .arg(&msg_path)
            .status()
            .unwrap()
            .success()
    );
    let sig = std::fs::read_to_string(dir.path().join("msg.txt.sig")).unwrap();
    let resp = http
        .post(format!("{base}/api/v1/auth/ssh/verify"))
        .json(&json!({
            "challenge_id": ch["challenge_id"],
            "public_key": pub_key,
            "signature": sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn tokens_and_policies_enforce_subject_audience_ttl_and_existing_policy_bounds() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (seed, _pk) = generate_mldsa65_keypair_b64();
    let mldsa_path = dir.path().join("mldsa65.key");
    std::fs::write(&mldsa_path, &seed).unwrap();

    let proxy_secret_path = dir.path().join("proxy.secret");
    std::fs::write(&proxy_secret_path, "edge-secret").unwrap();
    let mut cfg = base_config(dir.path(), mldsa_path);
    cfg.auth.proxy = Some(ProxyAuthConfig {
        trusted_proxies: vec!["127.0.0.1".into()],
        trusted_unix_socket: false,
        proxy_secret_file: Some(proxy_secret_path),
        header: "X-Forwarded-Preferred-Username".into(),
        groups_header: "X-Forwarded-Groups".into(),
        admin_group: "servworks_admins".into(),
    });
    cfg.revocation.webhooks = vec![
        RevocationWebhookConfig {
            url: "http://10.0.0.5:8080/internal/revocations".into(),
            bearer_token_file: None,
            secret_file: None,
        },
        RevocationWebhookConfig {
            url: "https://bank.servworks.dev/api/v1/internal/revocations".into(),
            bearer_token_file: None,
            secret_file: None,
        },
    ];
    let state = AppState::initialize(cfg).await.unwrap();
    let verifier = state.token_verifier.as_ref().unwrap();

    let (admin_jwt, _, _) = verifier
        .issue(
            "ops".into(),
            Duration::from_secs(3600),
            vec!["gate".into(), "bank".into(), "desk".into()],
            ServworksClaims {
                admin: true,
                ..Default::default()
            },
            None,
        )
        .unwrap();

    let (delegated_jwt, delegated_claims, _) = verifier
        .issue(
            "helper".into(),
            Duration::from_secs(300),
            vec!["gate".into(), "desk".into()],
            ServworksClaims {
                admin: false,
                gate: Some(GateAccess {
                    tokens_write: true,
                    policies_read: true,
                    policies_write: true,
                    ..Default::default()
                }),
                desk: Some(DeskAccess {
                    create_project: false,
                    projects: BTreeMap::from([("ENG".into(), DeskProjectPermissions::viewer())]),
                }),
                ..Default::default()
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
    let http = reqwest::Client::new();

    // C3: non-admin cannot mint token for another subject.
    assert_eq!(
        http.post(format!("{base}/api/v1/tokens"))
            .bearer_auth(&delegated_jwt)
            .json(&json!({ "sub": "victim", "audiences": ["desk"] }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // C3: non-admin cannot escalate audiences.
    assert_eq!(
        http.post(format!("{base}/api/v1/tokens"))
            .bearer_auth(&delegated_jwt)
            .json(&json!({ "sub": "helper", "audiences": ["bank"] }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Create a group policy with tokens_write and ONLY "desk" audience (no "gate").
    assert_eq!(
        http.put(format!("{base}/api/v1/policies/desk_minters"))
            .bearer_auth(&admin_jwt)
            .json(&json!({
                "description": "desk only",
                "admin": false,
                "audiences": ["desk"],
                "claims": { "gate": { "tokens_write": true } }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // C3: caller without "gate" audience cannot default to "gate" via empty audiences.
    assert_eq!(
        http.post(format!("{base}/api/v1/tokens"))
            .header("X-Forwarded-Preferred-Username", "narrow")
            .header("X-Forwarded-Groups", "desk_minters")
            .header("X-Proxy-Secret", "edge-secret")
            .json(&json!({ "sub": "narrow", "audiences": [] }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // C3: non-admin token TTL is capped to caller remaining expiry.
    let minted_self: Value = http
        .post(format!("{base}/api/v1/tokens"))
        .bearer_auth(&delegated_jwt)
        .json(&json!({ "sub": "helper", "audiences": ["desk"], "ttl_seconds": 86400 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(minted_self["expires_at"].as_u64().unwrap() <= delegated_claims.exp);

    // Explicit empty audiences rejected with 400 on /api/v1/auth/token and /api/v1/auth/ssh-keys.
    assert_eq!(
        http.post(format!("{base}/api/v1/auth/token"))
            .bearer_auth(&delegated_jwt)
            .json(&json!({ "audiences": [] }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        http.post(format!("{base}/api/v1/auth/ssh-keys"))
            .bearer_auth(&delegated_jwt)
            .json(&json!({
                "name": "empty-aud",
                "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@local",
                "audiences": []
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // C4: admin creates an admin group policy; non-admin with policies_write CANNOT overwrite or delete it.
    assert_eq!(
        http.put(format!("{base}/api/v1/policies/superadmins"))
            .bearer_auth(&admin_jwt)
            .json(&json!({
                "description": "root",
                "admin": true,
                "audiences": ["gate", "bank"],
                "claims": { "admin": true }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.put(format!("{base}/api/v1/policies/superadmins"))
            .bearer_auth(&delegated_jwt)
            .json(&json!({
                "description": "tampered",
                "admin": false,
                "audiences": ["desk"],
                "claims": {}
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        http.delete(format!("{base}/api/v1/policies/superadmins"))
            .bearer_auth(&delegated_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // C4: non-admin cannot create a policy with audiences they do not hold.
    assert_eq!(
        http.put(format!("{base}/api/v1/policies/bank_esc"))
            .bearer_auth(&delegated_jwt)
            .json(&json!({
                "description": "bad aud",
                "admin": false,
                "audiences": ["bank"],
                "claims": {}
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // /api/v1/auth/services only exposes https:// non-IP webhooks.
    let svcs: Value = http
        .get(format!("{base}/api/v1/auth/services"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let map = svcs["services"].as_object().unwrap();
    assert_eq!(
        map.get("bank").and_then(Value::as_str),
        Some("https://bank.servworks.dev")
    );
    assert!(!map.contains_key("10"));

    // /portal sets frame-ancestors 'none' and X-Frame-Options: DENY.
    let portal = http.get(format!("{base}/portal")).send().await.unwrap();
    assert_eq!(portal.status(), StatusCode::OK);
    let csp = portal.headers()["content-security-policy"]
        .to_str()
        .unwrap();
    assert!(csp.contains("frame-ancestors 'none'"));
    assert_eq!(portal.headers()["x-frame-options"], "DENY");
}

#[test]
fn admin_cli_json_and_keygen_pubkey_path() {
    let dir = tempfile::tempdir().unwrap();
    let key_out = dir.path().join("mldsa65.key");
    let bin = env!("CARGO_BIN_EXE_gate");

    let out = Command::new(bin)
        .args(["--json", "admin", "token", "keygen", "--out"])
        .arg(&key_out)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    let expected_pub = dir.path().join("mldsa65.key.pub");
    assert_eq!(
        val["pubkey_path"].as_str(),
        Some(expected_pub.to_str().unwrap())
    );
    assert!(key_out.exists());
    assert!(expected_pub.exists());
    let key_contents = std::fs::read_to_string(&key_out).unwrap();
    assert!(key_contents.ends_with('\n'));
    assert!(!key_contents.ends_with("\n\n"));

    let cfg_path = dir.path().join("server.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "listen = \"127.0.0.1:0\"\norigin = \"https://auth.test\"\ndomain = \"auth.test\"\n[database]\nurl = \"sqlite://{}/gate.db\"\n[auth.token]\nmldsa65-secret-file = \"{}\"\n",
            dir.path().display(),
            key_out.display()
        ),
    )
    .unwrap();

    let check = Command::new(bin)
        .args(["--json", "--config"])
        .arg(&cfg_path)
        .args(["serve", "--mode", "check-config"])
        .output()
        .unwrap();
    assert!(check.status.success());
    let check_val: Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(check_val["valid"], true);

    let mig = Command::new(bin)
        .args(["--json", "--config"])
        .arg(&cfg_path)
        .args(["admin", "db", "migrate"])
        .output()
        .unwrap();
    assert!(mig.status.success());
    let mig_val: Value = serde_json::from_slice(&mig.stdout).unwrap();
    assert_eq!(mig_val["migrated"], true);
}
