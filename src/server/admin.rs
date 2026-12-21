use std::{path::PathBuf, time::Duration};

use anyhow::{Context, Result, anyhow};
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use serde_json::json;

use crate::server::{
    config::Config,
    db::{DbPool, policies, tokens},
    kanidm::EmbeddedKanidm,
    token::{ServworksClaims, TokenAlg, generate_hs512_key_b64, generate_mldsa65_keypair_b64},
};

#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// Manage PQ JWS tokens and signing keys
    Token {
        #[command(subcommand)]
        command: TokenAdminCommand,
    },
    /// Manage group -> Servworks claims policies
    Policy {
        #[command(subcommand)]
        command: PolicyAdminCommand,
    },
    /// Database administration
    Db {
        #[command(subcommand)]
        command: DbAdminCommand,
    },
    /// Embedded Kanidm directory maintenance
    Kanidm {
        #[command(subcommand)]
        command: KanidmAdminCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum TokenAdminCommand {
    /// Generate a new HS512 or ML-DSA-65 signing key
    Keygen {
        #[arg(long, default_value = "mldsa65")]
        alg: TokenAlg,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Print the configured verify-only ML-DSA-65 public key
    Pubkey,
    /// Generate a replacement ML-DSA-65 keypair and print zero-downtime rotation instructions
    Rotate {
        #[arg(long)]
        out: PathBuf,
    },
    /// Mint a new cross-service PQ JWS token and record it in the ledger
    Create {
        #[arg(long)]
        sub: String,
        #[arg(long)]
        alg: Option<TokenAlg>,
        #[arg(long = "aud", alias = "audience")]
        audiences: Vec<String>,
        #[arg(long = "group")]
        groups: Vec<String>,
        #[arg(long)]
        admin: bool,
        #[arg(long, alias = "validity", default_value = "30d", value_parser = humantime::parse_duration)]
        ttl: Duration,
        #[arg(long, default_value = "admin-cli")]
        name: String,
    },
    /// List recorded tokens in the ledger
    #[command(alias = "ls")]
    List,
    /// Revoke a token by jti (upserts tombstone if minted externally)
    #[command(alias = "rm")]
    Revoke { jti: String },
}

#[derive(Debug, Subcommand)]
pub enum PolicyAdminCommand {
    /// List all group policies
    #[command(alias = "ls")]
    List,
    /// Upsert a group policy from a JSON claims file or inline JSON
    Set {
        group: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long)]
        admin: bool,
        #[arg(long = "aud")]
        audiences: Vec<String>,
        #[arg(long)]
        claims_json: Option<String>,
    },
    /// Delete a group policy
    #[command(alias = "rm")]
    Delete { group: String },
}

#[derive(Debug, Subcommand)]
pub enum DbAdminCommand {
    /// Apply embedded SQL schema migrations
    Migrate,
    /// Back up SQLite hub database to a local file (and optionally upload to [backup.s3])
    Backup {
        out: PathBuf,
        #[arg(long)]
        s3_key: Option<String>,
        #[arg(long)]
        s3_url: Option<String>,
    },
    /// Download and verify readability/decryption of a backup object in [backup.s3]
    VerifyBackup {
        #[arg(long)]
        s3_key: Option<String>,
        #[arg(long)]
        s3_url: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum KanidmAdminCommand {
    /// Run embedded Kanidm database verification
    Verify,
    /// Run embedded Kanidm database reindex
    Reindex,
    /// Run embedded Kanidm database vacuum
    Vacuum,
    /// Back up embedded Kanidm database to a file (and optionally upload to [backup.s3])
    Backup {
        out: PathBuf,
        #[arg(long)]
        s3_key: Option<String>,
        #[arg(long)]
        s3_url: Option<String>,
    },
    /// Restore embedded Kanidm database from a backup file
    Restore { input: PathBuf },
    /// Recover a built-in account (admin / idm_admin) over the live admin socket
    RecoverAccount { name: String },
    /// Rename embedded Kanidm domain offline to match server.toml
    DomainRename,
}

pub async fn run(global: &GlobalArgs, cmd: AdminCommand) -> Result<()> {
    if let AdminCommand::Token {
        command: TokenAdminCommand::Keygen { alg, out },
    } = cmd
    {
        return run_token_keygen(global, alg, out);
    }
    if let AdminCommand::Token {
        command: TokenAdminCommand::Rotate { out },
    } = cmd
    {
        return run_token_rotate(global, &out);
    }

    let path = global
        .config
        .clone()
        .or_else(|| std::env::var_os("GATE_SERVER_CONFIG").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("server.toml"));
    let cfg = Config::load(&path)?;

    match cmd {
        AdminCommand::Token { command } => match command {
            TokenAdminCommand::Keygen { .. } | TokenAdminCommand::Rotate { .. } => unreachable!(),
            TokenAdminCommand::Pubkey => {
                let verifier = cfg
                    .load_token_verifier()?
                    .ok_or_else(|| anyhow!("[auth.token] is not configured"))?;
                let pk = verifier
                    .mldsa65_public_key_b64()
                    .ok_or_else(|| anyhow!("no ML-DSA-65 key is configured"))?;
                let out = json!({ "mldsa65_public_key": pk });
                emit_output(global, &out, |_| println!("{pk}"))
            }
            TokenAdminCommand::Create {
                sub,
                alg,
                audiences,
                groups,
                admin,
                ttl,
                name,
            } => {
                let verifier = cfg
                    .load_token_verifier()?
                    .ok_or_else(|| anyhow!("[auth.token] is not configured"))?;
                let db = DbPool::connect(&cfg.database.url).await?;
                let (pol_admin, pol_auds, mut claims) =
                    policies::resolve_for_groups(&db, &groups).await?;
                claims.admin |= admin || pol_admin;
                let final_auds = if !audiences.is_empty() {
                    audiences
                } else if !pol_auds.is_empty() {
                    pol_auds
                } else {
                    oath::claims::DEFAULT_AUDIENCES
                        .iter()
                        .map(|s| (*s).to_owned())
                        .collect()
                };
                let (encoded, issued, used_alg) =
                    verifier.issue(sub.clone(), ttl, final_auds.clone(), claims, alg)?;
                tokens::insert(
                    &db,
                    &issued.jti,
                    &name,
                    &sub,
                    used_alg.as_str(),
                    &final_auds,
                    issued.exp as i64,
                )
                .await?;
                let out = json!({
                    "token": encoded,
                    "jti": issued.jti,
                    "sub": issued.sub,
                    "alg": used_alg.as_str(),
                    "audiences": final_auds,
                    "expires_at": issued.exp,
                });
                emit_output(global, &out, |_| {
                    println!("{encoded}");
                    eprintln!(
                        "jti={} sub={} alg={} expires_at={}",
                        issued.jti, issued.sub, used_alg, issued.exp
                    );
                })
            }
            TokenAdminCommand::List => {
                let db = DbPool::connect(&cfg.database.url).await?;
                let rows = tokens::list(&db, None).await?;
                emit_output(global, &rows, |fmt| {
                    let mut t =
                        Table::new(&["JTI", "SUBJECT", "NAME", "ALG", "EXPIRES", "REVOKED"]);
                    for r in &rows {
                        t.row([
                            r.jti.as_str(),
                            r.subject.as_str(),
                            r.name.as_str(),
                            r.alg.as_str(),
                            &r.expires_at.to_string(),
                            if r.revoked { "yes" } else { "no" },
                        ]);
                    }
                    t.print(fmt);
                })
            }
            TokenAdminCommand::Revoke { jti } => {
                let db = DbPool::connect(&cfg.database.url).await?;
                let revoked = tokens::revoke(&db, &jti).await?;
                if !cfg.revocation.webhooks.is_empty() {
                    let mut webhooks = Vec::with_capacity(cfg.revocation.webhooks.len());
                    for wh in &cfg.revocation.webhooks {
                        let bearer_token = match wh.bearer_token_file.as_deref() {
                            Some(p) => Some(oath::config::load_secret_file(
                                p,
                                "revocation webhook bearer_token_file",
                            )?),
                            None => None,
                        };
                        let secret = match wh.secret_file.as_deref() {
                            Some(p) => Some(oath::config::load_secret_file(
                                p,
                                "revocation webhook secret_file",
                            )?),
                            None => None,
                        };
                        webhooks.push(crate::server::LoadedWebhook {
                            url: wh.url.clone(),
                            bearer_token,
                            secret,
                        });
                    }
                    let client = reqwest::Client::builder()
                        .redirect(reqwest::redirect::Policy::none())
                        .timeout(Duration::from_secs(5))
                        .build()?;
                    for (rev_jti, subject, expires_at) in &revoked {
                        crate::server::deliver_revocation_webhooks(
                            &client,
                            &webhooks,
                            rev_jti.clone(),
                            subject.clone(),
                            *expires_at,
                        )
                        .await;
                    }
                }
                let cascaded: Vec<String> = revoked.into_iter().map(|(id, _, _)| id).collect();
                let out = json!({
                    "revoked": jti,
                    "revoked_jtis": cascaded,
                    "revoked_count": cascaded.len(),
                });
                emit_output(global, &out, |fmt| {
                    print_kv(
                        &[("Revoked", jti), ("Count", cascaded.len().to_string())],
                        fmt,
                    );
                })
            }
        },
        AdminCommand::Policy { command } => {
            let db = DbPool::connect(&cfg.database.url).await?;
            match command {
                PolicyAdminCommand::List => {
                    let rows = policies::list(&db).await?;
                    emit_output(global, &rows, |fmt| {
                        let mut t = Table::new(&["GROUP", "ADMIN", "AUDIENCES", "DESCRIPTION"]);
                        for r in &rows {
                            t.row([
                                r.group_name.as_str(),
                                if r.admin { "true" } else { "false" },
                                &r.audiences.join(","),
                                r.description.as_str(),
                            ]);
                        }
                        t.print(fmt);
                    })
                }
                PolicyAdminCommand::Set {
                    group,
                    description,
                    admin,
                    audiences,
                    claims_json,
                } => {
                    let claims: ServworksClaims = match claims_json {
                        Some(raw) => serde_json::from_str(&raw).context("parsing --claims-json")?,
                        None => ServworksClaims::default(),
                    };
                    let row =
                        policies::upsert(&db, &group, &description, admin, &audiences, &claims)
                            .await?;
                    emit_output(global, &row, |fmt| {
                        print_kv(
                            &[
                                ("Group", row.group_name.clone()),
                                ("Admin", row.admin.to_string()),
                                ("Description", row.description.clone()),
                            ],
                            fmt,
                        );
                    })
                }
                PolicyAdminCommand::Delete { group } => {
                    let deleted = policies::delete(&db, &group).await?;
                    let out = json!({ "group": group, "deleted": deleted });
                    emit_output(global, &out, |fmt| {
                        print_kv(&[("Group", group), ("Deleted", deleted.to_string())], fmt);
                    })
                }
            }
        }
        AdminCommand::Db { command } => match command {
            DbAdminCommand::Migrate => {
                let db = DbPool::connect(&cfg.database.url).await?;
                db.migrate().await?;
                let out = json!({ "migrated": true, "database": cfg.database.url });
                emit_output(global, &out, |fmt| {
                    print_kv(&[("Database", "migrations applied".into())], fmt);
                })
            }
            DbAdminCommand::Backup {
                out,
                s3_key,
                s3_url,
            } => {
                let sqlite_path = cfg
                    .database
                    .url
                    .strip_prefix("sqlite://")
                    .ok_or_else(|| anyhow!("db backup only supports sqlite:// database URLs"))?
                    .split('?')
                    .next()
                    .unwrap_or_default();
                if let Some(parent) = out.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::copy(sqlite_path, &out).with_context(|| {
                    format!("copying sqlite db {sqlite_path} to {}", out.display())
                })?;
                let uploaded =
                    maybe_upload_backup(&cfg, &out, s3_key.as_deref(), s3_url.as_deref()).await?;
                let val = json!({
                    "out": out.display().to_string(),
                    "uploaded": uploaded,
                });
                emit_output(global, &val, |fmt| {
                    let mut rows = vec![("Backup", out.display().to_string())];
                    if let Some(ref u) = uploaded {
                        rows.push(("Uploaded", u.clone()));
                    }
                    print_kv(&rows, fmt);
                })
            }
            DbAdminCommand::VerifyBackup { s3_key, s3_url } => {
                let mut s3 = cfg
                    .backup
                    .s3
                    .clone()
                    .ok_or_else(|| anyhow!("[backup.s3] is not configured"))?;
                let key = if let Some(u) = s3_url.as_deref() {
                    let (bucket, parsed_key) = crate::server::backup::parse_s3_url(u)?;
                    s3.bucket = bucket;
                    s3.prefix.clear();
                    parsed_key
                } else {
                    s3_key.ok_or_else(|| anyhow!("specify --s3-key or --s3-url"))?
                };
                let size = crate::server::backup::verify_s3_backup(&s3, &key).await?;
                let val = json!({ "key": key, "bytes": size, "verified": true });
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("Key", key.clone()),
                            ("Bytes", size.to_string()),
                            ("Verified", "true".into()),
                        ],
                        fmt,
                    );
                })
            }
        },
        AdminCommand::Kanidm { command } => {
            let dummy_tls = kanidmd_core::config::TlsConfiguration {
                chain: PathBuf::from("/dev/null"),
                key: PathBuf::from("/dev/null"),
                client_ca: None,
            };
            let kcfg = EmbeddedKanidm::build_kanidm_config(&cfg, dummy_tls)?;
            match command {
                KanidmAdminCommand::Verify => {
                    kanidmd_core::verify_server_core(&kcfg).await;
                    let val = json!({ "action": "verify", "status": "ok" });
                    emit_output(global, &val, |fmt| {
                        print_kv(&[("Kanidm", "verified".into())], fmt);
                    })
                }
                KanidmAdminCommand::Reindex => {
                    kanidmd_core::reindex_server_core(&kcfg).await;
                    let val = json!({ "action": "reindex", "status": "ok" });
                    emit_output(global, &val, |fmt| {
                        print_kv(&[("Kanidm", "reindexed".into())], fmt);
                    })
                }
                KanidmAdminCommand::Vacuum => {
                    kanidmd_core::vacuum_server_core(&kcfg);
                    let val = json!({ "action": "vacuum", "status": "ok" });
                    emit_output(global, &val, |fmt| {
                        print_kv(&[("Kanidm", "vacuumed".into())], fmt);
                    })
                }
                KanidmAdminCommand::Backup {
                    out,
                    s3_key,
                    s3_url,
                } => {
                    kanidmd_core::backup_server_core(&kcfg, Some(&out));
                    let uploaded =
                        maybe_upload_backup(&cfg, &out, s3_key.as_deref(), s3_url.as_deref())
                            .await?;
                    let val = json!({
                        "action": "backup",
                        "out": out.display().to_string(),
                        "uploaded": uploaded,
                    });
                    emit_output(global, &val, |fmt| {
                        let mut rows = vec![("Backup", out.display().to_string())];
                        if let Some(ref u) = uploaded {
                            rows.push(("Uploaded", u.clone()));
                        }
                        print_kv(&rows, fmt);
                    })
                }
                KanidmAdminCommand::Restore { input } => {
                    kanidmd_core::restore_server_core(&kcfg, &input).await;
                    let val = json!({
                        "action": "restore",
                        "input": input.display().to_string(),
                        "status": "ok",
                    });
                    emit_output(global, &val, |fmt| {
                        print_kv(&[("Restored", input.display().to_string())], fmt);
                    })
                }
                KanidmAdminCommand::RecoverAccount { name } => {
                    let password = recover_account_via_socket(&kcfg.adminbindpath, &name).await?;
                    let out = json!({ "account": name, "password": password });
                    emit_output(global, &out, |_| println!("{password}"))
                }
                KanidmAdminCommand::DomainRename => {
                    kanidmd_core::domain_rename_core(&kcfg).await;
                    let val = json!({ "action": "domain-rename", "status": "ok" });
                    emit_output(global, &val, |fmt| {
                        print_kv(&[("Kanidm", "domain renamed".into())], fmt);
                    })
                }
            }
        }
    }
}

async fn maybe_upload_backup(
    cfg: &Config,
    out: &std::path::Path,
    s3_key: Option<&str>,
    s3_url: Option<&str>,
) -> Result<Option<String>> {
    if s3_key.is_none() && s3_url.is_none() {
        return Ok(None);
    }
    let mut s3 = cfg
        .backup
        .s3
        .clone()
        .ok_or_else(|| anyhow!("[backup.s3] is not configured"))?;
    let key = if let Some(u) = s3_url {
        let (bucket, parsed_key) = crate::server::backup::parse_s3_url(u)?;
        s3.bucket = bucket;
        s3.prefix.clear();
        parsed_key
    } else if let Some(k) = s3_key {
        k.to_owned()
    } else {
        return Ok(None);
    };
    let url = crate::server::backup::upload_backup_file(&s3, out, &key).await?;
    Ok(Some(url))
}

async fn recover_account_via_socket(sock_path: &str, name: &str) -> Result<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::UnixStream::connect(sock_path)
        .await
        .with_context(|| format!("connecting to kanidm admin socket {sock_path}"))?;
    let req = serde_json::to_vec(&kanidmd_core::admin::AdminTaskRequest::RecoverAccount {
        name: name.to_owned(),
    })?;
    stream.write_all(&req).await?;
    stream.flush().await?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            anyhow::bail!("unexpected EOF from kanidm admin socket");
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Ok(resp) = serde_json::from_slice::<kanidmd_core::admin::AdminTaskResponse>(&buf) {
            return match resp {
                kanidmd_core::admin::AdminTaskResponse::RecoverAccount { password } => Ok(password),
                kanidmd_core::admin::AdminTaskResponse::Error => {
                    anyhow::bail!("kanidm admin socket returned Error recovering {name}")
                }
                other => anyhow::bail!("unexpected admin response: {other:?}"),
            };
        }
    }
}

fn run_token_rotate(global: &GlobalArgs, out: &std::path::Path) -> Result<()> {
    let (seed, pk) = generate_mldsa65_keypair_b64();
    oath::token::write_secret_file(out, &seed)?;
    let pub_path = oath::token::pubkey_path_for(out);
    std::fs::write(&pub_path, format!("{pk}\n"))
        .with_context(|| format!("writing pubkey {}", pub_path.display()))?;
    let val = json!({
        "alg": "ML-DSA-65",
        "secret_path": out.display().to_string(),
        "pubkey_path": pub_path.display().to_string(),
        "public_key": pk,
    });
    emit_output(global, &val, |_| {
        eprintln!(
            "Generated replacement ML-DSA-65 keypair:\n  secret: {}\n  pubkey: {}\n\nZero-downtime rotation steps:\n  1. Keep old public key in [auth.token] verify-mldsa65-pubkey-files\n  2. Point mldsa65-secret-file at {}\n  3. Reload gate (both old and new kids appear in /.well-known/servworks-pq-jwks.json)\n  4. After max token TTL expires, remove the old pubkey from verify-mldsa65-pubkey-files",
            out.display(),
            pub_path.display(),
            out.display()
        );
    })
}

fn run_token_keygen(global: &GlobalArgs, alg: TokenAlg, out: Option<PathBuf>) -> Result<()> {
    match alg {
        TokenAlg::Hs512 => {
            let key = generate_hs512_key_b64();
            if let Some(ref path) = out {
                oath::token::write_secret_file(path, &key)?;
                let val = json!({ "alg": "HS512", "path": path.display().to_string() });
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("Algorithm", "HS512".into()),
                            ("Secret", path.display().to_string()),
                        ],
                        fmt,
                    );
                })
            } else {
                let val = json!({ "alg": "HS512", "key": key });
                emit_output(global, &val, |fmt| {
                    print_kv(&[("Algorithm", "HS512".into()), ("Key", key.clone())], fmt);
                })
            }
        }
        TokenAlg::MlDsa65 => {
            let (seed, pk) = generate_mldsa65_keypair_b64();
            if let Some(ref path) = out {
                oath::token::write_secret_file(path, &seed)?;
                let pub_path = oath::token::pubkey_path_for(path);
                std::fs::write(&pub_path, format!("{pk}\n"))
                    .with_context(|| format!("writing pubkey {}", pub_path.display()))?;
                let val = json!({
                    "alg": "ML-DSA-65",
                    "secret_path": path.display().to_string(),
                    "pubkey_path": pub_path.display().to_string(),
                    "public_key": pk,
                });
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("Algorithm", "ML-DSA-65".into()),
                            ("Secret", path.display().to_string()),
                            ("Pubkey", pub_path.display().to_string()),
                        ],
                        fmt,
                    );
                })
            } else {
                let val = json!({
                    "alg": "ML-DSA-65",
                    "seed": seed,
                    "public_key": pk,
                });
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("Algorithm", "ML-DSA-65".into()),
                            ("Seed", seed.clone()),
                            ("Public Key", pk.clone()),
                        ],
                        fmt,
                    );
                })
            }
        }
        TokenAlg::Hs256 => {
            anyhow::bail!("HS256 is legacy verify-only; generate HS512 or ML-DSA-65 keys instead")
        }
    }
}
