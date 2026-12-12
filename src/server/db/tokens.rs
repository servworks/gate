use anyhow::{Context, Result};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::server::{db::DbPool, token::unix_now};

#[derive(Debug, Clone, Serialize)]
pub struct TokenRecord {
    pub jti: String,
    pub name: String,
    pub subject: String,
    pub alg: String,
    pub audiences: Vec<String>,
    pub expires_at: i64,
    pub revoked: bool,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JtiStatus {
    Unknown,
    Active,
    Revoked,
}

#[derive(Debug, Clone, Serialize)]
pub struct RevocationEntry {
    pub jti: String,
    pub subject: String,
    pub revoked_at: i64,
    pub expires_at: i64,
}

pub async fn insert(
    pool: &DbPool,
    jti: &str,
    name: &str,
    subject: &str,
    alg: &str,
    audiences: &[String],
    expires_at: i64,
) -> Result<()> {
    let now = unix_now() as i64;
    let aud_json = serde_json::to_string(audiences)?;
    match pool {
        DbPool::Sqlite(conn) => {
            let guard = conn.lock().await;
            guard
                .execute(
                    "INSERT INTO tokens (jti, name, subject, alg, audiences_json, expires_at, revoked, revoked_at, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, NULL, ?7)
                     ON CONFLICT(jti) DO NOTHING",
                    params![jti, name, subject, alg, aud_json, expires_at, now],
                )
                .context("inserting token into SQLite")?;
            Ok(())
        }
        DbPool::Postgres(client) => {
            client
                .execute(
                    "INSERT INTO tokens (jti, name, subject, alg, audiences_json, expires_at, revoked, revoked_at, created_at)
                     VALUES ($1, $2, $3, $4, $5, $6, FALSE, NULL, $7)
                     ON CONFLICT(jti) DO NOTHING",
                    &[&jti, &name, &subject, &alg, &aud_json, &expires_at, &now],
                )
                .await
                .context("inserting token into PostgreSQL")?;
            Ok(())
        }
    }
}

pub async fn status(pool: &DbPool, jti: &str) -> Result<JtiStatus> {
    if jti.is_empty() {
        return Ok(JtiStatus::Unknown);
    }
    match pool {
        DbPool::Sqlite(conn) => {
            let guard = conn.lock().await;
            let row: Option<i64> = guard
                .query_row(
                    "SELECT revoked FROM tokens WHERE jti = ?1",
                    params![jti],
                    |r| r.get(0),
                )
                .optional()
                .context("checking token status in SQLite")?;
            Ok(match row {
                None => JtiStatus::Unknown,
                Some(0) => JtiStatus::Active,
                Some(_) => JtiStatus::Revoked,
            })
        }
        DbPool::Postgres(client) => {
            let row = client
                .query_opt("SELECT revoked FROM tokens WHERE jti = $1", &[&jti])
                .await
                .context("checking token status in PostgreSQL")?;
            Ok(match row {
                None => JtiStatus::Unknown,
                Some(r) => {
                    let rev: bool = r.get(0);
                    if rev {
                        JtiStatus::Revoked
                    } else {
                        JtiStatus::Active
                    }
                }
            })
        }
    }
}

pub async fn revoke(pool: &DbPool, jti: &str) -> Result<()> {
    let now = unix_now() as i64;
    match pool {
        DbPool::Sqlite(conn) => {
            let guard = conn.lock().await;
            guard
                .execute(
                    "INSERT INTO tokens (jti, name, subject, alg, audiences_json, expires_at, revoked, revoked_at, created_at)
                     VALUES (?1, 'external-tombstone', 'unknown', 'external', '[]', 0, 1, ?2, ?2)
                     ON CONFLICT(jti) DO UPDATE SET revoked = 1, revoked_at = COALESCE(tokens.revoked_at, ?2)",
                    params![jti, now],
                )
                .context("revoking token in SQLite")?;
            Ok(())
        }
        DbPool::Postgres(client) => {
            client
                .execute(
                    "INSERT INTO tokens (jti, name, subject, alg, audiences_json, expires_at, revoked, revoked_at, created_at)
                     VALUES ($1, 'external-tombstone', 'unknown', 'external', '[]', 0, TRUE, $2, $2)
                     ON CONFLICT(jti) DO UPDATE SET revoked = TRUE, revoked_at = COALESCE(tokens.revoked_at, $2)",
                    &[&jti, &now],
                )
                .await
                .context("revoking token in PostgreSQL")?;
            Ok(())
        }
    }
}

pub async fn revoke_all_for_subject(pool: &DbPool, subject: &str) -> Result<Vec<(String, i64)>> {
    let now = unix_now() as i64;
    let active: Vec<TokenRecord> = list(pool, Some(subject))
        .await?
        .into_iter()
        .filter(|r| !r.revoked)
        .collect();
    if active.is_empty() {
        return Ok(Vec::new());
    }
    match pool {
        DbPool::Sqlite(conn) => {
            let guard = conn.lock().await;
            guard
                .execute(
                    "UPDATE tokens SET revoked = 1, revoked_at = COALESCE(revoked_at, ?1) WHERE subject = ?2 AND revoked = 0",
                    params![now, subject],
                )
                .context("revoking all subject tokens in SQLite")?;
        }
        DbPool::Postgres(client) => {
            client
                .execute(
                    "UPDATE tokens SET revoked = TRUE, revoked_at = COALESCE(revoked_at, $1) WHERE subject = $2 AND revoked = FALSE",
                    &[&now, &subject],
                )
                .await
                .context("revoking all subject tokens in PostgreSQL")?;
        }
    }
    Ok(active.into_iter().map(|r| (r.jti, r.expires_at)).collect())
}

pub async fn list(pool: &DbPool, subject_filter: Option<&str>) -> Result<Vec<TokenRecord>> {
    match pool {
        DbPool::Sqlite(conn) => {
            let guard = conn.lock().await;
            let mut out = Vec::new();
            let (sql, bind): (&str, Option<&str>) = match subject_filter {
                Some(s) => (
                    "SELECT jti, name, subject, alg, audiences_json, expires_at, revoked, revoked_at, created_at
                     FROM tokens WHERE subject = ?1 ORDER BY created_at DESC",
                    Some(s),
                ),
                None => (
                    "SELECT jti, name, subject, alg, audiences_json, expires_at, revoked, revoked_at, created_at
                     FROM tokens ORDER BY created_at DESC",
                    None,
                ),
            };
            let mut stmt = guard.prepare(sql)?;
            let mut rows = match bind {
                Some(s) => stmt.query(params![s])?,
                None => stmt.query([])?,
            };
            while let Some(r) = rows.next()? {
                let aud_json: String = r.get(4)?;
                let revoked_i: i64 = r.get(6)?;
                out.push(TokenRecord {
                    jti: r.get(0)?,
                    name: r.get(1)?,
                    subject: r.get(2)?,
                    alg: r.get(3)?,
                    audiences: serde_json::from_str(&aud_json).unwrap_or_default(),
                    expires_at: r.get(5)?,
                    revoked: revoked_i != 0,
                    revoked_at: r.get(7)?,
                    created_at: r.get(8)?,
                });
            }
            Ok(out)
        }
        DbPool::Postgres(client) => {
            let rows = match subject_filter {
                Some(s) => {
                    client
                        .query(
                            "SELECT jti, name, subject, alg, audiences_json, expires_at, revoked, revoked_at, created_at
                             FROM tokens WHERE subject = $1 ORDER BY created_at DESC",
                            &[&s],
                        )
                        .await?
                }
                None => {
                    client
                        .query(
                            "SELECT jti, name, subject, alg, audiences_json, expires_at, revoked, revoked_at, created_at
                             FROM tokens ORDER BY created_at DESC",
                            &[],
                        )
                        .await?
                }
            };
            Ok(rows
                .into_iter()
                .map(|r| {
                    let aud_json: String = r.get(4);
                    TokenRecord {
                        jti: r.get(0),
                        name: r.get(1),
                        subject: r.get(2),
                        alg: r.get(3),
                        audiences: serde_json::from_str(&aud_json).unwrap_or_default(),
                        expires_at: r.get(5),
                        revoked: r.get(6),
                        revoked_at: r.get(7),
                        created_at: r.get(8),
                    }
                })
                .collect())
        }
    }
}

pub async fn get(pool: &DbPool, jti: &str) -> Result<Option<TokenRecord>> {
    match pool {
        DbPool::Sqlite(conn) => {
            let guard = conn.lock().await;
            let row = guard
                .query_row(
                    "SELECT jti, name, subject, alg, audiences_json, expires_at, revoked, revoked_at, created_at
                     FROM tokens WHERE jti = ?1",
                    params![jti],
                    |r| {
                        let aud_json: String = r.get(4)?;
                        let revoked_i: i64 = r.get(6)?;
                        Ok(TokenRecord {
                            jti: r.get(0)?,
                            name: r.get(1)?,
                            subject: r.get(2)?,
                            alg: r.get(3)?,
                            audiences: serde_json::from_str(&aud_json).unwrap_or_default(),
                            expires_at: r.get(5)?,
                            revoked: revoked_i != 0,
                            revoked_at: r.get(7)?,
                            created_at: r.get(8)?,
                        })
                    },
                )
                .optional()
                .context("reading token by jti from SQLite")?;
            Ok(row)
        }
        DbPool::Postgres(client) => {
            let row = client
                .query_opt(
                    "SELECT jti, name, subject, alg, audiences_json, expires_at, revoked, revoked_at, created_at
                     FROM tokens WHERE jti = $1",
                    &[&jti],
                )
                .await
                .context("reading token by jti from PostgreSQL")?;
            Ok(row.map(|r| {
                let aud_json: String = r.get(4);
                TokenRecord {
                    jti: r.get(0),
                    name: r.get(1),
                    subject: r.get(2),
                    alg: r.get(3),
                    audiences: serde_json::from_str(&aud_json).unwrap_or_default(),
                    expires_at: r.get(5),
                    revoked: r.get(6),
                    revoked_at: r.get(7),
                    created_at: r.get(8),
                }
            }))
        }
    }
}

pub async fn list_revocations(pool: &DbPool, since: Option<i64>) -> Result<Vec<RevocationEntry>> {
    let cutoff = since.unwrap_or(0);
    match pool {
        DbPool::Sqlite(conn) => {
            let guard = conn.lock().await;
            let mut stmt = guard.prepare(
                "SELECT jti, subject, COALESCE(revoked_at, created_at), expires_at
                 FROM tokens WHERE revoked != 0 AND COALESCE(revoked_at, created_at) >= ?1
                 ORDER BY COALESCE(revoked_at, created_at) DESC",
            )?;
            let mut rows = stmt.query(params![cutoff])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(RevocationEntry {
                    jti: r.get(0)?,
                    subject: r.get(1)?,
                    revoked_at: r.get(2)?,
                    expires_at: r.get(3)?,
                });
            }
            Ok(out)
        }
        DbPool::Postgres(client) => {
            let rows = client
                .query(
                    "SELECT jti, subject, COALESCE(revoked_at, created_at), expires_at
                     FROM tokens WHERE revoked = TRUE AND COALESCE(revoked_at, created_at) >= $1
                     ORDER BY COALESCE(revoked_at, created_at) DESC",
                    &[&cutoff],
                )
                .await?;
            Ok(rows
                .into_iter()
                .map(|r| RevocationEntry {
                    jti: r.get(0),
                    subject: r.get(1),
                    revoked_at: r.get(2),
                    expires_at: r.get(3),
                })
                .collect())
        }
    }
}
