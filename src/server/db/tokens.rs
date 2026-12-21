use std::collections::HashSet;

use anyhow::{Context, Result};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_jti: Option<String>,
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
    insert_with_parent(pool, jti, name, subject, alg, audiences, expires_at, None).await
}

#[allow(clippy::too_many_arguments)]
pub async fn insert_with_parent(
    pool: &DbPool,
    jti: &str,
    name: &str,
    subject: &str,
    alg: &str,
    audiences: &[String],
    expires_at: i64,
    parent_jti: Option<&str>,
) -> Result<()> {
    let now = unix_now() as i64;
    let aud_json = serde_json::to_string(audiences)?;
    let parent = parent_jti.filter(|s| !s.is_empty());
    match pool {
        DbPool::Sqlite(conn) => {
            let guard = conn.lock().await;
            guard
                .execute(
                    "INSERT INTO tokens (jti, name, subject, alg, audiences_json, expires_at, revoked, revoked_at, created_at, parent_jti)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, NULL, ?7, ?8)
                     ON CONFLICT(jti) DO NOTHING",
                    params![jti, name, subject, alg, aud_json, expires_at, now, parent],
                )
                .context("inserting token into SQLite")?;
            Ok(())
        }
        DbPool::Postgres(client) => {
            client
                .execute(
                    "INSERT INTO tokens (jti, name, subject, alg, audiences_json, expires_at, revoked, revoked_at, created_at, parent_jti)
                     VALUES ($1, $2, $3, $4, $5, $6, FALSE, NULL, $7, $8)
                     ON CONFLICT(jti) DO NOTHING",
                    &[&jti, &name, &subject, &alg, &aud_json, &expires_at, &now, &parent],
                )
                .await
                .context("inserting token into PostgreSQL")?;
            Ok(())
        }
    }
}

pub async fn is_revoked_chain(pool: &DbPool, jti: &str) -> Result<bool> {
    if jti.is_empty() {
        return Ok(false);
    }
    let mut visited = HashSet::new();
    let mut current = jti.to_owned();
    for _ in 0..16 {
        if !visited.insert(current.clone()) {
            return Ok(true);
        }
        match get(pool, &current).await? {
            None => return Ok(false),
            Some(rec) => {
                if rec.revoked {
                    return Ok(true);
                }
                match rec.parent_jti {
                    Some(parent) if !parent.is_empty() => current = parent,
                    _ => return Ok(false),
                }
            }
        }
    }
    Ok(true)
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

pub async fn revoke(
    pool: &DbPool,
    jti: &str,
) -> Result<Vec<(String, Option<String>, Option<i64>)>> {
    let now = unix_now() as i64;
    match pool {
        DbPool::Sqlite(conn) => {
            let mut guard = conn.lock().await;
            let tx = guard
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .context("starting SQLite revoke transaction")?;
            tx.execute(
                "INSERT INTO tokens (jti, name, subject, alg, audiences_json, expires_at, revoked, revoked_at, created_at, parent_jti)
                 VALUES (?1, 'external-tombstone', 'unknown', 'external', '[]', 0, 1, ?2, ?2, NULL)
                 ON CONFLICT(jti) DO UPDATE SET revoked = 1, revoked_at = COALESCE(tokens.revoked_at, ?2)",
                params![jti, now],
            )
            .context("revoking token in SQLite")?;
            let mut out = Vec::new();
            {
                let mut stmt = tx.prepare(
                    "WITH RECURSIVE tree(jti) AS (
                         SELECT ?1
                         UNION
                         SELECT t.jti FROM tokens t JOIN tree ON t.parent_jti = tree.jti
                     )
                     UPDATE tokens
                     SET revoked = 1, revoked_at = COALESCE(revoked_at, ?2)
                     WHERE jti IN (SELECT jti FROM tree)
                     RETURNING jti, name, subject, expires_at",
                )?;
                let mut rows = stmt.query(params![jti, now])?;
                while let Some(r) = rows.next()? {
                    let rjti: String = r.get(0)?;
                    let name: String = r.get(1)?;
                    let subject: String = r.get(2)?;
                    let expires_at: i64 = r.get(3)?;
                    if name == "external-tombstone" && subject == "unknown" && expires_at == 0 {
                        out.push((rjti, None, None));
                    } else {
                        out.push((rjti, Some(subject), Some(expires_at)));
                    }
                }
            }
            tx.commit()
                .context("committing SQLite revoke transaction")?;
            Ok(out)
        }
        DbPool::Postgres(client) => {
            client
                .execute(
                    "INSERT INTO tokens (jti, name, subject, alg, audiences_json, expires_at, revoked, revoked_at, created_at, parent_jti)
                     VALUES ($1, 'external-tombstone', 'unknown', 'external', '[]', 0, TRUE, $2, $2, NULL)
                     ON CONFLICT(jti) DO UPDATE SET revoked = TRUE, revoked_at = COALESCE(tokens.revoked_at, $2)",
                    &[&jti, &now],
                )
                .await
                .context("revoking token in PostgreSQL")?;
            let rows = client
                .query(
                    "WITH RECURSIVE tree(jti) AS (
                         SELECT $1::TEXT
                         UNION
                         SELECT t.jti FROM tokens t JOIN tree ON t.parent_jti = tree.jti
                     )
                     UPDATE tokens
                     SET revoked = TRUE, revoked_at = COALESCE(revoked_at, $2)
                     WHERE jti IN (SELECT jti FROM tree)
                     RETURNING jti, name, subject, expires_at",
                    &[&jti, &now],
                )
                .await
                .context("cascading token revocation in PostgreSQL")?;
            Ok(rows
                .into_iter()
                .map(|r| {
                    let rjti: String = r.get(0);
                    let name: String = r.get(1);
                    let subject: String = r.get(2);
                    let expires_at: i64 = r.get(3);
                    if name == "external-tombstone" && subject == "unknown" && expires_at == 0 {
                        (rjti, None, None)
                    } else {
                        (rjti, Some(subject), Some(expires_at))
                    }
                })
                .collect())
        }
    }
}

pub async fn revoke_all_for_subject(
    pool: &DbPool,
    subject: &str,
) -> Result<Vec<(String, String, i64)>> {
    let now = unix_now() as i64;
    match pool {
        DbPool::Sqlite(conn) => {
            let mut guard = conn.lock().await;
            let tx = guard
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .context("starting SQLite revoke_all transaction")?;
            let mut out = Vec::new();
            {
                let mut stmt = tx.prepare(
                    "WITH RECURSIVE tree(jti) AS (
                         SELECT jti FROM tokens WHERE subject = ?2 AND revoked = 0
                         UNION
                         SELECT t.jti FROM tokens t JOIN tree ON t.parent_jti = tree.jti
                     )
                     UPDATE tokens
                     SET revoked = 1, revoked_at = COALESCE(revoked_at, ?1)
                     WHERE revoked = 0 AND jti IN (SELECT jti FROM tree)
                     RETURNING jti, subject, expires_at",
                )?;
                let mut rows = stmt.query(params![now, subject])?;
                while let Some(r) = rows.next()? {
                    out.push((r.get(0)?, r.get(1)?, r.get(2)?));
                }
            }
            tx.commit()
                .context("committing SQLite revoke_all transaction")?;
            Ok(out)
        }
        DbPool::Postgres(client) => {
            let rows = client
                .query(
                    "WITH RECURSIVE tree(jti) AS (
                         SELECT jti FROM tokens WHERE subject = $2 AND revoked = FALSE
                         UNION
                         SELECT t.jti FROM tokens t JOIN tree ON t.parent_jti = tree.jti
                     )
                     UPDATE tokens
                     SET revoked = TRUE, revoked_at = COALESCE(revoked_at, $1)
                     WHERE revoked = FALSE AND jti IN (SELECT jti FROM tree)
                     RETURNING jti, subject, expires_at",
                    &[&now, &subject],
                )
                .await
                .context("revoking all subject tokens in PostgreSQL")?;
            Ok(rows
                .into_iter()
                .map(|r| (r.get(0), r.get(1), r.get(2)))
                .collect())
        }
    }
}

pub async fn list(pool: &DbPool, subject_filter: Option<&str>) -> Result<Vec<TokenRecord>> {
    match pool {
        DbPool::Sqlite(conn) => {
            let guard = conn.lock().await;
            let mut out = Vec::new();
            let (sql, bind): (&str, Option<&str>) = match subject_filter {
                Some(s) => (
                    "SELECT jti, name, subject, alg, audiences_json, expires_at, revoked, revoked_at, created_at, parent_jti
                     FROM tokens WHERE subject = ?1 ORDER BY created_at DESC",
                    Some(s),
                ),
                None => (
                    "SELECT jti, name, subject, alg, audiences_json, expires_at, revoked, revoked_at, created_at, parent_jti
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
                    parent_jti: r.get(9)?,
                });
            }
            Ok(out)
        }
        DbPool::Postgres(client) => {
            let rows = match subject_filter {
                Some(s) => {
                    client
                        .query(
                            "SELECT jti, name, subject, alg, audiences_json, expires_at, revoked, revoked_at, created_at, parent_jti
                             FROM tokens WHERE subject = $1 ORDER BY created_at DESC",
                            &[&s],
                        )
                        .await?
                }
                None => {
                    client
                        .query(
                            "SELECT jti, name, subject, alg, audiences_json, expires_at, revoked, revoked_at, created_at, parent_jti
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
                        parent_jti: r.get(9),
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
                    "SELECT jti, name, subject, alg, audiences_json, expires_at, revoked, revoked_at, created_at, parent_jti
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
                            parent_jti: r.get(9)?,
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
                    "SELECT jti, name, subject, alg, audiences_json, expires_at, revoked, revoked_at, created_at, parent_jti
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
                    parent_jti: r.get(9),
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
