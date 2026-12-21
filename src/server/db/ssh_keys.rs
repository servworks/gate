use anyhow::{Context, Result};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::server::{
    db::DbPool,
    token::{ServworksClaims, unix_now},
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoredScope {
    pub admin: bool,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub audiences: Vec<String>,
    #[serde(default)]
    pub claims: ServworksClaims,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_jti: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SshKeyRecord {
    pub id: String,
    pub subject: String,
    pub name: String,
    pub public_key: String,
    pub fingerprint: String,
    pub scope: StoredScope,
    pub created_at: i64,
}

pub async fn insert(
    pool: &DbPool,
    subject: &str,
    name: &str,
    public_key: &str,
    fingerprint: &str,
    scope: &StoredScope,
) -> Result<SshKeyRecord> {
    let id = Uuid::now_v7().to_string();
    let now = unix_now() as i64;
    let scope_json = serde_json::to_string(scope)?;
    match pool {
        DbPool::Sqlite(conn) => {
            let guard = conn.lock().await;
            guard
                .execute(
                    "INSERT INTO ssh_keys (id, subject, name, public_key, fingerprint, scope_json, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![id, subject, name, public_key, fingerprint, scope_json, now],
                )
                .context("inserting ssh key into SQLite")?;
        }
        DbPool::Postgres(client) => {
            client
                .execute(
                    "INSERT INTO ssh_keys (id, subject, name, public_key, fingerprint, scope_json, created_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7)",
                    &[&id, &subject, &name, &public_key, &fingerprint, &scope_json, &now],
                )
                .await
                .context("inserting ssh key into PostgreSQL")?;
        }
    }
    Ok(SshKeyRecord {
        id,
        subject: subject.to_owned(),
        name: name.to_owned(),
        public_key: public_key.to_owned(),
        fingerprint: fingerprint.to_owned(),
        scope: scope.clone(),
        created_at: now,
    })
}

pub async fn find_by_fingerprint(pool: &DbPool, fp: &str) -> Result<Option<SshKeyRecord>> {
    match pool {
        DbPool::Sqlite(conn) => {
            let guard = conn.lock().await;
            let row = guard
                .query_row(
                    "SELECT id, subject, name, public_key, fingerprint, scope_json, created_at
                     FROM ssh_keys WHERE fingerprint = ?1",
                    params![fp],
                    |r| {
                        let scope_json: String = r.get(5)?;
                        Ok(SshKeyRecord {
                            id: r.get(0)?,
                            subject: r.get(1)?,
                            name: r.get(2)?,
                            public_key: r.get(3)?,
                            fingerprint: r.get(4)?,
                            scope: serde_json::from_str(&scope_json).unwrap_or_default(),
                            created_at: r.get(6)?,
                        })
                    },
                )
                .optional()
                .context("looking up ssh key by fingerprint in SQLite")?;
            Ok(row)
        }
        DbPool::Postgres(client) => {
            let row = client
                .query_opt(
                    "SELECT id, subject, name, public_key, fingerprint, scope_json, created_at
                     FROM ssh_keys WHERE fingerprint = $1",
                    &[&fp],
                )
                .await
                .context("looking up ssh key by fingerprint in PostgreSQL")?;
            Ok(row.map(|r| {
                let scope_json: String = r.get(5);
                SshKeyRecord {
                    id: r.get(0),
                    subject: r.get(1),
                    name: r.get(2),
                    public_key: r.get(3),
                    fingerprint: r.get(4),
                    scope: serde_json::from_str(&scope_json).unwrap_or_default(),
                    created_at: r.get(6),
                }
            }))
        }
    }
}

pub async fn get_by_id(pool: &DbPool, id: &str) -> Result<Option<SshKeyRecord>> {
    match pool {
        DbPool::Sqlite(conn) => {
            let guard = conn.lock().await;
            let row = guard
                .query_row(
                    "SELECT id, subject, name, public_key, fingerprint, scope_json, created_at
                     FROM ssh_keys WHERE id = ?1",
                    params![id],
                    |r| {
                        let scope_json: String = r.get(5)?;
                        Ok(SshKeyRecord {
                            id: r.get(0)?,
                            subject: r.get(1)?,
                            name: r.get(2)?,
                            public_key: r.get(3)?,
                            fingerprint: r.get(4)?,
                            scope: serde_json::from_str(&scope_json).unwrap_or_default(),
                            created_at: r.get(6)?,
                        })
                    },
                )
                .optional()
                .context("looking up ssh key by id in SQLite")?;
            Ok(row)
        }
        DbPool::Postgres(client) => {
            let row = client
                .query_opt(
                    "SELECT id, subject, name, public_key, fingerprint, scope_json, created_at
                     FROM ssh_keys WHERE id = $1",
                    &[&id],
                )
                .await
                .context("looking up ssh key by id in PostgreSQL")?;
            Ok(row.map(|r| {
                let scope_json: String = r.get(5);
                SshKeyRecord {
                    id: r.get(0),
                    subject: r.get(1),
                    name: r.get(2),
                    public_key: r.get(3),
                    fingerprint: r.get(4),
                    scope: serde_json::from_str(&scope_json).unwrap_or_default(),
                    created_at: r.get(6),
                }
            }))
        }
    }
}

pub async fn list(pool: &DbPool, subject_filter: Option<&str>) -> Result<Vec<SshKeyRecord>> {
    match pool {
        DbPool::Sqlite(conn) => {
            let guard = conn.lock().await;
            let (sql, bind) = match subject_filter {
                Some(s) => (
                    "SELECT id, subject, name, public_key, fingerprint, scope_json, created_at
                     FROM ssh_keys WHERE subject = ?1 ORDER BY created_at DESC",
                    Some(s),
                ),
                None => (
                    "SELECT id, subject, name, public_key, fingerprint, scope_json, created_at
                     FROM ssh_keys ORDER BY created_at DESC",
                    None,
                ),
            };
            let mut stmt = guard.prepare(sql)?;
            let mut rows = match bind {
                Some(s) => stmt.query(params![s])?,
                None => stmt.query([])?,
            };
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                let scope_json: String = r.get(5)?;
                out.push(SshKeyRecord {
                    id: r.get(0)?,
                    subject: r.get(1)?,
                    name: r.get(2)?,
                    public_key: r.get(3)?,
                    fingerprint: r.get(4)?,
                    scope: serde_json::from_str(&scope_json).unwrap_or_default(),
                    created_at: r.get(6)?,
                });
            }
            Ok(out)
        }
        DbPool::Postgres(client) => {
            let rows = match subject_filter {
                Some(s) => client
                    .query(
                        "SELECT id, subject, name, public_key, fingerprint, scope_json, created_at
                             FROM ssh_keys WHERE subject = $1 ORDER BY created_at DESC",
                        &[&s],
                    )
                    .await?,
                None => client
                    .query(
                        "SELECT id, subject, name, public_key, fingerprint, scope_json, created_at
                             FROM ssh_keys ORDER BY created_at DESC",
                        &[],
                    )
                    .await?,
            };
            Ok(rows
                .into_iter()
                .map(|r| {
                    let scope_json: String = r.get(5);
                    SshKeyRecord {
                        id: r.get(0),
                        subject: r.get(1),
                        name: r.get(2),
                        public_key: r.get(3),
                        fingerprint: r.get(4),
                        scope: serde_json::from_str(&scope_json).unwrap_or_default(),
                        created_at: r.get(6),
                    }
                })
                .collect())
        }
    }
}

pub async fn delete(pool: &DbPool, id: &str) -> Result<bool> {
    match pool {
        DbPool::Sqlite(conn) => {
            let guard = conn.lock().await;
            let n = guard
                .execute("DELETE FROM ssh_keys WHERE id = ?1", params![id])
                .context("deleting ssh key in SQLite")?;
            Ok(n > 0)
        }
        DbPool::Postgres(client) => {
            let n = client
                .execute("DELETE FROM ssh_keys WHERE id = $1", &[&id])
                .await
                .context("deleting ssh key in PostgreSQL")?;
            Ok(n > 0)
        }
    }
}
