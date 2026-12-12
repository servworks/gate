use std::collections::BTreeSet;

use anyhow::{Context, Result};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::server::{
    db::DbPool,
    token::{ServworksClaims, unix_now},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupPolicy {
    pub group_name: String,
    pub description: String,
    pub admin: bool,
    pub audiences: Vec<String>,
    pub claims: ServworksClaims,
    pub updated_at: i64,
}

pub async fn upsert(
    pool: &DbPool,
    group_name: &str,
    description: &str,
    admin: bool,
    audiences: &[String],
    claims: &ServworksClaims,
) -> Result<GroupPolicy> {
    let now = unix_now() as i64;
    let aud_json = serde_json::to_string(audiences)?;
    let claims_json = serde_json::to_string(claims)?;
    let admin_i = i64::from(admin);
    match pool {
        DbPool::Sqlite(conn) => {
            let guard = conn.lock().await;
            guard
                .execute(
                    "INSERT INTO group_policies (group_name, description, admin, audiences_json, claims_json, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(group_name) DO UPDATE SET
                        description = excluded.description,
                        admin = excluded.admin,
                        audiences_json = excluded.audiences_json,
                        claims_json = excluded.claims_json,
                        updated_at = excluded.updated_at",
                    params![group_name, description, admin_i, aud_json, claims_json, now],
                )
                .context("upserting group policy in SQLite")?;
        }
        DbPool::Postgres(client) => {
            client
                .execute(
                    "INSERT INTO group_policies (group_name, description, admin, audiences_json, claims_json, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6)
                     ON CONFLICT(group_name) DO UPDATE SET
                        description = EXCLUDED.description,
                        admin = EXCLUDED.admin,
                        audiences_json = EXCLUDED.audiences_json,
                        claims_json = EXCLUDED.claims_json,
                        updated_at = EXCLUDED.updated_at",
                    &[&group_name, &description, &admin, &aud_json, &claims_json, &now],
                )
                .await
                .context("upserting group policy in PostgreSQL")?;
        }
    }
    Ok(GroupPolicy {
        group_name: group_name.to_owned(),
        description: description.to_owned(),
        admin,
        audiences: audiences.to_vec(),
        claims: claims.clone(),
        updated_at: now,
    })
}

pub async fn get(pool: &DbPool, group_name: &str) -> Result<Option<GroupPolicy>> {
    match pool {
        DbPool::Sqlite(conn) => {
            let guard = conn.lock().await;
            let row = guard
                .query_row(
                    "SELECT group_name, description, admin, audiences_json, claims_json, updated_at
                     FROM group_policies WHERE group_name = ?1",
                    params![group_name],
                    |r| {
                        let admin_i: i64 = r.get(2)?;
                        let aud_json: String = r.get(3)?;
                        let claims_json: String = r.get(4)?;
                        Ok(GroupPolicy {
                            group_name: r.get(0)?,
                            description: r.get(1)?,
                            admin: admin_i != 0,
                            audiences: serde_json::from_str(&aud_json).unwrap_or_default(),
                            claims: serde_json::from_str(&claims_json).unwrap_or_default(),
                            updated_at: r.get(5)?,
                        })
                    },
                )
                .optional()
                .context("reading group policy from SQLite")?;
            Ok(row)
        }
        DbPool::Postgres(client) => {
            let row = client
                .query_opt(
                    "SELECT group_name, description, admin, audiences_json, claims_json, updated_at
                     FROM group_policies WHERE group_name = $1",
                    &[&group_name],
                )
                .await
                .context("reading group policy from PostgreSQL")?;
            Ok(row.map(|r| {
                let aud_json: String = r.get(3);
                let claims_json: String = r.get(4);
                GroupPolicy {
                    group_name: r.get(0),
                    description: r.get(1),
                    admin: r.get(2),
                    audiences: serde_json::from_str(&aud_json).unwrap_or_default(),
                    claims: serde_json::from_str(&claims_json).unwrap_or_default(),
                    updated_at: r.get(5),
                }
            }))
        }
    }
}

pub async fn list(pool: &DbPool) -> Result<Vec<GroupPolicy>> {
    match pool {
        DbPool::Sqlite(conn) => {
            let guard = conn.lock().await;
            let mut stmt = guard.prepare(
                "SELECT group_name, description, admin, audiences_json, claims_json, updated_at
                 FROM group_policies ORDER BY group_name ASC",
            )?;
            let mut rows = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                let admin_i: i64 = r.get(2)?;
                let aud_json: String = r.get(3)?;
                let claims_json: String = r.get(4)?;
                out.push(GroupPolicy {
                    group_name: r.get(0)?,
                    description: r.get(1)?,
                    admin: admin_i != 0,
                    audiences: serde_json::from_str(&aud_json).unwrap_or_default(),
                    claims: serde_json::from_str(&claims_json).unwrap_or_default(),
                    updated_at: r.get(5)?,
                });
            }
            Ok(out)
        }
        DbPool::Postgres(client) => {
            let rows = client
                .query(
                    "SELECT group_name, description, admin, audiences_json, claims_json, updated_at
                     FROM group_policies ORDER BY group_name ASC",
                    &[],
                )
                .await?;
            Ok(rows
                .into_iter()
                .map(|r| {
                    let aud_json: String = r.get(3);
                    let claims_json: String = r.get(4);
                    GroupPolicy {
                        group_name: r.get(0),
                        description: r.get(1),
                        admin: r.get(2),
                        audiences: serde_json::from_str(&aud_json).unwrap_or_default(),
                        claims: serde_json::from_str(&claims_json).unwrap_or_default(),
                        updated_at: r.get(5),
                    }
                })
                .collect())
        }
    }
}

pub async fn delete(pool: &DbPool, group_name: &str) -> Result<bool> {
    match pool {
        DbPool::Sqlite(conn) => {
            let guard = conn.lock().await;
            let n = guard
                .execute(
                    "DELETE FROM group_policies WHERE group_name = ?1",
                    params![group_name],
                )
                .context("deleting group policy in SQLite")?;
            Ok(n > 0)
        }
        DbPool::Postgres(client) => {
            let n = client
                .execute(
                    "DELETE FROM group_policies WHERE group_name = $1",
                    &[&group_name],
                )
                .await
                .context("deleting group policy in PostgreSQL")?;
            Ok(n > 0)
        }
    }
}

/// OR-merges all policies matching `groups` into effective Servworks claims and allowed audiences.
pub async fn resolve_for_groups(
    pool: &DbPool,
    groups: &[String],
) -> Result<(bool, Vec<String>, ServworksClaims)> {
    let unique: BTreeSet<&str> = groups.iter().map(String::as_str).collect();
    let mut admin = false;
    let mut audiences = BTreeSet::new();
    let mut claims = ServworksClaims::default();
    for group_name in unique {
        if let Some(policy) = get(pool, group_name).await? {
            admin |= policy.admin || policy.claims.admin;
            for aud in policy.audiences {
                audiences.insert(aud);
            }
            claims.merge_or(&policy.claims);
        }
    }
    claims.admin |= admin;
    Ok((admin, audiences.into_iter().collect(), claims))
}
