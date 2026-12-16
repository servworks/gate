//! Generic S3 backup upload, scheduled snapshot, retention pruning, and restore verification via `oath::s3`.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use chrono::Utc;

pub use oath::s3::{S3Client, S3Config as S3BackupConfig, parse_s3_url};

/// Uploads a local backup file to a generic S3-compatible endpoint (with optional AEAD encryption).
pub async fn upload_backup_file(
    cfg: &S3BackupConfig,
    local_file: &Path,
    object_name: &str,
) -> Result<String> {
    let client = S3Client::new(cfg.clone())?;
    let key = client.put_backup_file(local_file, object_name).await?;
    Ok(format!("s3://{}/{key}", cfg.bucket))
}

/// Downloads and decrypts (if encrypted) a backup object from S3 to verify readability and integrity.
pub async fn verify_s3_backup(cfg: &S3BackupConfig, object_name: &str) -> Result<usize> {
    let client = S3Client::new(cfg.clone())?;
    let bytes = client.get_backup_bytes(object_name).await?.ok_or_else(|| {
        anyhow!(
            "backup object {object_name:?} not found in bucket {}",
            cfg.bucket
        )
    })?;
    ensure!(!bytes.is_empty(), "backup object {object_name:?} is empty");
    Ok(bytes.len())
}

/// Runs one SQLite backup cycle: copies the DB, uploads to S3, and prunes beyond `retention_count`.
pub async fn run_sqlite_s3_backup_once(
    sqlite_db_url: &str,
    cfg: &S3BackupConfig,
) -> Result<(String, Vec<String>)> {
    let sqlite_path = sqlite_db_url
        .strip_prefix("sqlite://")
        .ok_or_else(|| anyhow!("scheduled backup only supports sqlite:// database URLs"))?
        .split('?')
        .next()
        .unwrap_or_default();
    let tmp = tempfile::tempdir().context("creating temporary backup dir")?;
    let stamp = Utc::now().format("%Y%m%dT%H%M%SZ");
    let object_name = format!("gate-{stamp}.db");
    let snapshot = tmp.path().join(&object_name);
    tokio::fs::copy(sqlite_path, &snapshot)
        .await
        .with_context(|| format!("copying sqlite db {sqlite_path}"))?;

    let client = S3Client::new(cfg.clone())?;
    let uploaded_key = client.put_backup_file(&snapshot, &object_name).await?;
    let pruned = if let Some(keep) = cfg.retention_count {
        client.prune_prefix("gate-", keep).await.unwrap_or_default()
    } else {
        Vec::new()
    };
    Ok((format!("s3://{}/{uploaded_key}", cfg.bucket), pruned))
}

/// Spawns a periodic background task uploading SQLite backups to `[backup.s3]`.
pub fn spawn_scheduled_backup(
    database_url: String,
    cfg: S3BackupConfig,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    let period = interval.max(Duration::from_secs(60));
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            match run_sqlite_s3_backup_once(&database_url, &cfg).await {
                Ok((target, pruned)) => {
                    tracing::info!(
                        target = %target,
                        pruned = pruned.len(),
                        "completed scheduled S3 backup"
                    );
                }
                Err(err) => {
                    tracing::warn!(%err, "scheduled S3 backup failed");
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_s3_url_roundtrips() {
        let (bucket, key) = parse_s3_url("s3://backups/gate/2026-12-12.db").unwrap();
        assert_eq!(bucket, "backups");
        assert_eq!(key, "gate/2026-12-12.db");
        assert!(parse_s3_url("https://example.com/a/b").is_err());
    }
}
