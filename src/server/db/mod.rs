pub mod policies;
pub mod ssh_keys;
pub mod tokens;

use std::{path::Path, sync::Arc};

use anyhow::{Context, Result, bail};
use rusqlite::Connection;
use tokio::sync::Mutex;

const SQLITE_INIT_SQL: &str = include_str!("../../../migrations/sqlite/0001_init.sql");
const POSTGRES_INIT_SQL: &str = include_str!("../../../migrations/postgres/0001_init.sql");

#[derive(Clone)]
pub enum DbPool {
    Sqlite(Arc<Mutex<Connection>>),
    Postgres(Arc<tokio_postgres::Client>),
}

impl DbPool {
    pub async fn connect(url: &str) -> Result<Self> {
        if let Some(rest) = url.strip_prefix("sqlite://") {
            let raw_path = rest.split('?').next().unwrap_or(rest);
            let conn = if raw_path == ":memory:" || raw_path.is_empty() {
                Connection::open_in_memory().context("opening in-memory sqlite database")?
            } else {
                let p = Path::new(raw_path);
                if let Some(parent) = p.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent).with_context(|| {
                        format!("creating parent dir for sqlite db {}", p.display())
                    })?;
                }
                Connection::open(p).with_context(|| format!("opening sqlite db {}", p.display()))?
            };
            conn.pragma_update(None, "journal_mode", "WAL")
                .context("enabling SQLite WAL mode")?;
            conn.pragma_update(None, "foreign_keys", "ON")
                .context("enabling SQLite foreign_keys")?;
            let pool = Self::Sqlite(Arc::new(Mutex::new(conn)));
            pool.migrate().await?;
            Ok(pool)
        } else if url.starts_with("postgres://") || url.starts_with("postgresql://") {
            let tls_cfg = rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
            let tls = tokio_postgres_rustls::MakeRustlsConnect::new(tls_cfg);
            let (client, connection) = tokio_postgres::connect(url, tls)
                .await
                .context("connecting to PostgreSQL database")?;
            tokio::spawn(async move {
                if let Err(err) = connection.await {
                    tracing::error!(error = %err, "PostgreSQL connection error");
                }
            });
            let pool = Self::Postgres(Arc::new(client));
            pool.migrate().await?;
            Ok(pool)
        } else {
            bail!("unsupported database URL scheme (expected sqlite:// or postgres://)")
        }
    }

    pub async fn migrate(&self) -> Result<()> {
        match self {
            Self::Sqlite(conn) => {
                let guard = conn.lock().await;
                guard
                    .execute_batch(SQLITE_INIT_SQL)
                    .context("applying SQLite migrations")?;
                Ok(())
            }
            Self::Postgres(client) => {
                client
                    .batch_execute(POSTGRES_INIT_SQL)
                    .await
                    .context("applying PostgreSQL migrations")?;
                Ok(())
            }
        }
    }

    pub async fn ping(&self) -> Result<()> {
        match self {
            Self::Sqlite(conn) => {
                let guard = conn.lock().await;
                let _: i64 = guard
                    .query_row("SELECT 1", [], |row| row.get(0))
                    .context("pinging SQLite")?;
                Ok(())
            }
            Self::Postgres(client) => {
                client
                    .query_one("SELECT 1", &[])
                    .await
                    .context("pinging PostgreSQL")?;
                Ok(())
            }
        }
    }
}
