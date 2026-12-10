mod read;
mod write;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use rusqlite::{Connection, OpenFlags};
use thiserror::Error;

pub use read::{
    DashboardData, EvidenceView, KnownVendor, ListRow, PendingRevision, ReportRow, cursor,
    dashboard, evidence_by_ids, known_cve_ids, known_vendor_urls, known_vendors, list_reports,
    load_report, pending_revisions, report_count, report_ids,
};
pub use write::{
    AdvisoryHead, ApplyBatch, BatchItem, CacheEntry, CreatedRevision, EvidenceDraft,
    LatestRevision, PublishDraft, VendorCheckDraft, apply_batch, cache_get, cache_put,
    extend_cache_freshness, finish_run, insert_run, insert_synthetic_reports, load_cooldowns,
    mark_attempt, mark_interrupted, model_call_total, publish_report, record_model_call,
    save_catalog, save_cooldown, touch_vendor,
};

const V1: &str = include_str!("sql/v1.sql");
const V2: &str = include_str!("sql/v2.sql");
pub const LATEST_SCHEMA: i32 = 2;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("Speicher: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("Speicher: {0}")]
    Message(String),
    #[error("Task beendet")]
    Join,
}

pub type StoreResult<T> = Result<T, StoreError>;

#[derive(Clone)]
pub struct Store {
    path: PathBuf,
    write: Arc<Mutex<()>>,
}

impl Store {
    pub fn open(data_dir: &Path, config_path: &Path) -> StoreResult<Self> {
        std::fs::create_dir_all(data_dir).map_err(|err| StoreError::Message(err.to_string()))?;
        let path = data_dir.join("archive.sqlite");
        let conn = open_conn(&path)?;
        migrate(&conn, data_dir, config_path)?;
        mark_interrupted(
            &conn,
            &Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        )?;
        Ok(Self {
            path,
            write: Arc::new(Mutex::new(())),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub async fn write_with<T, F>(&self, task: F) -> StoreResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> StoreResult<T> + Send + 'static,
    {
        let path = self.path.clone();
        let write = Arc::clone(&self.write);
        tokio::task::spawn_blocking(move || {
            let _guard = write.lock().unwrap_or_else(|err| err.into_inner());
            let conn = open_conn(&path)?;
            task(&conn)
        })
        .await
        .map_err(|_| StoreError::Join)?
    }

    pub async fn read_with<T, F>(&self, task: F) -> StoreResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> StoreResult<T> + Send + 'static,
    {
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            let conn = open_conn(&path)?;
            task(&conn)
        })
        .await
        .map_err(|_| StoreError::Join)?
    }

    pub fn backup_file(&self, dest: &Path) -> StoreResult<()> {
        let _guard = self.write.lock().unwrap_or_else(|err| err.into_inner());
        let src = open_conn(&self.path)?;
        backup_database(&src, dest)
    }
}

pub fn open_conn(path: &Path) -> StoreResult<Connection> {
    let conn = Connection::open(path)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", "5000")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    Ok(conn)
}

pub fn backup_database(src: &Connection, dest: &Path) -> StoreResult<()> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|err| StoreError::Message(err.to_string()))?;
    }
    if dest.exists() {
        std::fs::remove_file(dest).map_err(|err| StoreError::Message(err.to_string()))?;
    }
    let mut dst = Connection::open(dest)?;
    let backup = rusqlite::backup::Backup::new(src, &mut dst)?;
    backup.step(-1)?;
    Ok(())
}

pub fn migrate(conn: &Connection, data_dir: &Path, config_path: &Path) -> StoreResult<()> {
    let current = schema_version(conn)?;
    if current >= LATEST_SCHEMA {
        return Ok(());
    }
    if current > 0 {
        let stamp = Utc::now().format("%Y%m%dT%H%M%SZ");
        let snap_dir = data_dir.join("snapshots");
        std::fs::create_dir_all(&snap_dir).map_err(|err| StoreError::Message(err.to_string()))?;
        backup_database(
            conn,
            &snap_dir.join(format!("archive-v{current}-{stamp}.sqlite")),
        )?;
        if config_path.exists() {
            std::fs::copy(
                config_path,
                snap_dir.join(format!("config-v{current}-{stamp}.toml")),
            )
            .map_err(|err| StoreError::Message(err.to_string()))?;
        }
    }
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let applied = (|| -> StoreResult<()> {
        if current < 1 {
            conn.execute_batch(V1)?;
            conn.execute("INSERT INTO schema_meta (version) VALUES (1)", [])?;
        }
        if current < 2 {
            conn.execute_batch(V2)?;
            conn.execute("UPDATE schema_meta SET version = 2", [])?;
        }
        Ok(())
    })();
    match applied {
        Ok(()) => {
            conn.execute_batch("COMMIT")?;
            Ok(())
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(err)
        }
    }
}

pub fn schema_version(conn: &Connection) -> StoreResult<i32> {
    let exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_meta'",
        [],
        |row| row.get(0),
    )?;
    if exists == 0 {
        return Ok(0);
    }
    Ok(
        conn.query_row("SELECT version FROM schema_meta LIMIT 1", [], |row| {
            row.get(0)
        })?,
    )
}

pub fn apply_v1_for_test(conn: &Connection) -> StoreResult<()> {
    conn.execute_batch(V1)?;
    conn.execute("INSERT INTO schema_meta (version) VALUES (1)", [])?;
    Ok(())
}

#[derive(Debug)]
pub struct RestoreReport {
    pub reports: i64,
    pub integrity: String,
}

pub fn restore_into(snapshot: &Path, config: &Path, into: &Path) -> StoreResult<RestoreReport> {
    if into.exists() {
        let mut entries =
            std::fs::read_dir(into).map_err(|err| StoreError::Message(err.to_string()))?;
        if entries.next().is_some() {
            return Err(StoreError::Message("Zielverzeichnis ist nicht leer".into()));
        }
    }
    std::fs::create_dir_all(into).map_err(|err| StoreError::Message(err.to_string()))?;
    let src = Connection::open_with_flags(snapshot, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let dest_db = into.join("archive.sqlite");
    backup_database(&src, &dest_db)?;
    std::fs::copy(config, into.join("config.toml"))
        .map_err(|err| StoreError::Message(err.to_string()))?;
    let check = open_conn(&dest_db)?;
    let integrity: String = check.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    if integrity != "ok" {
        return Err(StoreError::Message(format!("Integrität: {integrity}")));
    }
    let reports = report_count(&check)?;
    Ok(RestoreReport { reports, integrity })
}
