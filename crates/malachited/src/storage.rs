//! SQLite WAL persistence for Malachite OS (malachiteos.com).
//!
//! Persists transactional configuration revisions, learned Tier-1 ML device baselines,
//! and the immutable security audit log across reboots. Gracefully falls back to
//! in-memory SQLite when running unprivileged in dev mode.

use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use malachite_config::{ConfigRevision, RouterConfig};
use malachite_ml::DeviceProfile;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: i64,
    pub timestamp: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingConfirmRecord {
    pub previous_revision: u64,
    pub candidate_revision: u64,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiMemoryEntry {
    pub id: i64,
    pub created_at: String,
    pub kind: String,
    pub subject: String,
    pub note: String,
}

pub struct StateStore {
    conn: Mutex<Connection>,
    db_path: String,
}

impl StateStore {
    pub fn open(state_dir: &Path) -> Self {
        let db_file = state_dir.join("malachite.db");

        let (conn, db_path) = match std::fs::create_dir_all(state_dir)
            .ok()
            .and_then(|_| Connection::open(&db_file).ok())
        {
            Some(conn) => (conn, db_file.to_string_lossy().into_owned()),
            None => (
                Connection::open_in_memory().expect("failed to open in-memory SQLite"),
                ":memory:".to_string(),
            ),
        };

        let _ = conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA cache_size=-262144;
             PRAGMA mmap_size=536870912;
             PRAGMA temp_store=MEMORY;",
        );

        #[cfg(unix)]
        if db_path != ":memory:" {
            use std::os::unix::fs::PermissionsExt;
            for suffix in ["", "-wal", "-shm"] {
                let p = format!("{}{}", db_path, suffix);
                let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
            }
        }

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS config_revisions (
                revision INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL,
                author TEXT NOT NULL,
                message TEXT NOT NULL,
                config_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS device_baselines (
                ip TEXT PRIMARY KEY,
                profile_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                details TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ai_memory (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                kind TEXT NOT NULL,
                subject TEXT NOT NULL,
                note TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pending_confirm (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                previous_revision INTEGER NOT NULL,
                candidate_revision INTEGER NOT NULL,
                expires_at TEXT NOT NULL
            );",
        )
        .expect("failed to initialize SQLite schema");

        Self {
            conn: Mutex::new(conn),
            db_path,
        }
    }

    pub fn db_path(&self) -> &str {
        &self.db_path
    }

    pub fn save_config_revision(&self, rev: &ConfigRevision) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| anyhow::anyhow!("state store mutex poisoned: {e}"))?;
        let config_json = serde_json::to_string(&rev.config)?;

        conn.execute(
            "INSERT OR REPLACE INTO config_revisions
                (revision, timestamp, author, message, config_json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                rev.revision as i64,
                rev.timestamp.to_rfc3339(),
                rev.author,
                rev.message,
                config_json,
            ],
        )
        .context("failed to save config revision")?;

        Ok(())
    }

    pub fn delete_config_revision(&self, revision: u64) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| anyhow::anyhow!("state store mutex poisoned: {e}"))?;
        conn.execute(
            "DELETE FROM config_revisions WHERE revision = ?1",
            params![revision as i64],
        )
        .context("failed to delete config revision")?;
        Ok(())
    }

    pub fn save_pending_confirm(
        &self,
        previous_revision: u64,
        candidate_revision: u64,
        expires_at: DateTime<Utc>,
    ) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| anyhow::anyhow!("state store mutex poisoned: {e}"))?;
        conn.execute(
            "INSERT OR REPLACE INTO pending_confirm
                (id, previous_revision, candidate_revision, expires_at)
             VALUES (1, ?1, ?2, ?3)",
            params![
                previous_revision as i64,
                candidate_revision as i64,
                expires_at.to_rfc3339(),
            ],
        )
        .context("failed to save pending_confirm")?;
        Ok(())
    }

    pub fn load_pending_confirm(&self) -> Result<Option<PendingConfirmRecord>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| anyhow::anyhow!("state store mutex poisoned: {e}"))?;
        let mut stmt = conn.prepare(
            "SELECT previous_revision, candidate_revision, expires_at
             FROM pending_confirm WHERE id = 1",
        )?;
        let mut rows = stmt.query([])?;
        if let Some(row) = rows.next()? {
            let prev: i64 = row.get(0)?;
            let cand: i64 = row.get(1)?;
            let exp_str: String = row.get(2)?;
            let expires_at = DateTime::parse_from_rfc3339(&exp_str)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            return Ok(Some(PendingConfirmRecord {
                previous_revision: prev.max(0) as u64,
                candidate_revision: cand.max(0) as u64,
                expires_at,
            }));
        }
        Ok(None)
    }

    pub fn clear_pending_confirm(&self) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| anyhow::anyhow!("state store mutex poisoned: {e}"))?;
        conn.execute("DELETE FROM pending_confirm WHERE id = 1", [])?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn load_config_revisions(&self) -> Result<Vec<ConfigRevision>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| anyhow::anyhow!("state store mutex poisoned: {e}"))?;

        let mut stmt = conn.prepare(
            "SELECT revision, timestamp, author, message, config_json
             FROM config_revisions
             ORDER BY revision ASC",
        )?;

        let rows = stmt.query_map([], |row| {
            let revision: i64 = row.get(0)?;
            let ts_str: String = row.get(1)?;
            let author: String = row.get(2)?;
            let message: String = row.get(3)?;
            let config_json: String = row.get(4)?;
            Ok((revision, ts_str, author, message, config_json))
        })?;

        let mut out = Vec::new();
        for r in rows {
            let (revision, ts_str, author, message, config_json) = r?;
            let timestamp = DateTime::parse_from_rfc3339(&ts_str)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            let config: RouterConfig = serde_json::from_str(&config_json)?;
            out.push(ConfigRevision {
                revision: revision as u64,
                timestamp,
                author,
                message,
                config,
            });
        }

        Ok(out)
    }

    pub fn save_device_profile(&self, profile: &DeviceProfile) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| anyhow::anyhow!("state store mutex poisoned: {e}"))?;
        let profile_json = serde_json::to_string(profile)?;
        conn.execute(
            "INSERT OR REPLACE INTO device_baselines (ip, profile_json, updated_at)
             VALUES (?1, ?2, ?3)",
            params![profile.ip, profile_json, Utc::now().to_rfc3339()],
        )
        .context("failed to save device profile")?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn load_device_profiles(&self) -> Result<Vec<DeviceProfile>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| anyhow::anyhow!("state store mutex poisoned: {e}"))?;
        let mut stmt = conn.prepare("SELECT profile_json FROM device_baselines")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            if let Ok(profile) = serde_json::from_str::<DeviceProfile>(&r?) {
                out.push(profile);
            }
        }
        Ok(out)
    }

    pub fn record_audit(&self, actor: &str, action: &str, target: &str, details: &str) {
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "INSERT INTO audit_log (timestamp, actor, action, target, details)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![Utc::now().to_rfc3339(), actor, action, target, details],
            );
        }
    }

    pub fn list_audit(&self, limit: usize) -> Vec<AuditEntry> {
        let conn = match self.conn.lock() {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };
        let mut stmt = match conn.prepare(
            "SELECT id, timestamp, actor, action, target, details
             FROM audit_log
             ORDER BY id DESC
             LIMIT ?1",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = match stmt.query_map(params![limit as i64], |row| {
            Ok(AuditEntry {
                id: row.get(0)?,
                timestamp: row.get(1)?,
                actor: row.get(2)?,
                action: row.get(3)?,
                target: row.get(4)?,
                details: row.get(5)?,
            })
        }) {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };

        rows.flatten().collect()
    }

    pub fn save_ai_memory(&self, kind: &str, subject: &str, note: &str) -> Result<i64> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| anyhow::anyhow!("state store mutex poisoned: {e}"))?;
        conn.execute(
            "INSERT INTO ai_memory (created_at, kind, subject, note) VALUES (?1, ?2, ?3, ?4)",
            params![Utc::now().to_rfc3339(), kind, subject, note],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_ai_memory(&self, limit: usize) -> Vec<AiMemoryEntry> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT id, created_at, kind, subject, note FROM ai_memory ORDER BY id DESC LIMIT ?1",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![limit as i64], |row| {
            Ok(AiMemoryEntry {
                id: row.get(0)?,
                created_at: row.get(1)?,
                kind: row.get(2)?,
                subject: row.get(3)?,
                note: row.get(4)?,
            })
        }) else {
            return Vec::new();
        };
        rows.flatten().collect()
    }

    pub fn delete_ai_memory(&self, id: i64) -> bool {
        let Ok(conn) = self.conn.lock() else {
            return false;
        };
        conn.execute("DELETE FROM ai_memory WHERE id = ?1", params![id])
            .map(|n| n > 0)
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_config_revisions_and_audit_entries() {
        let dir = std::env::temp_dir().join(format!("malachite-test-{}", uuid::Uuid::new_v4()));
        let store = StateStore::open(&dir);
        assert!(store.db_path().ends_with("malachite.db"));

        let rev = ConfigRevision {
            revision: 1,
            timestamp: Utc::now(),
            author: "admin".into(),
            message: "Initial commit".into(),
            config: RouterConfig::default(),
        };
        store.save_config_revision(&rev).expect("save rev");
        let loaded = store.load_config_revisions().expect("load revs");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].revision, 1);

        store.record_audit("admin", "quarantine", "192.168.30.42", "Lateral scan blocked");
        let audits = store.list_audit(10);
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].action, "quarantine");

        let rev2 = ConfigRevision {
            revision: 2,
            timestamp: Utc::now(),
            author: "admin".into(),
            message: "Unconfirmed change".into(),
            config: RouterConfig::default(),
        };
        store.save_config_revision(&rev2).unwrap();
        store.save_pending_confirm(1, 2, Utc::now() + chrono::Duration::seconds(60)).unwrap();
        let pending = store.load_pending_confirm().unwrap().unwrap();
        assert_eq!(pending.previous_revision, 1);
        assert_eq!(pending.candidate_revision, 2);
        store.clear_pending_confirm().unwrap();
        assert!(store.load_pending_confirm().unwrap().is_none());
        store.delete_config_revision(2).unwrap();
        assert_eq!(store.load_config_revisions().unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
