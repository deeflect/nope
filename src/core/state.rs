use rusqlite::{Connection, OptionalExtension, params};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_TTL_SECS: i64 = 7 * 86_400;
pub const BASELINE_TTL_SECS: i64 = 86_400;
const GC_INTERVAL_SECS: i64 = 3600;

/// Single SQLite WAL store replacing thousands of flat files in `~/.nope/state/`.
pub struct StateDb {
    conn: Connection,
}

impl StateDb {
    pub fn open_in_dir(state_dir: &Path) -> rusqlite::Result<Self> {
        let _ = std::fs::create_dir_all(state_dir);
        let db_path = state_dir.join("nope.db");
        Self::open_path(&db_path)
    }

    pub fn open_path(db_path: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(db_path)?;
        conn.busy_timeout(std::time::Duration::from_millis(2000))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600));
        }
        // Lets force_gc hand freed pages back to the OS; existing files switch on their next VACUUM.
        conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for ext in ["-wal", "-shm"] {
                let mut side = db_path.as_os_str().to_os_string();
                side.push(ext);
                let _ = std::fs::set_permissions(
                    Path::new(&side),
                    std::fs::Permissions::from_mode(0o600),
                );
            }
        }
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS kv (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_kv_expires ON kv(expires_at);
            CREATE TABLE IF NOT EXISTS writers (
                scope TEXT NOT NULL,
                repo_key TEXT NOT NULL,
                holder_id TEXT NOT NULL,
                data TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (scope, repo_key, holder_id)
            );
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );",
        )?;
        let db = Self { conn };
        let _ = db.maybe_gc();
        Ok(db)
    }

    pub fn db_path(state_dir: &Path) -> PathBuf {
        state_dir.join("nope.db")
    }

    pub fn now_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    pub fn get(&self, key: &str) -> rusqlite::Result<Option<String>> {
        let now = Self::now_secs();
        let row: Option<(String, i64)> = self
            .conn
            .query_row(
                "SELECT value, expires_at FROM kv WHERE key = ?1 AND expires_at > ?2",
                params![key, now],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((val, expires_at)) = row {
            // Keep active long-running sessions from expiring mid-flight.
            if expires_at - now < BASELINE_TTL_SECS / 2 && key.starts_with("baseline") {
                let _ = self.conn.execute(
                    "UPDATE kv SET updated_at = ?1, expires_at = ?2 WHERE key = ?3",
                    params![now, now.saturating_add(BASELINE_TTL_SECS), key],
                );
            }
            return Ok(Some(val));
        }
        Ok(None)
    }

    pub fn set(&self, key: &str, value: &str, ttl_secs: i64) -> rusqlite::Result<()> {
        let now = Self::now_secs();
        let expires_at = now.saturating_add(ttl_secs.max(1));
        self.conn.execute(
            "INSERT INTO kv(key, value, updated_at, expires_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, expires_at = excluded.expires_at",
            params![key, value, now, expires_at],
        )?;
        Ok(())
    }

    pub fn delete(&self, key: &str) -> rusqlite::Result<usize> {
        self.conn
            .execute("DELETE FROM kv WHERE key = ?1", params![key])
    }

    /// Atomically claim a one-shot key. Returns `true` only on the first unexpired claim.
    pub fn claim_once(&self, key: &str, ttl_secs: i64) -> rusqlite::Result<bool> {
        let now = Self::now_secs();
        let expires_at = now.saturating_add(ttl_secs.max(1));
        // Clean expired row for this key first so expired markers can re-claim cleanly.
        self.conn.execute(
            "DELETE FROM kv WHERE key = ?1 AND expires_at <= ?2",
            params![key, now],
        )?;
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO kv(key, value, updated_at, expires_at) VALUES (?1, '1', ?2, ?3)",
            params![key, now, expires_at],
        )?;
        Ok(inserted > 0)
    }

    pub fn upsert_writer(
        &self,
        scope: &str,
        repo_key: &str,
        holder_id: &str,
        data: &str,
    ) -> rusqlite::Result<()> {
        let now = Self::now_secs();
        self.conn.execute(
            "INSERT INTO writers(scope, repo_key, holder_id, data, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(scope, repo_key, holder_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at",
            params![scope, repo_key, holder_id, data, now],
        )?;
        Ok(())
    }

    pub fn list_writers(
        &self,
        scope: &str,
        max_age_secs: i64,
    ) -> rusqlite::Result<Vec<(String, String, String, i64)>> {
        let cutoff = Self::now_secs() - max_age_secs;
        let _ = self.conn.execute(
            "DELETE FROM writers WHERE scope = ?1 AND updated_at < ?2",
            params![scope, cutoff],
        );
        let mut stmt = self.conn.prepare(
            "SELECT repo_key, holder_id, data, updated_at FROM writers WHERE scope = ?1",
        )?;
        let rows = stmt
            .query_map(params![scope], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .filter_map(|r| r.ok())
            .collect();
        Ok(rows)
    }

    pub fn delete_writer(
        &self,
        scope: &str,
        repo_key: &str,
        holder_id: &str,
    ) -> rusqlite::Result<usize> {
        self.conn.execute(
            "DELETE FROM writers WHERE scope = ?1 AND repo_key = ?2 AND holder_id = ?3",
            params![scope, repo_key, holder_id],
        )
    }

    pub fn delete_writers_by_holder(
        &self,
        scope: &str,
        holder_id: &str,
    ) -> rusqlite::Result<usize> {
        self.conn.execute(
            "DELETE FROM writers WHERE scope = ?1 AND holder_id = ?2",
            params![scope, holder_id],
        )
    }

    /// Opportunistically expire `baseline.*` and `baseline-roots.*` rows older than 24h.
    pub fn prune_stale_baselines(&self) -> rusqlite::Result<usize> {
        let now = Self::now_secs();
        let cutoff = now - BASELINE_TTL_SECS;
        let n = self.conn.execute(
            "DELETE FROM kv
             WHERE (key GLOB 'baseline.*' OR key GLOB 'baseline-roots.*')
               AND (expires_at <= ?1 OR updated_at <= ?2)",
            params![now, cutoff],
        )?;
        if n > 0 {
            let _ = self
                .conn
                .prepare("PRAGMA incremental_vacuum(64)")
                .and_then(|mut s| {
                    let mut rows = s.raw_query();
                    while rows.next()?.is_some() {}
                    Ok(())
                });
        }
        Ok(n)
    }

    pub fn force_gc(&self) -> rusqlite::Result<usize> {
        let now = Self::now_secs();
        let baseline_cutoff = now - BASELINE_TTL_SECS;
        let n = self.conn.execute(
            "DELETE FROM kv
             WHERE expires_at <= ?1
                OR ((key GLOB 'baseline.*' OR key GLOB 'baseline-roots.*') AND updated_at <= ?2)",
            params![now, baseline_cutoff],
        )?;
        if n > 0 {
            // Without this the file stays at its high-water mark (mostly dead baselines).
            // incremental_vacuum frees pages as it is stepped, so drain it.
            let _ = self
                .conn
                .prepare("PRAGMA incremental_vacuum")
                .and_then(|mut s| {
                    let mut rows = s.raw_query();
                    while rows.next()?.is_some() {}
                    Ok(())
                });
            let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE)"); // never waits on readers
        }
        let _ = self.conn.execute(
            "INSERT INTO meta(key, value) VALUES ('last_gc', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![now.to_string()],
        );
        Ok(n)
    }

    pub fn vacuum(&self) -> rusqlite::Result<()> {
        self.conn.execute_batch(
            "PRAGMA wal_checkpoint(TRUNCATE);
             PRAGMA auto_vacuum = INCREMENTAL;
             VACUUM;
             PRAGMA wal_checkpoint(TRUNCATE);",
        )
    }

    fn maybe_gc(&self) -> rusqlite::Result<()> {
        let now = Self::now_secs();
        let last: Option<i64> = self
            .conn
            .query_row("SELECT value FROM meta WHERE key = 'last_gc'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .and_then(|s| s.parse::<i64>().ok());
        if last.map(|t| now - t < GC_INTERVAL_SECS).unwrap_or(false) {
            return Ok(());
        }
        let _ = self.force_gc();
        Ok(())
    }

    pub fn stats(&self) -> rusqlite::Result<(usize, usize)> {
        let kv: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM kv", [], |r| r.get(0))?;
        let writers: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM writers", [], |r| r.get(0))?;
        Ok((kv as usize, writers as usize))
    }
}
