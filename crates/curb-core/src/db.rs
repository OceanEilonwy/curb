use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::de::DeserializeOwned;
use serde::Serialize;
use uuid::Uuid;

use crate::auth::AuthRecord;
use crate::cleanup::AdapterDnsBackup;
use crate::config::Config;
use crate::dns::normalize_domain;
use crate::playtime::UsageLedger;
use crate::sync::{PendingInviteRecord, RemoteSyncConfig};
use crate::user::OsUserKey;
use crate::Result;

/// Default maximum number of observed domains retained per hash-verified rule.
/// Older domains are evicted LRU-style so the database never grows into an unbounded log.
pub const MAX_OBSERVED_DOMAINS_PER_RULE: usize = 200;

pub const KEY_CONFIG: &str = "config";
pub const KEY_AUTH: &str = "auth";
pub const KEY_USAGE: &str = "usage";
pub const KEY_SYNC_CONFIG: &str = "sync_config";
pub const KEY_PEER_IDENTITY: &str = "peer_identity";
pub const KEY_DNS_BACKUP: &str = "dns_backup";

pub fn db_path(data_dir: &Path) -> PathBuf {
    data_dir.join("curb.db")
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(unix)]
fn restrict_file_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if path.exists() {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
}

#[cfg(not(unix))]
fn restrict_file_permissions(_path: &Path) {}

fn restrict_db_files(db_file: &Path) {
    restrict_file_permissions(db_file);
    let mut wal = db_file.as_os_str().to_os_string();
    wal.push("-wal");
    restrict_file_permissions(Path::new(&wal));
    let mut shm = db_file.as_os_str().to_os_string();
    shm.push("-shm");
    restrict_file_permissions(Path::new(&shm));
}

/// SQLite-backed persistent store for Curb (`<data_dir>/curb.db`).
///
/// Uses WAL mode with a 5-second busy timeout so `curb-service`, `curb-cli`,
/// and `curb-app` (Standard Mode) can safely share the database without file-lock
/// races or whole-file JSON rewrite corruption.
pub struct CurbDb {
    conn: Connection,
    path: PathBuf,
    tenant: Option<OsUserKey>,
}

impl CurbDb {
    /// Opens (or creates) `<data_dir>/curb.db` for the default (system/fallback) scope,
    /// initializes the schema, and performs one-time migrations of legacy files.
    pub fn open(data_dir: &Path) -> Result<Self> {
        Self::open_for_tenant(data_dir, None)
    }

    /// Opens (or creates) `<data_dir>/curb.db` scoped to an optional OS user tenant.
    ///
    /// When `tenant` is `None`, reads and writes use the root/fallback tables
    /// (`kv_store`, `pending_invites`, `rule_observed_domains`). When `tenant` is
    /// `Some(user_key)`, reads and writes are strictly isolated by `user_key` inside
    /// the same single SQLite database (`tenant_kv_store`, `tenant_pending_invites`,
    /// `tenant_observed_domains`).
    pub fn open_for_tenant(data_dir: &Path, tenant: Option<OsUserKey>) -> Result<Self> {
        fs::create_dir_all(data_dir)?;
        let path = db_path(data_dir);
        let conn = Connection::open(&path)?;
        restrict_file_permissions(&path);

        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS schema_meta (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS kv_store (
                 key TEXT PRIMARY KEY,
                 value_json TEXT NOT NULL,
                 revision INTEGER NOT NULL DEFAULT 1,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS pending_invites (
                 code TEXT PRIMARY KEY,
                 payload_json TEXT NOT NULL,
                 expires_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS rule_observed_domains (
                 rule_id TEXT NOT NULL,
                 domain TEXT NOT NULL,
                 last_seen INTEGER NOT NULL,
                 PRIMARY KEY (rule_id, domain)
             );
             CREATE INDEX IF NOT EXISTS idx_rule_observed_domains_rule_seen
                 ON rule_observed_domains (rule_id, last_seen DESC);
             CREATE TABLE IF NOT EXISTS tenants (
                 user_key TEXT PRIMARY KEY,
                 created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS tenant_kv_store (
                 user_key TEXT NOT NULL,
                 key TEXT NOT NULL,
                 value_json TEXT NOT NULL,
                 revision INTEGER NOT NULL DEFAULT 1,
                 updated_at INTEGER NOT NULL,
                 PRIMARY KEY (user_key, key)
             );
             CREATE TABLE IF NOT EXISTS tenant_pending_invites (
                 user_key TEXT NOT NULL,
                 code TEXT NOT NULL,
                 payload_json TEXT NOT NULL,
                 expires_at INTEGER NOT NULL,
                 PRIMARY KEY (user_key, code)
             );
             CREATE TABLE IF NOT EXISTS tenant_observed_domains (
                 user_key TEXT NOT NULL,
                 rule_id TEXT NOT NULL,
                 domain TEXT NOT NULL,
                 last_seen INTEGER NOT NULL,
                 PRIMARY KEY (user_key, rule_id, domain)
             );
             CREATE INDEX IF NOT EXISTS idx_tenant_observed_domains_user_rule_seen
                 ON tenant_observed_domains (user_key, rule_id, last_seen DESC);",
        )?;

        let mut db = Self { conn, path, tenant };
        if db.tenant.is_none() {
            db.migrate_legacy_json_if_needed(data_dir)?;
            db.migrate_legacy_user_dbs_if_needed(data_dir)?;
        }
        restrict_db_files(&db.path);
        Ok(db)
    }

    /// Opens an existing `<data_dir>/curb.db` in read-only mode without running
    /// DDL or WAL pragmas (safe for unprivileged `curb-cli` read-only queries).
    /// Returns `Ok(None)` if `curb.db` does not exist yet.
    pub fn open_readonly(data_dir: &Path) -> Result<Option<Self>> {
        Self::open_readonly_for_tenant(data_dir, None)
    }

    pub fn open_readonly_for_tenant(
        data_dir: &Path,
        tenant: Option<OsUserKey>,
    ) -> Result<Option<Self>> {
        let path = db_path(data_dir);
        if !path.exists() {
            return Ok(None);
        }
        let conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(Duration::from_secs(5))?;
        Ok(Some(Self { conn, path, tenant }))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn tenant(&self) -> Option<&OsUserKey> {
        self.tenant.as_ref()
    }

    /// Lists all persisted OS-user tenants stored in this database.
    pub fn list_tenants(&self) -> Result<Vec<OsUserKey>> {
        let mut stmt = self
            .conn
            .prepare("SELECT user_key FROM tenants ORDER BY created_at ASC, user_key ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let raw = row?;
            if let Some(key) = OsUserKey::parse(&raw) {
                out.push(key);
            }
        }
        Ok(out)
    }

    /// Registers `user_key` in the `tenants` table if it does not already exist.
    ///
    /// If `tenants` was previously empty and `user_key` is a human OS user, atomically
    /// copies any existing legacy single-user data (`kv_store` excluding `dns_backup`,
    /// `pending_invites`, and `rule_observed_domains`) into this tenant's isolated rows.
    /// Returns `Ok(true)` if legacy single-user rows were copied into this tenant.
    pub fn ensure_tenant(&mut self, user_key: &OsUserKey) -> Result<bool> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM tenants WHERE user_key = ?1",
                params![user_key.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        if existing.is_some() {
            return Ok(false);
        }

        let tenant_count: i64 =
            tx.query_row("SELECT COUNT(*) FROM tenants", [], |row| row.get(0))?;
        let now = unix_now();
        tx.execute(
            "INSERT INTO tenants (user_key, created_at) VALUES (?1, ?2)",
            params![user_key.as_str(), now],
        )?;

        let mut migrated = false;
        if tenant_count == 0 && user_key.is_human_user() {
            let copied_kv = tx.execute(
                "INSERT OR IGNORE INTO tenant_kv_store (user_key, key, value_json, revision, updated_at)
                 SELECT ?1, key, value_json, revision, updated_at
                 FROM kv_store
                 WHERE key != ?2",
                params![user_key.as_str(), KEY_DNS_BACKUP],
            )?;
            let copied_invites = tx.execute(
                "INSERT OR IGNORE INTO tenant_pending_invites (user_key, code, payload_json, expires_at)
                 SELECT ?1, code, payload_json, expires_at
                 FROM pending_invites",
                params![user_key.as_str()],
            )?;
            let copied_domains = tx.execute(
                "INSERT OR IGNORE INTO tenant_observed_domains (user_key, rule_id, domain, last_seen)
                 SELECT ?1, rule_id, domain, last_seen
                 FROM rule_observed_domains",
                params![user_key.as_str()],
            )?;
            migrated = (copied_kv + copied_invites + copied_domains) > 0;
        }

        tx.commit()?;
        Ok(migrated)
    }

    /// Returns SQLite's `PRAGMA data_version`, which increments whenever *another*
    /// database connection commits a change.
    pub fn data_version(&self) -> Result<i64> {
        let ver: i64 = self
            .conn
            .query_row("PRAGMA data_version", [], |row| row.get(0))?;
        Ok(ver)
    }

    /// Returns the current `revision` counters for `config`, `usage`, and `auth`.
    pub fn tracked_revisions(&self) -> Result<(i64, i64, i64)> {
        let mut cfg = 0i64;
        let mut usage = 0i64;
        let mut auth = 0i64;
        if let Some(tenant) = &self.tenant {
            let mut stmt = self.conn.prepare(
                "SELECT key, revision FROM tenant_kv_store
                 WHERE user_key = ?1 AND key IN ('config', 'usage', 'auth')",
            )?;
            let rows = stmt.query_map(params![tenant.as_str()], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?;
            for row in rows.flatten() {
                match row.0.as_str() {
                    KEY_CONFIG => cfg = row.1,
                    KEY_USAGE => usage = row.1,
                    KEY_AUTH => auth = row.1,
                    _ => {}
                }
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT key, revision FROM kv_store WHERE key IN ('config', 'usage', 'auth')",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?;
            for row in rows.flatten() {
                match row.0.as_str() {
                    KEY_CONFIG => cfg = row.1,
                    KEY_USAGE => usage = row.1,
                    KEY_AUTH => auth = row.1,
                    _ => {}
                }
            }
        }
        Ok((cfg, usage, auth))
    }

    fn get_kv<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let raw: Option<String> = if let Some(tenant) = &self.tenant {
            self.conn
                .query_row(
                    "SELECT value_json FROM tenant_kv_store WHERE user_key = ?1 AND key = ?2",
                    params![tenant.as_str(), key],
                    |row| row.get(0),
                )
                .optional()?
        } else {
            self.conn
                .query_row(
                    "SELECT value_json FROM kv_store WHERE key = ?1",
                    params![key],
                    |row| row.get(0),
                )
                .optional()?
        };
        match raw {
            Some(s) => Ok(Some(serde_json::from_str(&s)?)),
            None => Ok(None),
        }
    }

    fn set_kv<T: Serialize>(&self, key: &str, value: &T) -> Result<i64> {
        let json = serde_json::to_string(value)?;
        let now = unix_now();
        let rev: i64 = if let Some(tenant) = &self.tenant {
            self.conn.query_row(
                "INSERT INTO tenant_kv_store (user_key, key, value_json, revision, updated_at)
                 VALUES (?1, ?2, ?3, 1, ?4)
                 ON CONFLICT(user_key, key) DO UPDATE SET
                     value_json = excluded.value_json,
                     revision = tenant_kv_store.revision + 1,
                     updated_at = excluded.updated_at
                 RETURNING revision",
                params![tenant.as_str(), key, json, now],
                |row| row.get(0),
            )?
        } else {
            self.conn.query_row(
                "INSERT INTO kv_store (key, value_json, revision, updated_at)
                 VALUES (?1, ?2, 1, ?3)
                 ON CONFLICT(key) DO UPDATE SET
                     value_json = excluded.value_json,
                     revision = kv_store.revision + 1,
                     updated_at = excluded.updated_at
                 RETURNING revision",
                params![key, json, now],
                |row| row.get(0),
            )?
        };
        Ok(rev)
    }

    fn delete_kv(&self, key: &str) -> Result<()> {
        if let Some(tenant) = &self.tenant {
            self.conn.execute(
                "DELETE FROM tenant_kv_store WHERE user_key = ?1 AND key = ?2",
                params![tenant.as_str(), key],
            )?;
        } else {
            self.conn
                .execute("DELETE FROM kv_store WHERE key = ?1", params![key])?;
        }
        Ok(())
    }

    pub fn load_config(&self) -> Result<Config> {
        let Some(mut cfg) = self.get_kv::<Config>(KEY_CONFIG)? else {
            return Ok(Config::default());
        };
        if cfg.migrate_legacy_rules() {
            let _ = self.save_config(&cfg);
        }
        Ok(cfg)
    }

    pub fn save_config(&self, config: &Config) -> Result<i64> {
        self.set_kv(KEY_CONFIG, config)
    }

    pub fn load_auth(&self) -> Result<Option<AuthRecord>> {
        self.get_kv(KEY_AUTH)
    }

    pub fn save_auth(&self, record: &AuthRecord) -> Result<i64> {
        self.set_kv(KEY_AUTH, record)
    }

    pub fn load_usage(&self) -> Result<UsageLedger> {
        Ok(self.get_kv(KEY_USAGE)?.unwrap_or_default())
    }

    pub fn save_usage(&self, ledger: &UsageLedger) -> Result<i64> {
        self.set_kv(KEY_USAGE, ledger)
    }

    pub fn load_sync_config(&self) -> Result<Option<RemoteSyncConfig>> {
        self.get_kv(KEY_SYNC_CONFIG)
    }

    pub fn save_sync_config(&self, cfg: &RemoteSyncConfig) -> Result<i64> {
        self.set_kv(KEY_SYNC_CONFIG, cfg)
    }

    pub fn load_peer_identity_secret(&self) -> Result<Option<String>> {
        #[derive(serde::Deserialize)]
        struct StoredIdentity {
            secret_hex: String,
        }
        Ok(self
            .get_kv::<StoredIdentity>(KEY_PEER_IDENTITY)?
            .map(|s| s.secret_hex))
    }

    pub fn save_peer_identity_secret(&self, secret_hex: &str) -> Result<i64> {
        #[derive(serde::Serialize)]
        struct StoredIdentity<'a> {
            secret_hex: &'a str,
        }
        self.set_kv(KEY_PEER_IDENTITY, &StoredIdentity { secret_hex })
    }

    pub fn load_dns_backup(&self) -> Result<Option<Vec<AdapterDnsBackup>>> {
        self.get_kv(KEY_DNS_BACKUP)
    }

    pub fn save_dns_backup(&self, backups: &[AdapterDnsBackup]) -> Result<i64> {
        self.set_kv(KEY_DNS_BACKUP, &backups)
    }

    pub fn clear_dns_backup(&self) -> Result<()> {
        self.delete_kv(KEY_DNS_BACKUP)
    }

    pub fn load_pending_invites(&self) -> Result<Vec<PendingInviteRecord>> {
        let mut out = Vec::new();
        if let Some(tenant) = &self.tenant {
            let mut stmt = self.conn.prepare(
                "SELECT payload_json FROM tenant_pending_invites WHERE user_key = ?1",
            )?;
            let rows = stmt.query_map(params![tenant.as_str()], |row| row.get::<_, String>(0))?;
            for row in rows {
                let raw = row?;
                if let Ok(rec) = serde_json::from_str::<PendingInviteRecord>(&raw) {
                    out.push(rec);
                }
            }
        } else {
            let mut stmt = self
                .conn
                .prepare("SELECT payload_json FROM pending_invites")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            for row in rows {
                let raw = row?;
                if let Ok(rec) = serde_json::from_str::<PendingInviteRecord>(&raw) {
                    out.push(rec);
                }
            }
        }
        Ok(out)
    }

    pub fn save_pending_invites(&mut self, invites: &[PendingInviteRecord]) -> Result<()> {
        let tenant_key = self.tenant.as_ref().map(|t| t.as_str().to_string());
        let tx = self.conn.transaction()?;
        if let Some(uk) = tenant_key {
            tx.execute(
                "DELETE FROM tenant_pending_invites WHERE user_key = ?1",
                params![uk],
            )?;
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO tenant_pending_invites (user_key, code, payload_json, expires_at)
                     VALUES (?1, ?2, ?3, ?4)",
                )?;
                for inv in invites {
                    let json = serde_json::to_string(inv)?;
                    stmt.execute(params![uk, inv.code, json, inv.expires_at.timestamp()])?;
                }
            }
        } else {
            tx.execute("DELETE FROM pending_invites", [])?;
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO pending_invites (code, payload_json, expires_at)
                     VALUES (?1, ?2, ?3)",
                )?;
                for inv in invites {
                    let json = serde_json::to_string(inv)?;
                    stmt.execute(params![inv.code, json, inv.expires_at.timestamp()])?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Upserts observed domains for `rule_id` and prunes the oldest entries beyond
    /// `max_per_rule`.
    pub fn record_observed_domains(
        &mut self,
        rule_id: Uuid,
        domains: &[String],
        max_per_rule: usize,
    ) -> Result<()> {
        if domains.is_empty() {
            return Ok(());
        }
        let rule_str = rule_id.to_string();
        let tenant_key = self.tenant.as_ref().map(|t| t.as_str().to_string());
        let now = unix_now();
        let tx = self.conn.transaction()?;
        if let Some(uk) = tenant_key {
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO tenant_observed_domains (user_key, rule_id, domain, last_seen)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(user_key, rule_id, domain) DO UPDATE SET last_seen = excluded.last_seen",
                )?;
                for raw in domains {
                    let d = normalize_domain(raw);
                    if d.is_empty() {
                        continue;
                    }
                    stmt.execute(params![uk, rule_str, d, now])?;
                }
            }
            tx.execute(
                "DELETE FROM tenant_observed_domains
                 WHERE user_key = ?1
                   AND rule_id = ?2
                   AND domain NOT IN (
                       SELECT domain FROM tenant_observed_domains
                       WHERE user_key = ?1 AND rule_id = ?2
                       ORDER BY last_seen DESC
                       LIMIT ?3
                   )",
                params![uk, rule_str, max_per_rule as i64],
            )?;
        } else {
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO rule_observed_domains (rule_id, domain, last_seen)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(rule_id, domain) DO UPDATE SET last_seen = excluded.last_seen",
                )?;
                for raw in domains {
                    let d = normalize_domain(raw);
                    if d.is_empty() {
                        continue;
                    }
                    stmt.execute(params![rule_str, d, now])?;
                }
            }
            tx.execute(
                "DELETE FROM rule_observed_domains
                 WHERE rule_id = ?1
                   AND domain NOT IN (
                       SELECT domain FROM rule_observed_domains
                       WHERE rule_id = ?1
                       ORDER BY last_seen DESC
                       LIMIT ?2
                   )",
                params![rule_str, max_per_rule as i64],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Loads all observed domains for a single rule, ordered most-recently-seen first.
    pub fn load_observed_domains(&self, rule_id: Uuid) -> Result<Vec<String>> {
        let mut out = Vec::new();
        if let Some(tenant) = &self.tenant {
            let mut stmt = self.conn.prepare(
                "SELECT domain FROM tenant_observed_domains
                 WHERE user_key = ?1 AND rule_id = ?2
                 ORDER BY last_seen DESC",
            )?;
            let rows = stmt.query_map(params![tenant.as_str(), rule_id.to_string()], |row| {
                row.get::<_, String>(0)
            })?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT domain FROM rule_observed_domains
                 WHERE rule_id = ?1
                 ORDER BY last_seen DESC",
            )?;
            let rows = stmt.query_map(params![rule_id.to_string()], |row| {
                row.get::<_, String>(0)
            })?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    /// Loads observed domains for every rule into a map keyed by `rule_id`.
    pub fn load_all_observed_domains(&self) -> Result<HashMap<Uuid, HashSet<String>>> {
        let mut map: HashMap<Uuid, HashSet<String>> = HashMap::new();
        if let Some(tenant) = &self.tenant {
            let mut stmt = self.conn.prepare(
                "SELECT rule_id, domain FROM tenant_observed_domains WHERE user_key = ?1",
            )?;
            let rows = stmt.query_map(params![tenant.as_str()], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (id_str, domain) = row?;
                if let Ok(id) = Uuid::parse_str(&id_str) {
                    map.entry(id).or_default().insert(domain);
                }
            }
        } else {
            let mut stmt = self
                .conn
                .prepare("SELECT rule_id, domain FROM rule_observed_domains")?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (id_str, domain) = row?;
                if let Ok(id) = Uuid::parse_str(&id_str) {
                    map.entry(id).or_default().insert(domain);
                }
            }
        }
        Ok(map)
    }

    /// Removes all recorded domains for a deleted rule.
    pub fn clear_observed_domains(&self, rule_id: Uuid) -> Result<()> {
        if let Some(tenant) = &self.tenant {
            self.conn.execute(
                "DELETE FROM tenant_observed_domains WHERE user_key = ?1 AND rule_id = ?2",
                params![tenant.as_str(), rule_id.to_string()],
            )?;
        } else {
            self.conn.execute(
                "DELETE FROM rule_observed_domains WHERE rule_id = ?1",
                params![rule_id.to_string()],
            )?;
        }
        Ok(())
    }

    /// One-time migration from legacy `.json` files in `data_dir` into `curb.db`.
    fn migrate_legacy_json_if_needed(&mut self, data_dir: &Path) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let already: Option<String> = tx
            .query_row(
                "SELECT value FROM schema_meta WHERE key = 'migrated_legacy_json'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if already.as_deref() == Some("1") {
            return Ok(());
        }

        let kv_files: [(&str, &str); 6] = [
            ("config.json", KEY_CONFIG),
            ("auth.json", KEY_AUTH),
            ("usage.json", KEY_USAGE),
            ("sync.json", KEY_SYNC_CONFIG),
            ("peer_identity.json", KEY_PEER_IDENTITY),
            ("dns_backup.json", KEY_DNS_BACKUP),
        ];

        let mut migrated_files: Vec<PathBuf> = Vec::new();
        let now = unix_now();

        for (filename, key) in kv_files {
            let file_path = data_dir.join(filename);
            if !file_path.exists() {
                continue;
            }
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM kv_store WHERE key = ?1",
                    params![key],
                    |row| row.get(0),
                )
                .optional()?;
            if exists.is_none() {
                if let Ok(raw) = fs::read_to_string(&file_path) {
                    // Validate JSON before inserting so a corrupted legacy file doesn't break DB open.
                    if serde_json::from_str::<serde_json::Value>(&raw).is_ok() {
                        tx.execute(
                            "INSERT INTO kv_store (key, value_json, revision, updated_at)
                             VALUES (?1, ?2, 1, ?3)",
                            params![key, raw, now],
                        )?;
                        migrated_files.push(file_path);
                    }
                }
            }
        }

        let invites_path = data_dir.join("pending_invites.json");
        if invites_path.exists() {
            if let Ok(raw) = fs::read_to_string(&invites_path) {
                if let Ok(invites) = serde_json::from_str::<Vec<PendingInviteRecord>>(&raw) {
                    let mut stmt = tx.prepare(
                        "INSERT OR IGNORE INTO pending_invites (code, payload_json, expires_at)
                         VALUES (?1, ?2, ?3)",
                    )?;
                    for inv in invites {
                        if let Ok(json) = serde_json::to_string(&inv) {
                            let _ = stmt.execute(params![
                                inv.code,
                                json,
                                inv.expires_at.timestamp()
                            ]);
                        }
                    }
                    migrated_files.push(invites_path);
                }
            }
        }

        tx.execute(
            "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('schema_version', '1')",
            [],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('migrated_legacy_json', '1')",
            [],
        )?;
        tx.commit()?;

        // Clean up legacy JSON files now that the SQLite transaction is durably committed.
        for path in migrated_files {
            let _ = fs::remove_file(path);
        }

        Ok(())
    }

    /// One-time migration from legacy per-user SQLite files (`<data_dir>/users/<key>/curb.db`)
    /// into the unified tenant tables inside `<data_dir>/curb.db`.
    fn migrate_legacy_user_dbs_if_needed(&mut self, data_dir: &Path) -> Result<()> {
        let already: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM schema_meta WHERE key = 'migrated_legacy_user_dbs'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if already.as_deref() == Some("1") {
            return Ok(());
        }

        let users_dir = data_dir.join("users");
        let mut migrated_dirs: Vec<PathBuf> = Vec::new();

        if let Ok(entries) = fs::read_dir(&users_dir) {
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let now = unix_now();

            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if !ft.is_dir() {
                    continue;
                }
                let dir_name = entry.file_name();
                let Some(name_str) = dir_name.to_str() else {
                    continue;
                };
                let Some(user_key) = OsUserKey::from_dir_name(name_str) else {
                    continue;
                };
                let user_dir = entry.path();
                let legacy_db_file = db_path(&user_dir);
                if !legacy_db_file.exists() {
                    continue;
                }
                let Ok(legacy_conn) = Connection::open_with_flags(
                    &legacy_db_file,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                ) else {
                    continue;
                };

                tx.execute(
                    "INSERT OR IGNORE INTO tenants (user_key, created_at) VALUES (?1, ?2)",
                    params![user_key.as_str(), now],
                )?;

                if let Ok(mut stmt) = legacy_conn.prepare(
                    "SELECT key, value_json, revision, updated_at FROM kv_store WHERE key != ?1",
                ) {
                    if let Ok(rows) = stmt.query_map(params![KEY_DNS_BACKUP], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                        ))
                    }) {
                        for (k, v, rev, upd) in rows.flatten() {
                            let _ = tx.execute(
                                "INSERT OR IGNORE INTO tenant_kv_store (user_key, key, value_json, revision, updated_at)
                                 VALUES (?1, ?2, ?3, ?4, ?5)",
                                params![user_key.as_str(), k, v, rev, upd],
                            );
                        }
                    }
                }

                if let Ok(mut stmt) = legacy_conn
                    .prepare("SELECT code, payload_json, expires_at FROM pending_invites")
                {
                    if let Ok(rows) = stmt.query_map([], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                        ))
                    }) {
                        for (code, payload, exp) in rows.flatten() {
                            let _ = tx.execute(
                                "INSERT OR IGNORE INTO tenant_pending_invites (user_key, code, payload_json, expires_at)
                                 VALUES (?1, ?2, ?3, ?4)",
                                params![user_key.as_str(), code, payload, exp],
                            );
                        }
                    }
                }

                if let Ok(mut stmt) = legacy_conn
                    .prepare("SELECT rule_id, domain, last_seen FROM rule_observed_domains")
                {
                    if let Ok(rows) = stmt.query_map([], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                        ))
                    }) {
                        for (rule_id, domain, last_seen) in rows.flatten() {
                            let _ = tx.execute(
                                "INSERT OR IGNORE INTO tenant_observed_domains (user_key, rule_id, domain, last_seen)
                                 VALUES (?1, ?2, ?3, ?4)",
                                params![user_key.as_str(), rule_id, domain, last_seen],
                            );
                        }
                    }
                }

                drop(legacy_conn);
                migrated_dirs.push(user_dir);
            }

            tx.execute(
                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('schema_version', '2')",
                [],
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('migrated_legacy_user_dbs', '1')",
                [],
            )?;
            tx.commit()?;
        } else {
            self.conn.execute(
                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('schema_version', '2')",
                [],
            )?;
            self.conn.execute(
                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('migrated_legacy_user_dbs', '1')",
                [],
            )?;
        }

        for dir in migrated_dirs {
            let _ = fs::remove_dir_all(dir);
        }
        let _ = fs::remove_dir(&users_dir);

        Ok(())
    }
}

/// Lock-free atomic snapshot of the latest `kv_store.revision` values written by this
/// process's [`AsyncDbWriter`], used by [`ExternalDbState`] to ignore our own writes
/// without holding any mutex.
#[derive(Default)]
pub struct OwnWriteRevisions {
    pub config: AtomicI64,
    pub usage: AtomicI64,
    pub auth: AtomicI64,
    /// Non-zero while `AsyncDbWriter` is mid-commit and has not yet updated the
    /// revision atomics above; `ExternalDbWatcher::poll()` defers while non-zero.
    pub in_flight: AtomicUsize,
}

struct InFlightGuard<'a>(&'a AtomicUsize);

impl<'a> InFlightGuard<'a> {
    fn enter(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

enum WriterMsg {
    SaveConfig(Config, Option<mpsc::SyncSender<Result<()>>>),
    SaveAuth(AuthRecord, Option<mpsc::SyncSender<Result<()>>>),
    SaveUsage(UsageLedger, Option<mpsc::SyncSender<Result<()>>>),
    SaveSyncConfig(RemoteSyncConfig, Option<mpsc::SyncSender<Result<()>>>),
    SavePendingInvites(Vec<PendingInviteRecord>, Option<mpsc::SyncSender<Result<()>>>),
    RecordObservedDomains(Uuid, Vec<String>),
    ClearObservedDomains(Uuid),
    Flush(mpsc::SyncSender<()>),
    Shutdown,
}

/// Single-writer asynchronous persistence queue backed by a dedicated OS thread
/// owning a [`CurbDb`] connection.
///
/// Enqueuing writes never blocks on disk I/O and never requires holding any
/// database mutex. Bursts of high-frequency updates (`usage`, `observed_domains`)
/// are automatically coalesced and committed together on the writer thread.
#[derive(Clone)]
pub struct AsyncDbWriter {
    inner: Arc<AsyncDbWriterInner>,
}

struct AsyncDbWriterInner {
    tx: mpsc::Sender<WriterMsg>,
    own_revs: Arc<OwnWriteRevisions>,
    handle: std::sync::Mutex<Option<JoinHandle<()>>>,
}

impl Drop for AsyncDbWriterInner {
    fn drop(&mut self) {
        let _ = self.tx.send(WriterMsg::Shutdown);
        if let Ok(mut guard) = self.handle.lock() {
            if let Some(h) = guard.take() {
                let _ = h.join();
            }
        }
    }
}

impl AsyncDbWriter {
    pub fn spawn(data_dir: PathBuf) -> Result<Self> {
        Self::spawn_for_tenant(data_dir, None)
    }

    pub fn spawn_for_tenant(data_dir: PathBuf, tenant: Option<OsUserKey>) -> Result<Self> {
        let db = CurbDb::open_for_tenant(&data_dir, tenant)?;
        let (cfg_rev, usage_rev, auth_rev) = db.tracked_revisions().unwrap_or((0, 0, 0));
        let own_revs = Arc::new(OwnWriteRevisions {
            config: AtomicI64::new(cfg_rev),
            usage: AtomicI64::new(usage_rev),
            auth: AtomicI64::new(auth_rev),
            in_flight: AtomicUsize::new(0),
        });
        let (tx, rx) = mpsc::channel::<WriterMsg>();
        let revs_bg = own_revs.clone();

        let handle = std::thread::Builder::new()
            .name("curb-db-writer".into())
            .spawn(move || run_writer_loop(db, rx, revs_bg))?;

        Ok(Self {
            inner: Arc::new(AsyncDbWriterInner {
                tx,
                own_revs,
                handle: std::sync::Mutex::new(Some(handle)),
            }),
        })
    }

    pub fn own_revisions(&self) -> Arc<OwnWriteRevisions> {
        self.inner.own_revs.clone()
    }

    pub fn save_config_sync(&self, cfg: Config) -> Result<()> {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        self.inner
            .tx
            .send(WriterMsg::SaveConfig(cfg, Some(ack_tx)))
            .map_err(|_| crate::CurbError::Config("Database writer stopped".into()))?;
        ack_rx
            .recv()
            .map_err(|_| crate::CurbError::Config("Database writer stopped".into()))?
    }

    pub fn save_config_async(&self, cfg: Config) {
        let _ = self.inner.tx.send(WriterMsg::SaveConfig(cfg, None));
    }

    pub fn save_auth_sync(&self, auth: AuthRecord) -> Result<()> {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        self.inner
            .tx
            .send(WriterMsg::SaveAuth(auth, Some(ack_tx)))
            .map_err(|_| crate::CurbError::Config("Database writer stopped".into()))?;
        ack_rx
            .recv()
            .map_err(|_| crate::CurbError::Config("Database writer stopped".into()))?
    }

    pub fn save_usage_sync(&self, ledger: UsageLedger) -> Result<()> {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        self.inner
            .tx
            .send(WriterMsg::SaveUsage(ledger, Some(ack_tx)))
            .map_err(|_| crate::CurbError::Config("Database writer stopped".into()))?;
        ack_rx
            .recv()
            .map_err(|_| crate::CurbError::Config("Database writer stopped".into()))?
    }

    pub fn save_usage_async(&self, ledger: UsageLedger) {
        let _ = self.inner.tx.send(WriterMsg::SaveUsage(ledger, None));
    }

    pub fn save_sync_config_sync(&self, cfg: RemoteSyncConfig) -> Result<()> {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        self.inner
            .tx
            .send(WriterMsg::SaveSyncConfig(cfg, Some(ack_tx)))
            .map_err(|_| crate::CurbError::Config("Database writer stopped".into()))?;
        ack_rx
            .recv()
            .map_err(|_| crate::CurbError::Config("Database writer stopped".into()))?
    }

    pub fn save_sync_config_async(&self, cfg: RemoteSyncConfig) {
        let _ = self.inner.tx.send(WriterMsg::SaveSyncConfig(cfg, None));
    }

    pub fn save_pending_invites_async(&self, invites: Vec<PendingInviteRecord>) {
        let _ = self
            .inner
            .tx
            .send(WriterMsg::SavePendingInvites(invites, None));
    }

    pub fn record_observed_domains(&self, rule_id: Uuid, domains: Vec<String>) {
        if !domains.is_empty() {
            let _ = self
                .inner
                .tx
                .send(WriterMsg::RecordObservedDomains(rule_id, domains));
        }
    }

    pub fn clear_observed_domains(&self, rule_id: Uuid) {
        let _ = self.inner.tx.send(WriterMsg::ClearObservedDomains(rule_id));
    }

    /// Blocks until every operation queued before this call has been committed.
    pub fn flush(&self) {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if self.inner.tx.send(WriterMsg::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv();
        }
    }
}

fn run_writer_loop(
    mut db: CurbDb,
    rx: mpsc::Receiver<WriterMsg>,
    own_revs: Arc<OwnWriteRevisions>,
) {
    loop {
        let first = match rx.recv() {
            Ok(msg) => msg,
            Err(_) => break,
        };

        // Drain any immediately-pending messages so bursts can be coalesced.
        let mut batch = vec![first];
        while let Ok(msg) = rx.try_recv() {
            batch.push(msg);
            if batch.len() >= 256 {
                break;
            }
        }

        let mut shutdown = false;
        let mut pending_domains: HashMap<Uuid, Vec<String>> = HashMap::new();
        let mut latest_async_usage: Option<UsageLedger> = None;
        let mut latest_async_sync: Option<RemoteSyncConfig> = None;
        let mut latest_async_invites: Option<Vec<PendingInviteRecord>> = None;
        let mut flushes: Vec<mpsc::SyncSender<()>> = Vec::new();

        for msg in batch {
            match msg {
                WriterMsg::SaveConfig(cfg, ack) => {
                    let g = InFlightGuard::enter(&own_revs.in_flight);
                    let res = db.save_config(&cfg).map(|rev| {
                        own_revs.config.store(rev, Ordering::Release);
                    });
                    drop(g);
                    if let Some(tx) = ack {
                        let _ = tx.send(res);
                    } else if let Err(e) = res {
                        eprintln!("curb-db-writer: failed to save config: {e}");
                    }
                }
                WriterMsg::SaveAuth(auth, ack) => {
                    let g = InFlightGuard::enter(&own_revs.in_flight);
                    let res = db.save_auth(&auth).map(|rev| {
                        own_revs.auth.store(rev, Ordering::Release);
                    });
                    drop(g);
                    if let Some(tx) = ack {
                        let _ = tx.send(res);
                    } else if let Err(e) = res {
                        eprintln!("curb-db-writer: failed to save auth: {e}");
                    }
                }
                WriterMsg::SaveUsage(ledger, Some(tx)) => {
                    latest_async_usage = None;
                    let g = InFlightGuard::enter(&own_revs.in_flight);
                    let res = db.save_usage(&ledger).map(|rev| {
                        own_revs.usage.store(rev, Ordering::Release);
                    });
                    drop(g);
                    let _ = tx.send(res);
                }
                WriterMsg::SaveUsage(ledger, None) => {
                    latest_async_usage = Some(ledger);
                }
                WriterMsg::SaveSyncConfig(cfg, Some(tx)) => {
                    latest_async_sync = None;
                    let res = db.save_sync_config(&cfg).map(|_| ());
                    let _ = tx.send(res);
                }
                WriterMsg::SaveSyncConfig(cfg, None) => {
                    latest_async_sync = Some(cfg);
                }
                WriterMsg::SavePendingInvites(invites, Some(tx)) => {
                    latest_async_invites = None;
                    let res = db.save_pending_invites(&invites);
                    let _ = tx.send(res);
                }
                WriterMsg::SavePendingInvites(invites, None) => {
                    latest_async_invites = Some(invites);
                }
                WriterMsg::RecordObservedDomains(rule_id, domains) => {
                    pending_domains.entry(rule_id).or_default().extend(domains);
                }
                WriterMsg::ClearObservedDomains(rule_id) => {
                    pending_domains.remove(&rule_id);
                    if let Err(e) = db.clear_observed_domains(rule_id) {
                        eprintln!("curb-db-writer: failed to clear observed domains: {e}");
                    }
                }
                WriterMsg::Flush(tx) => {
                    flushes.push(tx);
                }
                WriterMsg::Shutdown => {
                    shutdown = true;
                }
            }
        }

        if let Some(ledger) = latest_async_usage {
            let _g = InFlightGuard::enter(&own_revs.in_flight);
            match db.save_usage(&ledger) {
                Ok(rev) => own_revs.usage.store(rev, Ordering::Release),
                Err(e) => eprintln!("curb-db-writer: failed to save usage: {e}"),
            }
        }
        if let Some(cfg) = latest_async_sync {
            if let Err(e) = db.save_sync_config(&cfg) {
                eprintln!("curb-db-writer: failed to save sync_config: {e}");
            }
        }
        if let Some(invites) = latest_async_invites {
            if let Err(e) = db.save_pending_invites(&invites) {
                eprintln!("curb-db-writer: failed to save pending_invites: {e}");
            }
        }
        for (rule_id, domains) in pending_domains {
            if let Err(e) =
                db.record_observed_domains(rule_id, &domains, MAX_OBSERVED_DOMAINS_PER_RULE)
            {
                eprintln!("curb-db-writer: failed to record observed domains: {e}");
            }
        }
        restrict_db_files(db.path());

        for tx in flushes {
            let _ = tx.send(());
        }

        if shutdown {
            break;
        }
    }
}

/// Tracks external changes to `curb.db` (e.g. made by `curb-cli` while `curb-service`
/// is running) using SQLite's `PRAGMA data_version` and `kv_store.revision`.
pub struct ExternalDbWatcher {
    reader: CurbDb,
    last_data_version: i64,
    seen_config: i64,
    seen_usage: i64,
    seen_auth: i64,
    own_revs: Arc<OwnWriteRevisions>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ExternalChanges {
    pub config: bool,
    pub usage: bool,
    pub auth: bool,
}

impl ExternalDbWatcher {
    pub fn open(data_dir: &Path, own_revs: Arc<OwnWriteRevisions>) -> Result<Self> {
        Self::open_for_tenant(data_dir, None, own_revs)
    }

    pub fn open_for_tenant(
        data_dir: &Path,
        tenant: Option<OsUserKey>,
        own_revs: Arc<OwnWriteRevisions>,
    ) -> Result<Self> {
        let reader = CurbDb::open_for_tenant(data_dir, tenant)?;
        let last_data_version = reader.data_version().unwrap_or(0);
        let (seen_config, seen_usage, seen_auth) = reader.tracked_revisions().unwrap_or((0, 0, 0));
        Ok(Self {
            reader,
            last_data_version,
            seen_config,
            seen_usage,
            seen_auth,
            own_revs,
        })
    }

    /// Checks whether another process modified `config`, `usage`, or `auth` since the
    /// last poll, ignoring writes committed by our own [`AsyncDbWriter`].
    pub fn poll(&mut self) -> ExternalChanges {
        // Defer polling while our own writer is between SQLite commit and updating
        // `own_revs`, without advancing `last_data_version`.
        if self.own_revs.in_flight.load(Ordering::Acquire) > 0 {
            return ExternalChanges::default();
        }
        let Ok(ver) = self.reader.data_version() else {
            return ExternalChanges::default();
        };
        if ver == self.last_data_version {
            return ExternalChanges::default();
        }

        let Ok((cfg_rev, usage_rev, auth_rev)) = self.reader.tracked_revisions() else {
            return ExternalChanges::default();
        };
        // Re-check `in_flight` after reading revisions so we never misclassify a commit
        // that started while we were querying `tracked_revisions`.
        if self.own_revs.in_flight.load(Ordering::Acquire) > 0 {
            return ExternalChanges::default();
        }
        self.last_data_version = ver;

        let mut changes = ExternalChanges::default();
        if cfg_rev != self.seen_config {
            self.seen_config = cfg_rev;
            if cfg_rev > self.own_revs.config.load(Ordering::Acquire) {
                changes.config = true;
            }
        }
        if usage_rev != self.seen_usage {
            self.seen_usage = usage_rev;
            if usage_rev > self.own_revs.usage.load(Ordering::Acquire) {
                changes.usage = true;
            }
        }
        if auth_rev != self.seen_auth {
            self.seen_auth = auth_rev;
            if auth_rev > self.own_revs.auth.load(Ordering::Acquire) {
                changes.auth = true;
            }
        }
        changes
    }

    pub fn db(&self) -> &CurbDb {
        &self.reader
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrates_legacy_json_files_into_sqlite() {
        let dir = std::env::temp_dir().join(format!("curb_db_mig_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        let mut legacy_cfg = Config::default();
        legacy_cfg.presets.steam.community_and_workshop = true;
        fs::write(
            dir.join("config.json"),
            serde_json::to_vec_pretty(&legacy_cfg).unwrap(),
        )
        .unwrap();

        let db = CurbDb::open(&dir).unwrap();
        let loaded = db.load_config().unwrap();
        assert_eq!(loaded, legacy_cfg);
        assert!(!dir.join("config.json").exists());
        assert!(db_path(&dir).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn observed_domains_upsert_and_lru_prune() {
        let dir = std::env::temp_dir().join(format!("curb_db_dom_{}", Uuid::new_v4()));
        let mut db = CurbDb::open(&dir).unwrap();
        let rule_id = Uuid::new_v4();

        db.record_observed_domains(
            rule_id,
            &[
                "API.Example.com.".into(),
                "cdn.example.com".into(),
                "assets.example.com".into(),
            ],
            2,
        )
        .unwrap();

        let loaded = db.load_observed_domains(rule_id).unwrap();
        assert_eq!(loaded.len(), 2);
        assert!(loaded.iter().all(|d| d == &d.to_ascii_lowercase()));

        db.clear_observed_domains(rule_id).unwrap();
        assert!(db.load_observed_domains(rule_id).unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn async_writer_and_external_watcher_distinguish_own_vs_foreign_writes() {
        let dir = std::env::temp_dir().join(format!("curb_db_ext_{}", Uuid::new_v4()));
        let writer = AsyncDbWriter::spawn(dir.clone()).unwrap();
        let mut watcher = ExternalDbWatcher::open(&dir, writer.own_revisions()).unwrap();

        // Own write via AsyncDbWriter must NOT trigger external change.
        let mut cfg = Config::default();
        cfg.presets.steam.enabled = true;
        writer.save_config_sync(cfg.clone()).unwrap();
        assert_eq!(watcher.poll(), ExternalChanges::default());

        // Foreign write via a separate CurbDb connection MUST trigger external change.
        let foreign = CurbDb::open(&dir).unwrap();
        cfg.presets.steam.community_and_workshop = true;
        foreign.save_config(&cfg).unwrap();
        let changes = watcher.poll();
        assert!(changes.config);
        assert!(!changes.usage);
        assert!(!changes.auth);
        assert_eq!(watcher.poll(), ExternalChanges::default());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn isolates_tenant_kv_invites_and_observed_domains_in_single_db() {
        let dir = std::env::temp_dir().join(format!("curb_db_tenants_{}", Uuid::new_v4()));
        let alice = OsUserKey::linux_uid(1000);
        let bob = OsUserKey::linux_uid(1001);

        let mut root_db = CurbDb::open(&dir).unwrap();
        assert!(root_db.list_tenants().unwrap().is_empty());
        assert!(!root_db.ensure_tenant(&alice).unwrap());
        assert!(!root_db.ensure_tenant(&bob).unwrap());
        assert_eq!(root_db.list_tenants().unwrap(), vec![alice.clone(), bob.clone()]);

        let mut alice_db = CurbDb::open_for_tenant(&dir, Some(alice.clone())).unwrap();
        let mut bob_db = CurbDb::open_for_tenant(&dir, Some(bob.clone())).unwrap();

        let mut alice_cfg = Config::default();
        alice_cfg.presence_accounts.xbox_gamertag = Some("AliceTag".into());
        alice_db.save_config(&alice_cfg).unwrap();

        let mut bob_cfg = Config::default();
        bob_cfg.presence_accounts.xbox_gamertag = Some("BobTag".into());
        bob_db.save_config(&bob_cfg).unwrap();

        let rule_id = Uuid::new_v4();
        alice_db
            .record_observed_domains(rule_id, &["alice.example.com".into()], 10)
            .unwrap();
        bob_db
            .record_observed_domains(rule_id, &["bob.example.com".into()], 10)
            .unwrap();

        let invite = PendingInviteRecord {
            code: "INV-ALICE".into(),
            kind: crate::sync::InviteKind::FriendAdmin,
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            published: true,
        };
        alice_db.save_pending_invites(&[invite.clone()]).unwrap();

        assert_eq!(
            alice_db.load_config().unwrap().presence_accounts.xbox_gamertag.as_deref(),
            Some("AliceTag")
        );
        assert_eq!(
            bob_db.load_config().unwrap().presence_accounts.xbox_gamertag.as_deref(),
            Some("BobTag")
        );
        assert_eq!(
            root_db.load_config().unwrap().presence_accounts.xbox_gamertag,
            None
        );
        assert_eq!(
            alice_db.load_observed_domains(rule_id).unwrap(),
            vec!["alice.example.com".to_string()]
        );
        assert_eq!(
            bob_db.load_observed_domains(rule_id).unwrap(),
            vec!["bob.example.com".to_string()]
        );
        assert_eq!(alice_db.load_pending_invites().unwrap().len(), 1);
        assert!(bob_db.load_pending_invites().unwrap().is_empty());

        // No per-user directory or separate DB files should exist on disk.
        assert!(!dir.join("users").exists());
        assert!(db_path(&dir).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_tenant_migrates_legacy_single_user_data_only_to_first_human_user() {
        let dir = std::env::temp_dir().join(format!("curb_db_legacy_mig_{}", Uuid::new_v4()));
        let mut root_db = CurbDb::open(&dir).unwrap();

        let mut legacy_cfg = Config::default();
        legacy_cfg.presence_accounts.steam_id64 = Some(76561198000000123);
        root_db.save_config(&legacy_cfg).unwrap();
        root_db
            .save_dns_backup(&[AdapterDnsBackup {
                interface_alias: "Ethernet".into(),
                interface_index: 12,
                original_servers: vec!["1.1.1.1".into()],
                v4_static: true,
                v6_static: false,
            }])
            .unwrap();
        let rule_id = Uuid::new_v4();
        root_db
            .record_observed_domains(rule_id, &["legacy.example.com".into()], 10)
            .unwrap();

        // First human user receives the legacy data (except machine-wide dns_backup).
        let alice = OsUserKey::linux_uid(1000);
        assert!(root_db.ensure_tenant(&alice).unwrap());
        let alice_db = CurbDb::open_for_tenant(&dir, Some(alice.clone())).unwrap();
        assert_eq!(
            alice_db.load_config().unwrap().presence_accounts.steam_id64,
            Some(76561198000000123)
        );
        assert_eq!(
            alice_db.load_observed_domains(rule_id).unwrap(),
            vec!["legacy.example.com".to_string()]
        );
        assert!(alice_db.load_dns_backup().unwrap().is_none());

        // Second human user starts with clean defaults.
        let bob = OsUserKey::linux_uid(1001);
        assert!(!root_db.ensure_tenant(&bob).unwrap());
        let bob_db = CurbDb::open_for_tenant(&dir, Some(bob)).unwrap();
        assert_eq!(bob_db.load_config().unwrap().presence_accounts.steam_id64, None);
        assert!(bob_db.load_observed_domains(rule_id).unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn system_user_does_not_receive_legacy_single_user_migration() {
        let dir = std::env::temp_dir().join(format!("curb_db_sys_user_{}", Uuid::new_v4()));
        let mut root_db = CurbDb::open(&dir).unwrap();
        let mut legacy_cfg = Config::default();
        legacy_cfg.presence_accounts.steam_id64 = Some(76561198000000999);
        root_db.save_config(&legacy_cfg).unwrap();

        let sys_root = OsUserKey::linux_uid(0);
        assert!(!root_db.ensure_tenant(&sys_root).unwrap());
        let sys_db = CurbDb::open_for_tenant(&dir, Some(sys_root)).unwrap();
        assert_eq!(sys_db.load_config().unwrap().presence_accounts.steam_id64, None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrates_legacy_per_user_db_files_into_single_db() {
        let dir = std::env::temp_dir().join(format!("curb_db_user_dirs_{}", Uuid::new_v4()));
        let alice = OsUserKey::linux_uid(1000);
        let legacy_alice_dir = dir.join("users").join(alice.as_str());

        // Create a legacy per-user curb.db under <dir>/users/uid_1000/curb.db.
        {
            let mut legacy_db = CurbDb::open(&legacy_alice_dir).unwrap();
            let mut cfg = Config::default();
            cfg.presence_accounts.xbox_gamertag = Some("MigratedAlice".into());
            legacy_db.save_config(&cfg).unwrap();
            let rid = Uuid::new_v4();
            legacy_db
                .record_observed_domains(rid, &["migrated.example.com".into()], 10)
                .unwrap();
        }

        // Opening the root DB automatically imports the per-user DB into tenant tables.
        let root_db = CurbDb::open(&dir).unwrap();
        assert_eq!(root_db.list_tenants().unwrap(), vec![alice.clone()]);
        assert!(!dir.join("users").exists());

        let alice_db = CurbDb::open_for_tenant(&dir, Some(alice)).unwrap();
        assert_eq!(
            alice_db
                .load_config()
                .unwrap()
                .presence_accounts
                .xbox_gamertag
                .as_deref(),
            Some("MigratedAlice")
        );
        assert_eq!(alice_db.load_all_observed_domains().unwrap().len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tenant_async_writer_and_external_watcher_are_scoped_per_tenant() {
        let dir = std::env::temp_dir().join(format!("curb_db_tenant_watch_{}", Uuid::new_v4()));
        let alice = OsUserKey::linux_uid(1000);
        let bob = OsUserKey::linux_uid(1001);

        let alice_writer = AsyncDbWriter::spawn_for_tenant(dir.clone(), Some(alice.clone())).unwrap();
        let mut alice_watcher =
            ExternalDbWatcher::open_for_tenant(&dir, Some(alice.clone()), alice_writer.own_revisions())
                .unwrap();

        // Alice's own write must not trigger external change.
        let mut cfg = Config::default();
        cfg.presets.steam.enabled = true;
        alice_writer.save_config_sync(cfg.clone()).unwrap();
        assert_eq!(alice_watcher.poll(), ExternalChanges::default());

        // Bob writing to his own tenant must NOT trigger Alice's watcher.
        let bob_db = CurbDb::open_for_tenant(&dir, Some(bob)).unwrap();
        bob_db.save_config(&cfg).unwrap();
        assert_eq!(alice_watcher.poll(), ExternalChanges::default());

        // An external writer updating Alice's tenant MUST trigger Alice's watcher.
        let foreign_alice = CurbDb::open_for_tenant(&dir, Some(alice)).unwrap();
        cfg.presets.steam.community_and_workshop = true;
        foreign_alice.save_config(&cfg).unwrap();
        let changes = alice_watcher.poll();
        assert!(changes.config);
        assert!(!changes.usage);
        assert!(!changes.auth);

        let _ = fs::remove_dir_all(&dir);
    }
}
