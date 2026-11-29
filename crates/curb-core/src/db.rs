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
}

impl CurbDb {
    /// Opens (or creates) `<data_dir>/curb.db`, initializes the schema, and
    /// performs a one-time migration of any legacy `.json` files in `data_dir`.
    pub fn open(data_dir: &Path) -> Result<Self> {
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
                 ON rule_observed_domains (rule_id, last_seen DESC);",
        )?;

        let mut db = Self { conn, path };
        db.migrate_legacy_json_if_needed(data_dir)?;
        restrict_db_files(&db.path);
        Ok(db)
    }

    /// Opens an existing `<data_dir>/curb.db` in read-only mode without running
    /// DDL or WAL pragmas (safe for unprivileged `curb-cli` read-only queries).
    /// Returns `Ok(None)` if `curb.db` does not exist yet.
    pub fn open_readonly(data_dir: &Path) -> Result<Option<Self>> {
        let path = db_path(data_dir);
        if !path.exists() {
            return Ok(None);
        }
        let conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(Duration::from_secs(5))?;
        Ok(Some(Self { conn, path }))
    }

    pub fn path(&self) -> &Path {
        &self.path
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
        let mut stmt = self.conn.prepare(
            "SELECT key, revision FROM kv_store WHERE key IN ('config', 'usage', 'auth')",
        )?;
        let mut cfg = 0i64;
        let mut usage = 0i64;
        let mut auth = 0i64;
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
        Ok((cfg, usage, auth))
    }

    fn get_kv<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value_json FROM kv_store WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(Some(serde_json::from_str(&s)?)),
            None => Ok(None),
        }
    }

    fn set_kv<T: Serialize>(&self, key: &str, value: &T) -> Result<i64> {
        let json = serde_json::to_string(value)?;
        let now = unix_now();
        let rev: i64 = self.conn.query_row(
            "INSERT INTO kv_store (key, value_json, revision, updated_at)
             VALUES (?1, ?2, 1, ?3)
             ON CONFLICT(key) DO UPDATE SET
                 value_json = excluded.value_json,
                 revision = kv_store.revision + 1,
                 updated_at = excluded.updated_at
             RETURNING revision",
            params![key, json, now],
            |row| row.get(0),
        )?;
        Ok(rev)
    }

    fn delete_kv(&self, key: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM kv_store WHERE key = ?1", params![key])?;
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
        let mut stmt = self
            .conn
            .prepare("SELECT payload_json FROM pending_invites")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let raw = row?;
            if let Ok(rec) = serde_json::from_str::<PendingInviteRecord>(&raw) {
                out.push(rec);
            }
        }
        Ok(out)
    }

    pub fn save_pending_invites(&mut self, invites: &[PendingInviteRecord]) -> Result<()> {
        let tx = self.conn.transaction()?;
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
        let now = unix_now();
        let tx = self.conn.transaction()?;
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
        tx.commit()?;
        Ok(())
    }

    /// Loads all observed domains for a single rule, ordered most-recently-seen first.
    pub fn load_observed_domains(&self, rule_id: Uuid) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT domain FROM rule_observed_domains
             WHERE rule_id = ?1
             ORDER BY last_seen DESC",
        )?;
        let rows = stmt.query_map(params![rule_id.to_string()], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Loads observed domains for every rule into a map keyed by `rule_id`.
    pub fn load_all_observed_domains(&self) -> Result<HashMap<Uuid, HashSet<String>>> {
        let mut stmt = self
            .conn
            .prepare("SELECT rule_id, domain FROM rule_observed_domains")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut map: HashMap<Uuid, HashSet<String>> = HashMap::new();
        for row in rows {
            let (id_str, domain) = row?;
            if let Ok(id) = Uuid::parse_str(&id_str) {
                map.entry(id).or_default().insert(domain);
            }
        }
        Ok(map)
    }

    /// Removes all recorded domains for a deleted rule.
    pub fn clear_observed_domains(&self, rule_id: Uuid) -> Result<()> {
        self.conn.execute(
            "DELETE FROM rule_observed_domains WHERE rule_id = ?1",
            params![rule_id.to_string()],
        )?;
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
        let db = CurbDb::open(&data_dir)?;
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
                    let _g = InFlightGuard::enter(&own_revs.in_flight);
                    let res = db.save_config(&cfg).map(|rev| {
                        own_revs.config.store(rev, Ordering::Release);
                    });
                    if let Some(tx) = ack {
                        let _ = tx.send(res);
                    } else if let Err(e) = res {
                        eprintln!("curb-db-writer: failed to save config: {e}");
                    }
                }
                WriterMsg::SaveAuth(auth, ack) => {
                    let _g = InFlightGuard::enter(&own_revs.in_flight);
                    let res = db.save_auth(&auth).map(|rev| {
                        own_revs.auth.store(rev, Ordering::Release);
                    });
                    if let Some(tx) = ack {
                        let _ = tx.send(res);
                    } else if let Err(e) = res {
                        eprintln!("curb-db-writer: failed to save auth: {e}");
                    }
                }
                WriterMsg::SaveUsage(ledger, Some(tx)) => {
                    latest_async_usage = None;
                    let _g = InFlightGuard::enter(&own_revs.in_flight);
                    let res = db.save_usage(&ledger).map(|rev| {
                        own_revs.usage.store(rev, Ordering::Release);
                    });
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
        let reader = CurbDb::open(data_dir)?;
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
}
