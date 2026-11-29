use std::fs;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::auth::AuthRecord;
use crate::cleanup::AdapterDnsBackup;
use crate::config::Config;
use crate::db::CurbDb;
use crate::playtime::UsageLedger;
use crate::Result;

pub use crate::db::db_path;

/// Default system data directory on Linux (`curb-service` / `sudo curb-cli`).
pub const LINUX_SYSTEM_DATA_DIR: &str = "/var/lib/curb";

/// Default system data directory on Windows (`CurbService` / elevated `curb-cli`).
pub const WINDOWS_SYSTEM_DATA_DIR: &str = r"C:\ProgramData\Curb";

pub fn config_path(data_dir: &Path) -> PathBuf {
    data_dir.join("config.json")
}

pub fn auth_path(data_dir: &Path) -> PathBuf {
    data_dir.join("auth.json")
}

pub fn dns_backup_path(data_dir: &Path) -> PathBuf {
    data_dir.join("dns_backup.json")
}

pub fn usage_path(data_dir: &Path) -> PathBuf {
    data_dir.join("usage.json")
}

pub fn sync_config_path(data_dir: &Path) -> PathBuf {
    data_dir.join("sync.json")
}

pub fn peer_identity_path(data_dir: &Path) -> PathBuf {
    data_dir.join("peer_identity.json")
}

pub fn pending_invites_path(data_dir: &Path) -> PathBuf {
    data_dir.join("pending_invites.json")
}

fn open_for_read(data_dir: &Path) -> Result<CurbDb> {
    if let Some(ro) = CurbDb::open_readonly(data_dir)? {
        return Ok(ro);
    }
    CurbDb::open(data_dir)
}

pub fn load_config(data_dir: &Path) -> Result<Config> {
    open_for_read(data_dir)?.load_config()
}

pub fn save_config(data_dir: &Path, config: &Config) -> Result<()> {
    CurbDb::open(data_dir)?.save_config(config)?;
    Ok(())
}

pub fn load_usage(data_dir: &Path) -> Result<UsageLedger> {
    open_for_read(data_dir)?.load_usage()
}

pub fn save_usage(data_dir: &Path, ledger: &UsageLedger) -> Result<()> {
    CurbDb::open(data_dir)?.save_usage(ledger)?;
    Ok(())
}

pub fn load_auth(data_dir: &Path) -> Result<Option<AuthRecord>> {
    open_for_read(data_dir)?.load_auth()
}

pub fn save_auth(data_dir: &Path, record: &AuthRecord) -> Result<()> {
    CurbDb::open(data_dir)?.save_auth(record)?;
    Ok(())
}

pub fn load_sync_config(data_dir: &Path) -> Result<crate::sync::RemoteSyncConfig> {
    let db = CurbDb::open(data_dir)?;
    if let Some(cfg) = db.load_sync_config()? {
        return Ok(cfg);
    }
    let default_name = default_hostname();
    let cfg = crate::sync::RemoteSyncConfig::new_default(default_name);
    let _ = db.save_sync_config(&cfg);
    Ok(cfg)
}

pub fn save_sync_config(data_dir: &Path, cfg: &crate::sync::RemoteSyncConfig) -> Result<()> {
    CurbDb::open(data_dir)?.save_sync_config(cfg)?;
    Ok(())
}

pub fn load_pending_invites(data_dir: &Path) -> Result<Vec<crate::sync::PendingInviteRecord>> {
    CurbDb::open(data_dir)?.load_pending_invites()
}

pub fn save_pending_invites(
    data_dir: &Path,
    invites: &[crate::sync::PendingInviteRecord],
) -> Result<()> {
    CurbDb::open(data_dir)?.save_pending_invites(invites)
}

pub fn load_dns_backup(data_dir: &Path) -> Result<Option<Vec<AdapterDnsBackup>>> {
    CurbDb::open(data_dir)?.load_dns_backup()
}

pub fn save_dns_backup(data_dir: &Path, backups: &[AdapterDnsBackup]) -> Result<()> {
    CurbDb::open(data_dir)?.save_dns_backup(backups)?;
    Ok(())
}

pub fn clear_dns_backup(data_dir: &Path) -> Result<()> {
    CurbDb::open(data_dir)?.clear_dns_backup()
}

pub fn load_peer_identity_secret(data_dir: &Path) -> Result<Option<String>> {
    CurbDb::open(data_dir)?.load_peer_identity_secret()
}

pub fn save_peer_identity_secret(data_dir: &Path, secret_hex: &str) -> Result<()> {
    CurbDb::open(data_dir)?.save_peer_identity_secret(secret_hex)?;
    Ok(())
}

fn default_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "This PC".into())
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Writes JSON via a unique temporary sibling file and atomic rename (with brief
/// retries for transient Windows file locks / AV scanners).
pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("json.{}.tmp", uuid::Uuid::new_v4()));
    let json = serde_json::to_vec_pretty(value)?;
    fs::write(&tmp, json)?;

    let mut last_err = None;
    for attempt in 0..10 {
        match fs::rename(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if attempt < 9 {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
            }
        }
    }
    let _ = fs::remove_file(&tmp);
    Err(last_err.unwrap().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_config_via_sqlite() {
        let dir = std::env::temp_dir().join(format!("curb_store_{}", uuid::Uuid::new_v4()));
        let mut cfg = Config::default();
        cfg.presets.steam.community_and_workshop = true;

        save_config(&dir, &cfg).unwrap();
        let loaded = load_config(&dir).unwrap();
        assert_eq!(loaded, cfg);

        let _ = fs::remove_dir_all(&dir);
    }
}
