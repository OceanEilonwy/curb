use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Utc};
use curb_core::adaptors::ServiceAdaptors;
use curb_core::config::BaselinePolicy;
use curb_core::user::OsUserKey;
use tokio::sync::Notify;
use tracing::{info, warn};

use crate::engine::{LockExt, ServiceEngine};

/// Coordinates strictly isolated per-OS-user [`ServiceEngine`] tenants on the same machine.
///
/// Each OS user (`uid_<N>` on Linux, `sid_<S-1-5-21-...>` on Windows) has their own:
/// - SQLite database (`<data_dir>/users/<key>/curb.db`)
/// - Curb admin password & session tokens
/// - Firewall allow-list rules & presets
/// - Playtime limits & overtime debt ledger
/// - Connected Xbox Live & Steam accounts
/// - Blocked-events log & Remote Friend Admin pairings
#[derive(Clone)]
pub struct MultiUserHub {
    root_data_dir: PathBuf,
    adaptors: ServiceAdaptors,
    reconcile_notify: Arc<Notify>,
    dns_refresh_notify: Arc<Notify>,
    dns_v4_ready: Arc<AtomicBool>,
    dns_v6_ready: Arc<AtomicBool>,
    wfp_loop_active: Arc<AtomicBool>,
    wfp_dns_sync_tx: Arc<tokio::sync::watch::Sender<u64>>,
    wfp_dns_sync_rx: tokio::sync::watch::Receiver<u64>,
    /// Legacy/system fallback engine loaded at `<root_data_dir>`.
    fallback_engine: ServiceEngine,
    tenants: Arc<RwLock<HashMap<OsUserKey, ServiceEngine>>>,
}

impl MultiUserHub {
    pub fn open(root_data_dir: PathBuf, adaptors: ServiceAdaptors) -> curb_core::Result<Self> {
        let reconcile_notify = Arc::new(Notify::new());
        let dns_refresh_notify = Arc::new(Notify::new());
        let dns_v4_ready = Arc::new(AtomicBool::new(false));
        let dns_v6_ready = Arc::new(AtomicBool::new(false));
        let wfp_loop_active = Arc::new(AtomicBool::new(false));
        let (wfp_dns_sync_tx, wfp_dns_sync_rx) = tokio::sync::watch::channel(0u64);
        let wfp_dns_sync_tx = Arc::new(wfp_dns_sync_tx);

        let fallback_engine = ServiceEngine::with_shared_signals(
            root_data_dir.clone(),
            adaptors.clone(),
            reconcile_notify.clone(),
            dns_refresh_notify.clone(),
            dns_v4_ready.clone(),
            dns_v6_ready.clone(),
            wfp_loop_active.clone(),
            wfp_dns_sync_tx.clone(),
            wfp_dns_sync_rx.clone(),
        )?;

        let mut loaded = HashMap::new();
        let users_dir = root_data_dir.join("users");
        if let Ok(entries) = std::fs::read_dir(&users_dir) {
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
                match ServiceEngine::with_shared_signals(
                    user_dir.clone(),
                    adaptors.clone(),
                    reconcile_notify.clone(),
                    dns_refresh_notify.clone(),
                    dns_v4_ready.clone(),
                    dns_v6_ready.clone(),
                    wfp_loop_active.clone(),
                    wfp_dns_sync_tx.clone(),
                    wfp_dns_sync_rx.clone(),
                ) {
                    Ok(eng) => {
                        info!("Loaded per-user Curb tenant for {user_key}");
                        loaded.insert(user_key, eng);
                    }
                    Err(e) => {
                        warn!(
                            "Failed to load Curb tenant for {user_key} at {}: {e}",
                            user_dir.display()
                        );
                    }
                }
            }
        }

        Ok(Self {
            root_data_dir,
            adaptors,
            reconcile_notify,
            dns_refresh_notify,
            dns_v4_ready,
            dns_v6_ready,
            wfp_loop_active,
            wfp_dns_sync_tx,
            wfp_dns_sync_rx,
            fallback_engine,
            tenants: Arc::new(RwLock::new(loaded)),
        })
    }

    pub fn fallback_engine(&self) -> &ServiceEngine {
        &self.fallback_engine
    }

    pub fn notify_reconcile(&self) {
        self.reconcile_notify.notify_one();
    }

    pub fn notify_dns_refresh(&self) {
        self.dns_refresh_notify.notify_one();
    }

    /// Returns the existing [`ServiceEngine`] for `user_key`, or initializes a new isolated
    /// per-user tenant under `<root_data_dir>/users/<key>/`.
    ///
    /// If this is the very first human user on an upgraded single-user installation that
    /// has a legacy `<root_data_dir>/curb.db`, the legacy database is copied once into
    /// their user directory so existing rules, password, and playtime are preserved.
    pub fn engine_for_user(&self, user_key: &OsUserKey) -> curb_core::Result<ServiceEngine> {
        if let Ok(guard) = self.tenants.read() {
            if let Some(existing) = guard.get(user_key) {
                return Ok(existing.clone());
            }
        }

        let mut guard = self.tenants.write().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get(user_key) {
            return Ok(existing.clone());
        }

        let user_dir = user_key.user_dir(&self.root_data_dir);
        let _ = std::fs::create_dir_all(&user_dir);

        // Seamless single-user -> multi-user migration for the first human user.
        let legacy_db = self.root_data_dir.join("curb.db");
        let target_db = user_dir.join("curb.db");
        if guard.is_empty() && user_key.is_human_user() && legacy_db.exists() && !target_db.exists()
        {
            if std::fs::copy(&legacy_db, &target_db).is_ok() {
                info!(
                    "Migrated legacy single-user curb.db into per-user tenant for {user_key}"
                );
            }
        }

        let eng = ServiceEngine::with_shared_signals(
            user_dir,
            self.adaptors.clone(),
            self.reconcile_notify.clone(),
            self.dns_refresh_notify.clone(),
            self.dns_v4_ready.clone(),
            self.dns_v6_ready.clone(),
            self.wfp_loop_active.clone(),
            self.wfp_dns_sync_tx.clone(),
            self.wfp_dns_sync_rx.clone(),
        )?;
        guard.insert(user_key.clone(), eng.clone());
        self.reconcile_notify.notify_one();
        Ok(eng)
    }

    /// Non-creating lookup for the firewall hot path.
    pub fn existing_engine_for_user(&self, user_key: &OsUserKey) -> Option<ServiceEngine> {
        self.tenants
            .read()
            .ok()
            .and_then(|g| g.get(user_key).cloned())
    }

    /// Returns a snapshot of all loaded per-user tenants.
    pub fn all_tenants(&self) -> Vec<(OsUserKey, ServiceEngine)> {
        self.tenants
            .read()
            .map(|g| g.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default()
    }

    /// Returns `true` if any per-user tenant (or the fallback engine when no per-user
    /// tenants exist yet) is actively enforcing.
    pub fn any_enforcing(&self, now: DateTime<Utc>) -> bool {
        let tenants = self.all_tenants();
        if tenants.is_empty() {
            return self
                .fallback_engine
                .state
                .lock_or_recover()
                .config
                .mode
                .is_actively_enforcing(now);
        }
        tenants
            .iter()
            .any(|(_, eng)| eng.state.lock_or_recover().config.mode.is_actively_enforcing(now))
    }

    /// Combined baseline policy across active tenants (or fallback when none exist yet).
    pub fn effective_baseline(&self) -> BaselinePolicy {
        let tenants = self.all_tenants();
        if tenants.is_empty() {
            return self.fallback_engine.state.lock_or_recover().config.baseline.clone();
        }
        let mut out = BaselinePolicy {
            dhcp: false,
            loopback: true,
            ntp: false,
            ncsi: false,
        };
        for (_, eng) in &tenants {
            let b = &eng.state.lock_or_recover().config.baseline;
            out.dhcp |= b.dhcp;
            out.loopback |= b.loopback;
            out.ntp |= b.ntp;
            out.ncsi |= b.ncsi;
        }
        out
    }

    /// Returns `true` if any active tenant (or fallback when none exist yet) allows resolving `domain`.
    pub fn is_dns_query_allowed(&self, domain: &str) -> bool {
        let tenants = self.all_tenants();
        if tenants.is_empty() {
            return self
                .fallback_engine
                .state
                .lock_or_recover()
                .is_dns_query_allowed(domain);
        }
        tenants
            .iter()
            .any(|(_, eng)| eng.state.lock_or_recover().is_dns_query_allowed(domain))
    }

    /// Propagates resolved CNAMEs and A/AAAA records into every tenant's DNS cache.
    pub fn record_dns_resolution(
        &self,
        queried_domain: &str,
        cnames: &[(String, String)],
        ips: &[IpAddr],
        ttl_secs: u32,
    ) -> Option<u64> {
        let mut sync_ver = None;
        {
            let mut guard = self.fallback_engine.state.lock_or_recover();
            for (owner, target) in cnames {
                guard.dns_cache.record_cname(owner, queried_domain);
                guard.dns_cache.record_cname(target, owner);
            }
            if !ips.is_empty() && guard.dns_cache.record(queried_domain, ips, ttl_secs) {
                sync_ver = Some(guard.dns_cache.version());
            }
        }
        for (_, eng) in self.all_tenants() {
            let mut guard = eng.state.lock_or_recover();
            for (owner, target) in cnames {
                guard.dns_cache.record_cname(owner, queried_domain);
                guard.dns_cache.record_cname(target, owner);
            }
            if !ips.is_empty() {
                let _ = guard.dns_cache.record(queried_domain, ips, ttl_secs);
            }
        }
        sync_ver
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use curb_core::config::{
        ExecutableMatcher, NetworkPolicy, PresenceAccountsConfig, Rule, SubprocessPolicy,
    };
    use curb_core::ipc::{IpcRequest, IpcResponse};
    use uuid::Uuid;

    #[test]
    fn isolates_passwords_rules_and_connected_accounts_between_os_users() {
        let dir = std::env::temp_dir().join(format!("curb_multiuser_{}", Uuid::new_v4()));
        let hub = MultiUserHub::open(dir.clone(), ServiceAdaptors::default()).unwrap();

        let alice = OsUserKey::linux_uid(1000);
        let bob = OsUserKey::linux_uid(1001);

        let eng_alice = hub.engine_for_user(&alice).unwrap();
        let eng_bob = hub.engine_for_user(&bob).unwrap();

        // Separate Curb admin passwords!
        let alice_tok = match eng_alice.handle_request(IpcRequest::Unlock {
            password: "alice-password-123".into(),
        }) {
            IpcResponse::Unlocked { token, .. } => token,
            other => panic!("unexpected: {other:?}"),
        };
        let bob_tok = match eng_bob.handle_request(IpcRequest::Unlock {
            password: "bob-password-456".into(),
        }) {
            IpcResponse::Unlocked { token, .. } => token,
            other => panic!("unexpected: {other:?}"),
        };

        // Alice's token cannot mutate Bob's engine.
        let cross = eng_bob.handle_request(IpcRequest::SetPlaytimeLimitsEnabled {
            token: alice_tok.clone(),
            enabled: false,
        });
        assert!(matches!(cross, IpcResponse::Error { .. }));

        // Alice adds a rule and connects her Xbox Live + Steam accounts.
        let rule = Rule {
            id: Uuid::new_v4(),
            name: "Alice Game".into(),
            enabled: true,
            matcher: ExecutableMatcher::Hash {
                sha256: "alice-sha".into(),
                filename_hint: "alice_game.exe".into(),
            },
            network: NetworkPolicy::default(),
            subprocesses: SubprocessPolicy::Disabled,
            exe_hint: "alice_game.exe".into(),
            exe_path: Some("/games/alice_game.exe".into()),
            playtime_limit: None,
            created_at: Utc::now(),
        };
        let _ = eng_alice.handle_request(IpcRequest::UpsertRule {
            token: alice_tok.clone(),
            rule,
        });
        let _ = eng_alice.handle_request(IpcRequest::SetPresenceAccounts {
            token: alice_tok,
            accounts: PresenceAccountsConfig {
                steam_id64: Some(76561198000000001),
                steam_display_name: Some("AliceSteam".into()),
                xbox_xuid: Some("2533274790000001".into()),
                xbox_gamertag: Some("AliceXbox".into()),
                xbox_refresh_token: Some("alice-refresh".into()),
                xbox_xsts_token: None,
                xbox_xsts_expires_at: None,
            },
        });

        // Bob connects his own Xbox Live + Steam accounts and has 0 rules.
        let _ = eng_bob.handle_request(IpcRequest::SetPresenceAccounts {
            token: bob_tok,
            accounts: PresenceAccountsConfig {
                steam_id64: Some(76561198000000002),
                steam_display_name: Some("BobSteam".into()),
                xbox_xuid: Some("2533274790000002".into()),
                xbox_gamertag: Some("BobXbox".into()),
                xbox_refresh_token: Some("bob-refresh".into()),
                xbox_xsts_token: None,
                xbox_xsts_expires_at: None,
            },
        });

        let alice_cfg = eng_alice.state.lock_or_recover().config.clone();
        let bob_cfg = eng_bob.state.lock_or_recover().config.clone();

        assert_eq!(alice_cfg.rules.len(), 1);
        assert_eq!(bob_cfg.rules.len(), 0);
        assert_eq!(
            alice_cfg.presence_accounts.xbox_gamertag.as_deref(),
            Some("AliceXbox")
        );
        assert_eq!(
            bob_cfg.presence_accounts.xbox_gamertag.as_deref(),
            Some("BobXbox")
        );
        assert_eq!(alice_cfg.presence_accounts.steam_id64, Some(76561198000000001));
        assert_eq!(bob_cfg.presence_accounts.steam_id64, Some(76561198000000002));

        // Verify persistence across hub reload!
        drop(hub);
        let reloaded = MultiUserHub::open(dir.clone(), ServiceAdaptors::default()).unwrap();
        assert_eq!(reloaded.all_tenants().len(), 2);
        let reloaded_alice = reloaded.existing_engine_for_user(&alice).unwrap();
        let reloaded_bob = reloaded.existing_engine_for_user(&bob).unwrap();
        assert_eq!(reloaded_alice.state.lock_or_recover().config.rules.len(), 1);
        assert_eq!(reloaded_bob.state.lock_or_recover().config.rules.len(), 0);
        assert_eq!(
            reloaded_alice
                .state
                .lock_or_recover()
                .config
                .presence_accounts
                .xbox_gamertag
                .as_deref(),
            Some("AliceXbox")
        );
        assert_eq!(
            reloaded_bob
                .state
                .lock_or_recover()
                .config
                .presence_accounts
                .xbox_gamertag
                .as_deref(),
            Some("BobXbox")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
