use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Utc};
use curb_core::adaptors::ServiceAdaptors;
use curb_core::config::BaselinePolicy;
use curb_core::db::CurbDb;
use curb_core::user::OsUserKey;
use tokio::sync::Notify;
use tracing::{info, warn};

use crate::engine::{LockExt, ServiceEngine};

/// Coordinates strictly isolated per-OS-user [`ServiceEngine`] tenants on the same machine.
///
/// Each OS user (`uid_<N>` on Linux, `sid_<S-1-5-21-...>` on Windows) has their own
/// isolated rows inside the single SQLite database (`<data_dir>/curb.db`):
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
    pub fn root_data_dir(&self) -> &std::path::Path {
        &self.root_data_dir
    }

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
        let tenant_keys = CurbDb::open(&root_data_dir)
            .and_then(|db| db.list_tenants())
            .unwrap_or_default();
        for user_key in tenant_keys {
            match ServiceEngine::with_shared_signals_for_tenant(
                root_data_dir.clone(),
                Some(user_key.clone()),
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
                    warn!("Failed to load Curb tenant for {user_key}: {e}");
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
    /// per-user tenant inside `<root_data_dir>/curb.db`.
    ///
    /// If this is the very first human user on an upgraded single-user installation that
    /// has legacy root-level rows in `curb.db`, those rows are atomically migrated in SQL
    /// into their tenant scope so existing rules, password, and playtime are preserved.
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

        // Flush any pending fallback writes before atomically migrating legacy rows in SQLite.
        self.fallback_engine.db_writer.flush();
        let migrated = {
            let mut db = CurbDb::open(&self.root_data_dir)?;
            db.ensure_tenant(user_key)?
        };
        if migrated {
            info!("Migrated legacy single-user curb.db data into per-user tenant for {user_key}");
        }

        let eng = ServiceEngine::with_shared_signals_for_tenant(
            self.root_data_dir.clone(),
            Some(user_key.clone()),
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
                steam_api_key: None,
                xbox_xuid: Some("2533274790000001".into()),
                xbox_gamertag: Some("AliceXbox".into()),
                xbox_refresh_token: Some("alice-refresh".into()),
                xbox_xsts_token: None,
                xbox_xsts_expires_at: None,
                ..Default::default()
            },
        });

        // Bob connects his own Xbox Live + Steam accounts and has 0 rules.
        let _ = eng_bob.handle_request(IpcRequest::SetPresenceAccounts {
            token: bob_tok,
            accounts: PresenceAccountsConfig {
                steam_id64: Some(76561198000000002),
                steam_display_name: Some("BobSteam".into()),
                steam_api_key: None,
                xbox_xuid: Some("2533274790000002".into()),
                xbox_gamertag: Some("BobXbox".into()),
                xbox_refresh_token: Some("bob-refresh".into()),
                xbox_xsts_token: None,
                xbox_xsts_expires_at: None,
                ..Default::default()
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

        // Verify persistence across hub reload and that all tenants live in the single curb.db!
        assert!(!dir.join("users").exists());
        assert!(dir.join("curb.db").exists());

        drop(eng_alice);
        drop(eng_bob);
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

    #[test]
    fn aggregates_enforcement_baseline_and_dns_across_tenants() {
        use curb_core::config::EnforcementMode;
        use std::net::{IpAddr, Ipv4Addr};

        let dir = std::env::temp_dir().join(format!("curb_multiuser_agg_{}", Uuid::new_v4()));
        let hub = MultiUserHub::open(dir.clone(), ServiceAdaptors::default()).unwrap();
        let now = Utc::now();

        let alice = OsUserKey::linux_uid(1000);
        let bob = OsUserKey::linux_uid(1001);

        // Non-creating lookup returns None for unknown users.
        assert!(hub.existing_engine_for_user(&alice).is_none());

        // With no tenants yet, hub falls back to fallback_engine (which defaults to Enforcing).
        assert!(hub.any_enforcing(now));
        hub.fallback_engine().state.lock_or_recover().config.mode = EnforcementMode::Disabled;
        assert!(!hub.any_enforcing(now));
        let fb_baseline = hub.effective_baseline();
        assert!(fb_baseline.loopback);

        let eng_alice = hub.engine_for_user(&alice).unwrap();
        let eng_bob = hub.engine_for_user(&bob).unwrap();
        assert!(hub.existing_engine_for_user(&alice).is_some());

        // Set distinct baselines and enforcement modes per tenant.
        {
            let mut g = eng_alice.state.lock_or_recover();
            g.config.mode = EnforcementMode::Disabled;
            g.config.presets.steam.enabled = false;
            g.config.baseline = BaselinePolicy {
                dhcp: true,
                loopback: true,
                ntp: false,
                ncsi: false,
            };
            g.config.rules.push(Rule {
                id: Uuid::new_v4(),
                name: "AliceWeb".into(),
                enabled: true,
                matcher: ExecutableMatcher::Hash {
                    sha256: "a".into(),
                    filename_hint: "alice.exe".into(),
                },
                network: NetworkPolicy {
                    allow_tcp: true,
                    allow_udp: false,
                    dns_whitelist: Some(vec!["alice-only.example.com".into()]),
                },
                subprocesses: SubprocessPolicy::Disabled,
                exe_hint: "alice.exe".into(),
                exe_path: None,
                playtime_limit: None,
                created_at: now,
            });
        }
        {
            let mut g = eng_bob.state.lock_or_recover();
            g.config.mode = EnforcementMode::Enforcing;
            g.config.presets.steam.enabled = false;
            g.config.baseline = BaselinePolicy {
                dhcp: false,
                loopback: true,
                ntp: true,
                ncsi: true,
            };
        }

        // any_enforcing is true because Bob is enforcing.
        assert!(hub.any_enforcing(now));

        // effective_baseline OR-combines across tenants.
        let combined = hub.effective_baseline();
        assert!(combined.dhcp);
        assert!(combined.loopback);
        assert!(combined.ntp);
        assert!(combined.ncsi);

        // DNS query allowed if ANY tenant allows it (when both are enforcing).
        eng_alice.state.lock_or_recover().config.mode = EnforcementMode::Enforcing;
        assert!(hub.is_dns_query_allowed("alice-only.example.com"));
        assert!(!hub.is_dns_query_allowed("blocked.example.com"));

        // DNS resolution propagates CNAMEs and IPs to fallback and every tenant.
        let ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let ver = hub.record_dns_resolution(
            "alice-only.example.com",
            &[("alice-only.example.com".into(), "cdn.example.com".into())],
            &[ip],
            300,
        );
        assert!(ver.is_some());
        for eng in [hub.fallback_engine(), &eng_alice, &eng_bob] {
            let g = eng.state.lock_or_recover();
            assert!(
                g.dns_cache
                    .allowed_ips_for_patterns(&["alice-only.example.com".into()])
                    .contains(&ip)
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_presence_accounts_rejects_unauthenticated_requests() {
        let dir = std::env::temp_dir().join(format!("curb_multiuser_auth_{}", Uuid::new_v4()));
        let hub = MultiUserHub::open(dir.clone(), ServiceAdaptors::default()).unwrap();
        let alice = OsUserKey::linux_uid(1000);
        let eng = hub.engine_for_user(&alice).unwrap();

        let _ = eng.handle_request(IpcRequest::Unlock {
            password: "alice-password-123".into(),
        });

        let resp = eng.handle_request(IpcRequest::SetPresenceAccounts {
            token: "invalid-token".into(),
            accounts: PresenceAccountsConfig {
                steam_id64: Some(76561198000000001),
                ..Default::default()
            },
        });
        assert!(matches!(resp, IpcResponse::Error { .. }));
        assert_eq!(
            eng.state.lock_or_recover().config.presence_accounts.steam_id64,
            None
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrates_legacy_fallback_config_to_first_human_user_only() {
        let dir = std::env::temp_dir().join(format!("curb_multiuser_mig_{}", Uuid::new_v4()));
        let hub = MultiUserHub::open(dir.clone(), ServiceAdaptors::default()).unwrap();

        // Populate legacy single-user fallback engine.
        let fb = hub.fallback_engine();
        let fb_tok = match fb.handle_request(IpcRequest::Unlock {
            password: "legacy-password-123".into(),
        }) {
            IpcResponse::Unlocked { token, .. } => token,
            other => panic!("unexpected: {other:?}"),
        };
        let _ = fb.handle_request(IpcRequest::SetPresenceAccounts {
            token: fb_tok,
            accounts: PresenceAccountsConfig {
                xbox_gamertag: Some("LegacyGamer".into()),
                ..Default::default()
            },
        });
        fb.db_writer
            .save_config_sync(fb.state.lock_or_recover().config.clone())
            .unwrap();

        // First human user inherits the legacy config.
        let alice = OsUserKey::linux_uid(1000);
        let eng_alice = hub.engine_for_user(&alice).unwrap();
        assert_eq!(
            eng_alice
                .state
                .lock_or_recover()
                .config
                .presence_accounts
                .xbox_gamertag
                .as_deref(),
            Some("LegacyGamer")
        );

        // Second human user does NOT inherit legacy config.
        let bob = OsUserKey::linux_uid(1001);
        let eng_bob = hub.engine_for_user(&bob).unwrap();
        assert_eq!(
            eng_bob
                .state
                .lock_or_recover()
                .config
                .presence_accounts
                .xbox_gamertag,
            None
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
