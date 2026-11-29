use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{Duration as ChronoDuration, Local, Utc};
use curb_core::auth::{hash_password, verify_password, AuthRecord, SessionManager};
use curb_core::config::{Config, ExecutableMatcher, NetworkPolicy};
use curb_core::dns::{domain_matches_any, DnsCache};
use curb_core::ipc::{
    record_grouped_blocked_event, BlockedEvent, IpcRequest, IpcResponse, ServiceSnapshot,
    MAX_BLOCKED_HISTORY,
};
use curb_core::playtime::{PlaytimeChipState, PlaytimeRuleStatus, UsageLedger};
use curb_core::presets::{DefaultPresetHost, EffectiveRule, PresetHost, PresetRegistry};
use curb_core::store::{
    load_auth, load_config, load_pending_invites, load_sync_config, load_usage, peer_identity_path,
    save_auth, save_config, save_pending_invites, save_sync_config, save_usage,
};
use curb_core::sync::{
    generate_invite_code, normalize_invite_code, InviteKind, InviteToken, PendingInviteRecord,
    RelayConnectionState, RemoteStatus, RemoteSyncConfig, DEFAULT_RELAY_URL,
};
use curb_core::verify::BinaryIdentity;
use curb_p2p::PeerIdentity;
use curb_preset_steam::SteamPresetPlugin;
use tokio::sync::Notify;
use uuid::Uuid;

/// Builds the default built-in preset plugin registry (register new presets here).
pub fn default_preset_registry() -> Arc<PresetRegistry> {
    let mut reg = PresetRegistry::new();
    reg.register(Arc::new(SteamPresetPlugin));
    Arc::new(reg)
}

/// OS connectivity-check probe domains (Windows NCSI + Linux NetworkManager/ConnMan)
/// used to keep Wi-Fi / Ethernet adapters from showing "No Internet" or "Limited".
pub use curb_core::dns::NCSI_DOMAINS;

/// Represents an allowed running process currently tracked by `curb-service`.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct TrackedProcess {
    pub pid: u32,
    pub identity: BinaryIdentity,
    pub rule_label: String,
    pub network: NetworkPolicy,
    pub allow_subprocesses: curb_core::config::SubprocessPolicy,
    pub dynamic_filter_ids: Vec<u64>,
}

/// Central mutable state shared across IPC, DNS proxy, and enforcement loops.
pub struct EngineState {
    pub data_dir: PathBuf,
    pub config: Config,
    pub config_version: u64,
    pub auth: Option<AuthRecord>,
    pub sessions: SessionManager,
    pub dns_cache: DnsCache,
    pub upstream_dns: Vec<SocketAddr>,
    pub blocked_events: VecDeque<BlockedEvent>,
    pub tracked_processes: HashMap<u32, TrackedProcess>,
    pub active_wfp_filters: usize,
    pub presets: Arc<PresetRegistry>,
    pub preset_host: Arc<dyn PresetHost>,
    pub usage_ledger: UsageLedger,
    pub playtime_statuses: HashMap<Uuid, PlaytimeRuleStatus>,
    pub sync_config: RemoteSyncConfig,
    pub peer_identity: PeerIdentity,
    pub pending_invites: HashMap<String, PendingInviteRecord>,
    pub relay_state: RelayConnectionState,
    pub relay_error: Option<String>,
}

impl EngineState {
    #[allow(dead_code)]
    pub fn load(data_dir: PathBuf) -> curb_core::Result<Self> {
        Self::load_with_presets(
            data_dir,
            default_preset_registry(),
            Arc::new(DefaultPresetHost::default()),
        )
    }

    pub fn load_with_presets(
        data_dir: PathBuf,
        presets: Arc<PresetRegistry>,
        preset_host: Arc<dyn PresetHost>,
    ) -> curb_core::Result<Self> {
        let config = load_config(&data_dir)?;
        let auth = load_auth(&data_dir)?;
        let usage_ledger = load_usage(&data_dir).unwrap_or_default();
        let sync_config = load_sync_config(&data_dir)
            .unwrap_or_else(|_| RemoteSyncConfig::new_default("This PC"));
        let peer_identity = PeerIdentity::load_or_create(&peer_identity_path(&data_dir))
            .unwrap_or_else(|_| PeerIdentity::generate());
        let initial_relay_state = if sync_config.relay_url.trim().is_empty() {
            RelayConnectionState::Disabled
        } else {
            RelayConnectionState::Connecting
        };
        let now = Utc::now();
        let pending_invites: HashMap<String, PendingInviteRecord> =
            load_pending_invites(&data_dir)
                .unwrap_or_default()
                .into_iter()
                .filter(|inv| inv.expires_at > now)
                .map(|inv| (normalize_invite_code(&inv.code), inv))
                .collect();
        let mut st = Self {
            data_dir,
            config,
            config_version: 0,
            auth,
            sessions: SessionManager::default(),
            dns_cache: DnsCache::new(),
            upstream_dns: Vec::new(),
            blocked_events: VecDeque::with_capacity(MAX_BLOCKED_HISTORY),
            tracked_processes: HashMap::new(),
            active_wfp_filters: 0,
            presets,
            preset_host,
            usage_ledger,
            playtime_statuses: HashMap::new(),
            sync_config,
            peer_identity,
            pending_invites,
            relay_state: initial_relay_state,
            relay_error: None,
        };
        st.refresh_playtime_statuses();
        Ok(st)
    }

    /// Returns `true` if `rule_id` currently has its internet access cut due to an
    /// exhausted playtime limit (`Overtime` state while global limits are enabled).
    pub fn is_rule_playtime_expired(&self, rule_id: Uuid) -> bool {
        if !self.config.playtime_limits_enabled {
            return false;
        }
        self.playtime_statuses
            .get(&rule_id)
            .is_some_and(|s| s.limits_active && s.chip_state == PlaytimeChipState::Overtime)
    }

    /// Recomputes `playtime_statuses` from `config` + `usage_ledger` (called on load,
    /// config mutations, and admin resets).
    pub fn refresh_playtime_statuses(&mut self) {
        let now_local = Local::now();
        let registry = curb_games::DetectorRegistry::default();
        let mut next = HashMap::new();

        for rule in &self.config.rules {
            let app_id = match &rule.matcher {
                ExecutableMatcher::SteamGame { app_id, .. } => Some(*app_id),
                _ => None,
            };
            let fc_info = app_id.and_then(|id| registry.info(id));
            let first_class = fc_info.is_some();
            let detector_name = fc_info.map(|i| i.plugin_name.to_string());
            let prev_telemetry = self
                .playtime_statuses
                .get(&rule.id)
                .and_then(|s| s.live_telemetry.clone());

            if let Some(limit) = &rule.playtime_limit {
                let limits_active =
                    rule.enabled && self.config.playtime_limits_enabled && limit.enabled;
                let (remaining_today_secs, daily_budget_secs, is_exempt_today) = self
                    .usage_ledger
                    .remaining_today(rule.id, limit, now_local);
                let rec = self.usage_ledger.rules.get(&rule.id);
                let (used_today_secs, overtime_debt_secs, draining, expired) = rec
                    .map(|r| {
                        (
                            r.used_today_secs,
                            r.overtime_debt_secs.saturating_add(r.active_overtime_secs),
                            r.draining_match,
                            r.expired_today,
                        )
                    })
                    .unwrap_or((0, 0, false, false));

                let chip_state = if !limits_active || is_exempt_today {
                    PlaytimeChipState::Playing
                } else if draining {
                    PlaytimeChipState::FinishingMatch
                } else if expired || remaining_today_secs == 0 {
                    PlaytimeChipState::Overtime
                } else {
                    PlaytimeChipState::Playing
                };

                next.insert(
                    rule.id,
                    PlaytimeRuleStatus {
                        rule_id: rule.id,
                        chip_state,
                        limits_active,
                        is_exempt_today,
                        daily_budget_secs,
                        remaining_today_secs,
                        used_today_secs,
                        overtime_debt_secs,
                        first_class,
                        detector_name,
                        live_telemetry: prev_telemetry,
                    },
                );
            } else if first_class {
                next.insert(
                    rule.id,
                    PlaytimeRuleStatus {
                        rule_id: rule.id,
                        chip_state: PlaytimeChipState::Playing,
                        limits_active: false,
                        is_exempt_today: false,
                        daily_budget_secs: 0,
                        remaining_today_secs: 0,
                        used_today_secs: 0,
                        overtime_debt_secs: 0,
                        first_class,
                        detector_name,
                        live_telemetry: prev_telemetry,
                    },
                );
            }
        }

        self.playtime_statuses = next;
    }

    /// Compiles all enabled presets and user rules into flat `EffectiveRule`s,
    /// excluding any game whose playtime limit is currently in `Overtime` (internet cut).
    pub fn effective_rules(&self) -> Vec<EffectiveRule> {
        let mut out = self
            .presets
            .expand_all_rules(&self.config.presets, self.preset_host.target_os());
        for rule in &self.config.rules {
            if rule.enabled && !self.is_rule_playtime_expired(rule.id) {
                out.push(EffectiveRule {
                    label: rule.name.clone(),
                    matcher: rule.matcher.clone(),
                    network: rule.network.clone(),
                    subprocesses: rule.subprocesses,
                });
            }
        }
        out
    }

    /// Evaluates whether a newly spawned process should be permitted on the network.
    pub fn evaluate_process(
        &self,
        parent_pid: Option<u32>,
        identity: &BinaryIdentity,
    ) -> Option<(String, NetworkPolicy, curb_core::config::SubprocessPolicy)> {
        if !self.config.mode.is_actively_enforcing(Utc::now()) {
            return Some((
                "Protection paused/disabled".into(),
                NetworkPolicy::default(),
                curb_core::config::SubprocessPolicy::AnyExceptRestricted,
            ));
        }

        // 1. Direct match against active presets and user rules.
        for rule in self.effective_rules() {
            if rule.matcher.matches(identity) {
                return Some((rule.label, rule.network, rule.subprocesses));
            }
        }

        // 2. Sub-process inheritance from an already allowed parent process.
        if let Some(ppid) = parent_pid {
            if let Some(parent) = self.tracked_processes.get(&ppid) {
                if parent
                    .allow_subprocesses
                    .allows_child(&parent.identity, identity)
                {
                    return Some((
                        format!("{} (helper)", parent.rule_label),
                        parent.network.clone(),
                        parent.allow_subprocesses,
                    ));
                }
            }
        }

        // 3. Install-directory helper inheritance for apps/games whose initial launcher
        // stub process already exited (leaving an orphaned parent_pid on Windows).
        if !curb_core::config::is_restricted_subprocess(&identity.filename) {
            for rule in &self.config.rules {
                if !rule.enabled
                    || self.is_rule_playtime_expired(rule.id)
                    || rule.subprocesses == curb_core::config::SubprocessPolicy::Disabled
                {
                    continue;
                }
                if let curb_core::config::ExecutableMatcher::SteamGame { install_dir, .. } =
                    &rule.matcher
                {
                    if path_is_within_dir(&identity.path, install_dir) {
                        return Some((
                            format!("{} (helper)", rule.name),
                            rule.network.clone(),
                            rule.subprocesses,
                        ));
                    }
                }
                if let Some(rule_exe) = &rule.exe_path {
                    if let Some(rule_dir) = parent_dir_normalized(rule_exe) {
                        if path_is_within_normalized_dir(&identity.path, &rule_dir) {
                            return Some((
                                format!("{} (helper)", rule.name),
                                rule.network.clone(),
                                rule.subprocesses,
                            ));
                        }
                    }
                }
            }
        }

        None
    }

    /// Returns known on-disk executable paths for enabled rules and presets so
    /// Curb can proactively install their WFP `ALE_APP_ID` permit filters with
    /// 0ms startup delay (before the process even launches or across restarts).
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn candidate_rule_paths(&self) -> Vec<String> {
        let mut paths = Vec::new();
        for rule in &self.config.rules {
            if !rule.enabled || self.is_rule_playtime_expired(rule.id) {
                continue;
            }
            if let Some(p) = &rule.exe_path {
                if !p.is_empty() && !paths.iter().any(|x: &String| x.eq_ignore_ascii_case(p)) {
                    paths.push(p.clone());
                }
            }
            if let curb_core::config::ExecutableMatcher::SteamGame { install_dir, .. } =
                &rule.matcher
            {
                for exe in curb_core::steam::collect_game_executables_with(
                    std::path::Path::new(install_dir),
                    |p| self.preset_host.is_executable(p),
                ) {
                    let s = exe.to_string_lossy().to_string();
                    if !paths.iter().any(|x| x.eq_ignore_ascii_case(&s)) {
                        paths.push(s);
                    }
                }
            }
        }

        for candidate in self
            .presets
            .collect_candidate_paths(&self.config.presets, self.preset_host.as_ref())
        {
            let s = candidate.to_string_lossy().to_string();
            if !paths.iter().any(|x| x.eq_ignore_ascii_case(&s)) {
                paths.push(s);
            }
        }

        paths
    }

    /// Returns true if `domain` is permitted to be resolved by Curb's local DNS proxy.
    pub fn is_dns_query_allowed(&self, domain: &str) -> bool {
        if !self.config.mode.is_actively_enforcing(Utc::now()) {
            return true;
        }

        let origin = self.dns_cache.origin_for_domain(domain);

        // Allow Windows NCSI probe domains when baseline NCSI is enabled.
        if self.config.baseline.ncsi {
            let ncsi: Vec<String> = NCSI_DOMAINS.iter().map(|s| (*s).to_string()).collect();
            if domain_matches_any(domain, &ncsi)
                || origin.as_deref().is_some_and(|o| domain_matches_any(o, &ncsi))
            {
                return true;
            }
        }

        // Allow NTP pools if baseline NTP is enabled.
        if self.config.baseline.ntp {
            let ntp = [
                "time.windows.com".to_string(),
                "*.pool.ntp.org".to_string(),
                "*.ntp.org".to_string(),
                "ntp.ubuntu.com".to_string(),
                "time.cloudflare.com".to_string(),
                "time.nist.gov".to_string(),
            ];
            if domain_matches_any(domain, &ntp)
                || origin.as_deref().is_some_and(|o| domain_matches_any(o, &ntp))
            {
                return true;
            }
        }

        let rules = self.effective_rules();
        // If any active rule has a DNS whitelist matching this domain (or its CNAME origin), allow resolution.
        for rule in &rules {
            if let Some(patterns) = &rule.network.dns_whitelist {
                if domain_matches_any(domain, patterns)
                    || origin
                        .as_deref()
                        .is_some_and(|o| domain_matches_any(o, patterns))
                {
                    return true;
                }
            }
        }

        // If any active unrestricted rule exists (e.g. a multiplayer game or steam.exe),
        // DNS resolution is allowed here while WFP still blocks non-whitelisted apps from
        // connecting to any resolved IPs.
        rules.iter().any(|r| r.network.dns_whitelist.is_none())
    }

    /// Computes the currently resolved IP set for a rule with a DNS whitelist.
    pub fn allowed_ips_for_network(&self, net: &NetworkPolicy) -> Option<Vec<IpAddr>> {
        net.dns_whitelist
            .as_ref()
            .map(|patterns| self.dns_cache.allowed_ips_for_patterns(patterns))
    }

    /// Computes currently resolved IPs for Windows NCSI connectivity probes.
    pub fn ncsi_allowed_ips(&self) -> Vec<IpAddr> {
        if !self.config.baseline.ncsi {
            return Vec::new();
        }
        let patterns: Vec<String> = NCSI_DOMAINS.iter().map(|s| (*s).to_string()).collect();
        self.dns_cache.allowed_ips_for_patterns(&patterns)
    }

    pub fn record_blocked_event(&mut self, event: BlockedEvent) {
        record_grouped_blocked_event(&mut self.blocked_events, event, MAX_BLOCKED_HISTORY);
    }

    pub fn snapshot(&self) -> ServiceSnapshot {
        let mut playtime_statuses = Vec::new();
        for rule in &self.config.rules {
            if let Some(st) = self.playtime_statuses.get(&rule.id) {
                playtime_statuses.push(st.clone());
            }
        }
        let remote_status = RemoteStatus {
            device_name: self.sync_config.device_name.clone(),
            peer_id: self.peer_identity.peer_id(),
            relay_url: self.sync_config.relay_url.clone(),
            relay_connected: self.relay_state == RelayConnectionState::Connected,
            relay_state: self.relay_state,
            relay_error: self.relay_error.clone(),
            encrypted_backup_enabled: self.sync_config.encrypted_backup_enabled,
            revision: self.sync_config.revision,
            admins: self
                .auth
                .as_ref()
                .map(|a| a.admin_summaries())
                .unwrap_or_default(),
            synced_devices: self.sync_config.synced_devices.clone(),
        };
        ServiceSnapshot {
            config: self.config.clone(),
            password_configured: self.auth.as_ref().is_some_and(|a| a.has_local_password()),
            has_any_admin: self.auth.as_ref().is_some_and(|a| a.has_any_admin()),
            blocked_events: self.blocked_events.iter().cloned().collect(),
            active_wfp_filters: self.active_wfp_filters,
            protection_tier: curb_core::ipc::ProtectionTier::FullService,
            service_version: env!("CARGO_PKG_VERSION").to_string(),
            playtime_statuses,
            remote_status,
        }
    }
}

fn parent_dir_normalized(path: &str) -> Option<String> {
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    let (mut dir, _) = norm.rsplit_once('/')?;
    if dir.is_empty() {
        return None;
    }
    // If the executable resides inside a Squirrel/Electron/Edge versioned subfolder
    // (e.g. `.../discord/app-1.0.9175/discord.exe` or `.../Application/131.0.2903.70/msedge.exe`),
    // normalize to the parent application directory so `Update.exe` and newly updated
    // `app-*` subfolders are matched as helpers when `subprocesses != Disabled`.
    if let Some((parent_dir, leaf)) = dir.rsplit_once('/') {
        let is_version_dir = leaf.starts_with("app-")
            || (leaf.chars().next().is_some_and(|c| c.is_ascii_digit()) && leaf.contains('.'));
        let parent_depth = parent_dir.split('/').filter(|s| !s.is_empty()).count();
        if is_version_dir && parent_depth >= 3 {
            dir = parent_dir;
        }
    }
    // Avoid matching broad root or system directories if a binary sits directly in them.
    let depth = dir.split('/').filter(|s| !s.is_empty()).count();
    if depth < 2 {
        return None;
    }
    Some(format!("{dir}/"))
}

fn path_is_within_dir(exe_path: &str, dir_path: &str) -> bool {
    let mut norm_dir = dir_path
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if norm_dir.is_empty() {
        return false;
    }
    norm_dir.push('/');
    path_is_within_normalized_dir(exe_path, &norm_dir)
}

fn path_is_within_normalized_dir(exe_path: &str, norm_dir_with_slash: &str) -> bool {
    let norm_exe = exe_path.replace('\\', "/").to_ascii_lowercase();
    norm_exe.starts_with(norm_dir_with_slash)
}

/// Last-seen modification times of the persisted files watched for external edits.
#[derive(Debug, Default)]
pub struct ExternalFileState {
    config: Option<std::time::SystemTime>,
    usage: Option<std::time::SystemTime>,
    auth: Option<std::time::SystemTime>,
}

impl ExternalFileState {
    /// Seeds the state with the files' current mtimes so startup is not treated as a change.
    pub fn seeded(data_dir: &std::path::Path) -> Self {
        use curb_core::store::{auth_path, config_path, file_mtime, usage_path};
        Self {
            config: file_mtime(&config_path(data_dir)),
            usage: file_mtime(&usage_path(data_dir)),
            auth: file_mtime(&auth_path(data_dir)),
        }
    }
}

/// Poison-tolerant locking: a panic on one thread must not cascade into every other
/// user of the shared state (which would kill the enforcement loops and leave the
/// firewall in whatever state it was in).
pub trait LockExt<T> {
    fn lock_or_recover(&self) -> std::sync::MutexGuard<'_, T>;
}

impl<T> LockExt<T> for Mutex<T> {
    fn lock_or_recover(&self) -> std::sync::MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Thread-safe handle to `EngineState` with IPC request dispatch.
#[derive(Clone)]
pub struct ServiceEngine {
    pub state: Arc<Mutex<EngineState>>,
    pub adaptors: curb_core::adaptors::ServiceAdaptors,
    pub reconcile_notify: Arc<Notify>,
    pub dns_refresh_notify: Arc<Notify>,
    pub relay_notify: Arc<Notify>,
    /// Serializes slow password operations (Argon2) without holding `state`.
    auth_lock: Arc<Mutex<()>>,
    pub dns_v4_ready: Arc<AtomicBool>,
    pub dns_v6_ready: Arc<AtomicBool>,
    pub wfp_loop_active: Arc<AtomicBool>,
    wfp_dns_sync_tx: Arc<tokio::sync::watch::Sender<u64>>,
    wfp_dns_sync_rx: tokio::sync::watch::Receiver<u64>,
}

impl ServiceEngine {
    #[allow(dead_code)]
    pub fn new(data_dir: PathBuf) -> curb_core::Result<Self> {
        Self::with_adaptors(data_dir, curb_core::adaptors::ServiceAdaptors::default())
    }

    pub fn with_adaptors(
        data_dir: PathBuf,
        adaptors: curb_core::adaptors::ServiceAdaptors,
    ) -> curb_core::Result<Self> {
        let (wfp_dns_sync_tx, wfp_dns_sync_rx) = tokio::sync::watch::channel(0u64);
        Ok(Self {
            state: Arc::new(Mutex::new(EngineState::load_with_presets(
                data_dir,
                default_preset_registry(),
                adaptors.preset_host.clone(),
            )?)),
            adaptors,
            reconcile_notify: Arc::new(Notify::new()),
            dns_refresh_notify: Arc::new(Notify::new()),
            relay_notify: Arc::new(Notify::new()),
            auth_lock: Arc::new(Mutex::new(())),
            dns_v4_ready: Arc::new(AtomicBool::new(false)),
            dns_v6_ready: Arc::new(AtomicBool::new(false)),
            wfp_loop_active: Arc::new(AtomicBool::new(false)),
            wfp_dns_sync_tx: Arc::new(wfp_dns_sync_tx),
            wfp_dns_sync_rx,
        })
    }

    pub fn set_relay_status(&self, state: RelayConnectionState, error: Option<String>) {
        let mut guard = self.state.lock_or_recover();
        guard.relay_state = state;
        guard.relay_error = error;
    }

    /// Polls `config.json`, `usage.json` and `auth.json` for edits made by another process
    /// (e.g. `curb-cli enable`, `playtime disable-all`, `set-password` while the service is
    /// running) and adopts them, so the service neither ignores nor later overwrites them.
    pub fn reload_external_changes(&self, seen: &mut ExternalFileState) {
        use curb_core::store::{auth_path, config_path, external_change, usage_path};
        let data_dir = self.state.lock_or_recover().data_dir.clone();
        let mut changed = false;

        if external_change(&config_path(&data_dir), &mut seen.config) {
            if let Ok(cfg) = load_config(&data_dir) {
                let mut guard = self.state.lock_or_recover();
                if guard.config != cfg {
                    guard.config = cfg;
                    guard.config_version = guard.config_version.wrapping_add(1);
                    guard.sync_config.revision = guard.sync_config.revision.saturating_add(1);
                    guard.refresh_playtime_statuses();
                    let _ = save_sync_config(&guard.data_dir, &guard.sync_config);
                    changed = true;
                    tracing::info!("Reloaded config.json modified by another process");
                }
            }
        }
        if external_change(&usage_path(&data_dir), &mut seen.usage) {
            if let Ok(ledger) = load_usage(&data_dir) {
                let mut guard = self.state.lock_or_recover();
                guard.usage_ledger = ledger;
                guard.refresh_playtime_statuses();
                guard.config_version = guard.config_version.wrapping_add(1);
                changed = true;
                tracing::info!("Reloaded usage.json modified by another process");
            }
        }
        if external_change(&auth_path(&data_dir), &mut seen.auth) {
            if let Ok(auth) = load_auth(&data_dir) {
                let mut guard = self.state.lock_or_recover();
                guard.auth = auth;
                guard.sessions.lock_all();
                tracing::info!("Reloaded auth.json modified by another process; sessions revoked");
            }
        }
        if changed {
            self.notify_reconcile();
        }
    }

    pub fn notify_reconcile(&self) {
        self.reconcile_notify.notify_one();
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn notify_dns_refresh(&self) {
        self.dns_refresh_notify.notify_one();
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn set_wfp_loop_active(&self, active: bool) {
        self.wfp_loop_active.store(active, Ordering::Release);
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn mark_wfp_dns_applied(&self, dns_version: u64) {
        self.wfp_dns_sync_tx.send_if_modified(|current| {
            if *current != dns_version {
                *current = dns_version;
                true
            } else {
                false
            }
        });
    }

    /// Waits until the WFP enforcement loop has installed permit filters for at least
    /// `target_version` of `DnsCache` (or `timeout` elapses). Returns immediately when
    /// WFP enforcement is not active (e.g. non-Windows or paused mode).
    pub async fn wait_for_wfp_dns_sync(&self, target_version: u64, timeout: std::time::Duration) {
        if !self.wfp_loop_active.load(Ordering::Acquire) {
            return;
        }
        let mut rx = self.wfp_dns_sync_rx.clone();
        if *rx.borrow_and_update() >= target_version {
            return;
        }
        let _ = tokio::time::timeout(timeout, async {
            while rx.changed().await.is_ok() {
                if *rx.borrow() >= target_version {
                    break;
                }
            }
        })
        .await;
    }

    pub fn set_dns_ready(&self, v4: bool, v6: bool) {
        self.dns_v4_ready.store(v4, Ordering::Release);
        self.dns_v6_ready.store(v6, Ordering::Release);
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn is_dns_v4_ready(&self) -> bool {
        self.dns_v4_ready.load(Ordering::Acquire)
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn is_dns_v6_ready(&self) -> bool {
        self.dns_v6_ready.load(Ordering::Acquire)
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn set_upstream_dns(&self, servers: Vec<SocketAddr>) {
        let mut guard = self.state.lock_or_recover();
        guard.upstream_dns = servers;
    }

    /// Returns upstream DNS resolvers ordered by preference:
    /// 1. Original adapter DNS servers captured before Curb redirected DNS
    /// 2. Configured fallback resolver (default `1.1.1.1:53`)
    /// 3. Secondary public fallback (`8.8.8.8:53`)
    pub fn upstream_dns_servers(&self, fallback: SocketAddr) -> Vec<SocketAddr> {
        let mut out = {
            let guard = self.state.lock_or_recover();
            guard.upstream_dns.clone()
        };
        if !out.contains(&fallback) {
            out.push(fallback);
        }
        let secondary = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);
        if !out.contains(&secondary) {
            out.push(secondary);
        }
        out
    }

    pub fn handle_request(&self, req: IpcRequest) -> IpcResponse {
        match req {
            IpcRequest::GetSnapshot => {
                let guard = self.state.lock_or_recover();
                IpcResponse::Snapshot {
                    data: guard.snapshot(),
                }
            }

            IpcRequest::ListRunningApps { visible_pids } => {
                let blocked_snapshot = {
                    let guard = self.state.lock_or_recover();
                    guard.blocked_events.iter().cloned().collect::<Vec<_>>()
                };
                let apps = self
                    .adaptors
                    .processes
                    .collect_running_apps(&blocked_snapshot, visible_pids.as_deref());
                IpcResponse::RunningApps { apps }
            }

            IpcRequest::ListSteamGames => {
                let presets = self.state.lock_or_recover().presets.clone();
                let games = presets
                    .get(curb_preset_steam::STEAM_PRESET_ID)
                    .and_then(|p| p.discover_items(self.adaptors.preset_host.as_ref()).ok())
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(SteamPresetPlugin::to_discovered_steam_game)
                    .collect();
                IpcResponse::SteamGames { games }
            }

            IpcRequest::ListPresets => {
                let presets = self.state.lock_or_recover().presets.descriptors();
                IpcResponse::Presets { presets }
            }

            IpcRequest::DiscoverPresetItems { preset_id } => {
                let presets = self.state.lock_or_recover().presets.clone();
                let items = presets
                    .get(&preset_id)
                    .and_then(|p| p.discover_items(self.adaptors.preset_host.as_ref()).ok())
                    .unwrap_or_default();
                IpcResponse::PresetItems { items }
            }

            IpcRequest::UpdatePreset {
                token,
                preset_id,
                state,
            } => self.mutate_config(&token, |cfg| {
                cfg.presets.set_state(&preset_id, state);
            }),

            IpcRequest::InspectExecutable { path } => {
                match self.adaptors.verifier.inspect_binary(std::path::Path::new(&path)) {
                    Ok(identity) => IpcResponse::Inspected { identity },
                    Err(e) => IpcResponse::Error {
                        message: format!("Could not inspect file: {e}"),
                    },
                }
            }

            IpcRequest::Unlock { password } => {
                // Argon2 hashing/verification is slow: run it outside `state` so DNS,
                // NFQUEUE verdicts and the enforcement loops are never stalled. All auth
                // operations are serialized by `auth_lock` so back-off cannot be raced.
                let _auth = self.auth_lock.lock_or_recover();
                let (record, throttle) = {
                    let guard = self.state.lock_or_recover();
                    (guard.auth.clone(), guard.sessions.check_throttle())
                };
                let has_any = record.as_ref().is_some_and(|r| r.has_any_admin());
                if !has_any {
                    // First-run setup: allow setting optional local password when no admin exists yet.
                    return match hash_password(&password) {
                        Ok(new_record) => {
                            let mut guard = self.state.lock_or_recover();
                            if let Err(e) = save_auth(&guard.data_dir, &new_record) {
                                return IpcResponse::Error {
                                    message: format!("Failed to save password: {e}"),
                                };
                            }
                            guard.auth = Some(new_record);
                            let token = guard.sessions.issue_token();
                            IpcResponse::Unlocked { token }
                        }
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    };
                }
                let record = record.unwrap();
                if !record.has_local_password() {
                    return IpcResponse::Error {
                        message: "No local password is set. Unlock from a remote friend admin's Curb app.".into(),
                    };
                }
                if let Err(e) = throttle {
                    return IpcResponse::Error {
                        message: e.to_string(),
                    };
                }
                let ok = verify_password(&password, &record);
                let mut guard = self.state.lock_or_recover();
                match guard.sessions.finish_unlock(ok) {
                    Ok(token) => IpcResponse::Unlocked { token },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                }
            }

            IpcRequest::Lock { token } => {
                let mut guard = self.state.lock_or_recover();
                guard.sessions.lock(&token);
                IpcResponse::Ok
            }

            IpcRequest::SetMode { token, mode } => {
                self.mutate_config(&token, |cfg| {
                    cfg.mode = mode;
                })
            }

            IpcRequest::UpdateSteamPreset { token, steam } => {
                self.mutate_config(&token, |cfg| {
                    cfg.presets.steam = steam;
                })
            }

            IpcRequest::UpdateBaseline { token, baseline } => {
                self.mutate_config(&token, |cfg| {
                    cfg.baseline = baseline;
                })
            }

            IpcRequest::UpsertRule { token, rule } => {
                self.mutate_config(&token, |cfg| {
                    if let Some(existing) = cfg.rules.iter_mut().find(|r| r.id == rule.id) {
                        *existing = rule;
                    } else {
                        cfg.rules.insert(0, rule);
                    }
                })
            }

            IpcRequest::AddLocalRule { mut rule } => {
                // Local users may stage new apps without unlocking, but the rule is
                // always forced OFF (blocked) until an admin enables it, and existing
                // rules cannot be overwritten.
                rule.enabled = false;
                let mut guard = self.state.lock_or_recover();
                if guard.config.rules.iter().any(|r| r.id == rule.id) {
                    return IpcResponse::Error {
                        message: "Cannot modify an existing rule without unlocking.".into(),
                    };
                }
                let mut next = guard.config.clone();
                next.rules.insert(0, rule);
                if let Err(e) = save_config(&guard.data_dir, &next) {
                    return IpcResponse::Error {
                        message: format!("Failed to persist config: {e}"),
                    };
                }
                guard.config = next;
                guard.config_version = guard.config_version.wrapping_add(1);
                guard.sync_config.revision = guard.sync_config.revision.saturating_add(1);
                guard.refresh_playtime_statuses();
                let _ = save_sync_config(&guard.data_dir, &guard.sync_config);
                let snapshot = guard.snapshot();
                drop(guard);
                self.notify_reconcile();
                IpcResponse::Snapshot { data: snapshot }
            }

            IpcRequest::DeleteRule { token, id } => {
                self.mutate_config(&token, |cfg| {
                    cfg.rules.retain(|r| r.id != id);
                })
            }

            IpcRequest::SetPlaytimeLimitsEnabled { token, enabled } => {
                self.mutate_config(&token, |cfg| {
                    cfg.playtime_limits_enabled = enabled;
                })
            }

            IpcRequest::ResetPlaytimeLimit { token, rule_id } => {
                let mut guard = self.state.lock_or_recover();
                if !guard.sessions.validate_and_refresh(&token) {
                    return IpcResponse::Error {
                        message: "Admin session locked or expired. Please unlock again.".into(),
                    };
                }
                guard.usage_ledger.reset_rule(rule_id, Local::now());
                guard.refresh_playtime_statuses();
                guard.config_version = guard.config_version.wrapping_add(1);
                if let Err(e) = save_usage(&guard.data_dir, &guard.usage_ledger) {
                    return IpcResponse::Error {
                        message: format!("Failed to persist usage: {e}"),
                    };
                }
                let snapshot = guard.snapshot();
                drop(guard);
                self.notify_reconcile();
                IpcResponse::Snapshot { data: snapshot }
            }

            IpcRequest::ResetAllPlaytimeLimits { token } => {
                let mut guard = self.state.lock_or_recover();
                if !guard.sessions.validate_and_refresh(&token) {
                    return IpcResponse::Error {
                        message: "Admin session locked or expired. Please unlock again.".into(),
                    };
                }
                guard.usage_ledger.reset_all(Local::now());
                guard.refresh_playtime_statuses();
                guard.config_version = guard.config_version.wrapping_add(1);
                if let Err(e) = save_usage(&guard.data_dir, &guard.usage_ledger) {
                    return IpcResponse::Error {
                        message: format!("Failed to persist usage: {e}"),
                    };
                }
                let snapshot = guard.snapshot();
                drop(guard);
                self.notify_reconcile();
                IpcResponse::Snapshot { data: snapshot }
            }

            IpcRequest::ChangePassword {
                token,
                current_password,
                new_password,
            } => {
                let _auth = self.auth_lock.lock_or_recover();
                let current_record = {
                    let mut guard = self.state.lock_or_recover();
                    if !guard.sessions.validate_and_refresh(&token) {
                        return IpcResponse::Error {
                            message: "Admin session expired. Please unlock again.".into(),
                        };
                    }
                    guard.auth.clone()
                };
                let existing_admins = if let Some(record) = &current_record {
                    if record.has_local_password() && !verify_password(&current_password, record) {
                        return IpcResponse::Error {
                            message: "Current password is incorrect.".into(),
                        };
                    }
                    record.admins.clone()
                } else {
                    Vec::new()
                };
                match hash_password(&new_password) {
                    Ok(mut new_record) => {
                        new_record.admins = existing_admins;
                        let mut guard = self.state.lock_or_recover();
                        if let Err(e) = save_auth(&guard.data_dir, &new_record) {
                            return IpcResponse::Error {
                                message: format!("Failed to save password: {e}"),
                            };
                        }
                        guard.auth = Some(new_record);
                        guard.sessions.lock_all_except(&token);
                        IpcResponse::Ok
                    }
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                }
            }

            IpcRequest::RemoveLocalPassword { token } => {
                let _auth = self.auth_lock.lock_or_recover();
                let mut guard = self.state.lock_or_recover();
                if !guard.sessions.validate_and_refresh(&token) {
                    return IpcResponse::Error {
                        message: "Admin session locked or expired. Please unlock again.".into(),
                    };
                }
                let data_dir = guard.data_dir.clone();
                let Some(auth) = guard.auth.as_mut() else {
                    return IpcResponse::Snapshot {
                        data: guard.snapshot(),
                    };
                };
                if auth.admins.is_empty() {
                    return IpcResponse::Error {
                        message: "Add at least one remote friend admin before removing the local password.".into(),
                    };
                }
                if auth.has_local_password() {
                    auth.password_hash.clear();
                    auth.updated_at = Utc::now();
                    if let Err(e) = save_auth(&data_dir, auth) {
                        return IpcResponse::Error {
                            message: format!("Failed to update auth: {e}"),
                        };
                    }
                    guard.sessions.lock_all_except(&token);
                    guard.sync_config.revision = guard.sync_config.revision.saturating_add(1);
                    let _ = save_sync_config(&data_dir, &guard.sync_config);
                }
                IpcResponse::Snapshot {
                    data: guard.snapshot(),
                }
            }

            IpcRequest::UnlockAsPeer { peer_id, password } => {
                let _auth = self.auth_lock.lock_or_recover();
                let (record, throttle) = {
                    let guard = self.state.lock_or_recover();
                    (guard.auth.clone(), guard.sessions.check_throttle())
                };
                let Some(record) = record else {
                    return IpcResponse::Error {
                        message: "No admin password is configured on this device.".into(),
                    };
                };
                if let Err(e) = throttle {
                    return IpcResponse::Error {
                        message: e.to_string(),
                    };
                }
                let admin = record.verify_peer(&peer_id, &password);
                let mut guard = self.state.lock_or_recover();
                match guard.sessions.finish_unlock_peer(admin) {
                    Ok((token, admin_id)) => {
                        let data_dir = guard.data_dir.clone();
                        if let Some(auth) = guard.auth.as_mut() {
                            if let Some(adm) = auth.admins.iter_mut().find(|a| a.id == admin_id) {
                                adm.last_unlock_at = Some(Utc::now());
                            }
                            let _ = save_auth(&data_dir, auth);
                        }
                        IpcResponse::Unlocked { token }
                    }
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                }
            }

            IpcRequest::RenameDevice { token, name } => {
                let mut guard = self.state.lock_or_recover();
                if !guard.sessions.validate_and_refresh(&token) {
                    return IpcResponse::Error {
                        message: "Admin session locked or expired. Please unlock again.".into(),
                    };
                }
                let trimmed = name.trim().to_string();
                if trimmed.is_empty() {
                    return IpcResponse::Error {
                        message: "Device name cannot be empty.".into(),
                    };
                }
                guard.sync_config.device_name = trimmed;
                guard.sync_config.revision = guard.sync_config.revision.saturating_add(1);
                if let Err(e) = save_sync_config(&guard.data_dir, &guard.sync_config) {
                    return IpcResponse::Error {
                        message: format!("Failed to save device name: {e}"),
                    };
                }
                IpcResponse::Snapshot {
                    data: guard.snapshot(),
                }
            }

            IpcRequest::CreateInvite { token, kind } => {
                let mut guard = self.state.lock_or_recover();
                let has_any_admin = guard.auth.as_ref().is_some_and(|a| a.has_any_admin());
                if has_any_admin {
                    if !guard.sessions.validate_and_refresh(&token) {
                        return IpcResponse::Error {
                            message: "Admin session locked or expired. Please unlock again.".into(),
                        };
                    }
                } else if kind != InviteKind::FriendAdmin {
                    return IpcResponse::Error {
                        message: "Unlock Curb first to link a sync device.".into(),
                    };
                }
                // Auto-enable default relay if none configured yet so invites work out of the box.
                if guard.sync_config.relay_url.trim().is_empty() {
                    guard.sync_config.relay_url = DEFAULT_RELAY_URL.to_string();
                    guard.relay_state = RelayConnectionState::Connecting;
                    guard.relay_error = None;
                    let _ = save_sync_config(&guard.data_dir, &guard.sync_config);
                }
                let now = Utc::now();
                guard.pending_invites.retain(|_, inv| inv.expires_at > now);

                let code = generate_invite_code();
                let norm_code = normalize_invite_code(&code);
                let expires_in_secs = 86_400u64; // 24 hours (supports offline redemption via relay)
                guard.pending_invites.insert(
                    norm_code,
                    PendingInviteRecord {
                        code: code.clone(),
                        kind,
                        expires_at: now + ChronoDuration::seconds(expires_in_secs as i64),
                        published: false,
                    },
                );
                let all_invites: Vec<PendingInviteRecord> =
                    guard.pending_invites.values().cloned().collect();
                let _ = save_pending_invites(&guard.data_dir, &all_invites);
                let invite = InviteToken {
                    kind,
                    target_peer_id: guard.peer_identity.peer_id(),
                    relay_url: guard.sync_config.relay_url.clone(),
                    code: code.clone(),
                    device_name: guard.sync_config.device_name.clone(),
                    direct_addr: None,
                };
                self.relay_notify.notify_waiters();
                IpcResponse::InviteCreated {
                    short_uri: invite.to_short_uri(),
                    uri: invite.to_uri(),
                    code,
                    expires_in_secs,
                }
            }

            IpcRequest::RedeemInvite {
                code,
                peer_id,
                name,
                password,
            } => {
                let _auth = self.auth_lock.lock_or_recover();
                let now = Utc::now();
                let norm_code = normalize_invite_code(&code);
                // Take the invite and (for friend-admin invites) prepare the new admin
                // credential *before* re-taking `state`, since Argon2 hashing is slow.
                let (invite, prepared_auth) = {
                    let mut guard = self.state.lock_or_recover();
                    guard.pending_invites.retain(|_, inv| inv.expires_at > now);
                    let Some(invite) = guard.pending_invites.remove(&norm_code) else {
                        return IpcResponse::Error {
                            message: "Invite code is invalid or expired.".into(),
                        };
                    };
                    let remaining: Vec<PendingInviteRecord> =
                        guard.pending_invites.values().cloned().collect();
                    let _ = save_pending_invites(&guard.data_dir, &remaining);
                    (invite, guard.auth.clone())
                };
                let prepared_auth = if invite.kind == InviteKind::FriendAdmin {
                    let mut auth = prepared_auth.unwrap_or_else(AuthRecord::empty);
                    if let Err(e) = auth.add_admin(name.clone(), Some(peer_id.clone()), &password) {
                        // Restore invite if validation (e.g. short password) failed.
                        let mut guard = self.state.lock_or_recover();
                        guard.pending_invites.insert(norm_code, invite);
                        let all: Vec<PendingInviteRecord> =
                            guard.pending_invites.values().cloned().collect();
                        let _ = save_pending_invites(&guard.data_dir, &all);
                        return IpcResponse::Error {
                            message: e.to_string(),
                        };
                    }
                    Some(auth)
                } else {
                    None
                };
                let mut guard = self.state.lock_or_recover();

                let data_dir = guard.data_dir.clone();
                let mut group_key_hex = None;
                match invite.kind {
                    InviteKind::FriendAdmin => {
                        if let Some(auth) = prepared_auth {
                            if let Err(e) = save_auth(&data_dir, &auth) {
                                return IpcResponse::Error {
                                    message: format!("Failed to save friend admin: {e}"),
                                };
                            }
                            guard.auth = Some(auth);
                        }
                    }
                    InviteKind::SyncDevice => {
                        let applied_rev = guard.sync_config.revision;
                        group_key_hex = Some(guard.sync_config.group_key_hex.clone());
                        guard.sync_config.synced_devices.retain(|d| d.peer_id != peer_id);
                        guard.sync_config.synced_devices.push(
                            curb_core::sync::SyncedDeviceInfo {
                                peer_id,
                                name: if name.trim().is_empty() {
                                    "Linked Device".into()
                                } else {
                                    name.trim().to_string()
                                },
                                os: "Synced".into(),
                                online: true,
                                last_seen_at: now,
                                applied_revision: applied_rev,
                            },
                        );
                    }
                }
                guard.sync_config.revision = guard.sync_config.revision.saturating_add(1);
                let _ = save_sync_config(&data_dir, &guard.sync_config);

                IpcResponse::InviteRedeemed {
                    device_name: guard.sync_config.device_name.clone(),
                    peer_id: guard.peer_identity.peer_id(),
                    group_key_hex,
                }
            }

            IpcRequest::RemoveAdmin { token, admin_id } => {
                let _auth = self.auth_lock.lock_or_recover();
                let mut guard = self.state.lock_or_recover();
                if !guard.sessions.validate_and_refresh(&token) {
                    return IpcResponse::Error {
                        message: "Admin session locked or expired. Please unlock again.".into(),
                    };
                }
                let data_dir = guard.data_dir.clone();
                let removed = if let Some(auth) = guard.auth.as_mut() {
                    if auth.remove_admin(admin_id) {
                        if let Err(e) = save_auth(&data_dir, auth) {
                            return IpcResponse::Error {
                                message: format!("Failed to save admin list: {e}"),
                            };
                        }
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if removed {
                    guard.sessions.lock_all_except(&token);
                    guard.sync_config.revision = guard.sync_config.revision.saturating_add(1);
                    let _ = save_sync_config(&data_dir, &guard.sync_config);
                }
                IpcResponse::Snapshot {
                    data: guard.snapshot(),
                }
            }

            IpcRequest::SetRelayConfig {
                token,
                relay_url,
                encrypted_backup_enabled,
            } => {
                let mut guard = self.state.lock_or_recover();
                if !guard.sessions.validate_and_refresh(&token) {
                    return IpcResponse::Error {
                        message: "Admin session locked or expired. Please unlock again.".into(),
                    };
                }
                let trimmed = relay_url.trim().to_string();
                let url_changed = guard.sync_config.relay_url != trimmed;
                guard.sync_config.relay_url = trimmed.clone();
                guard.sync_config.encrypted_backup_enabled = encrypted_backup_enabled;
                if trimmed.is_empty() {
                    guard.relay_state = RelayConnectionState::Disabled;
                    guard.relay_error = None;
                } else if url_changed || guard.relay_state != RelayConnectionState::Connected {
                    guard.relay_state = RelayConnectionState::Connecting;
                    guard.relay_error = None;
                }
                if let Err(e) = save_sync_config(&guard.data_dir, &guard.sync_config) {
                    return IpcResponse::Error {
                        message: format!("Failed to save sync settings: {e}"),
                    };
                }
                self.relay_notify.notify_waiters();
                IpcResponse::Snapshot {
                    data: guard.snapshot(),
                }
            }

            IpcRequest::RetryRelayConnection => {
                let mut guard = self.state.lock_or_recover();
                if guard.sync_config.relay_url.trim().is_empty() {
                    guard.relay_state = RelayConnectionState::Disabled;
                    guard.relay_error = None;
                } else {
                    guard.relay_state = RelayConnectionState::Connecting;
                    guard.relay_error = None;
                    self.relay_notify.notify_waiters();
                }
                IpcResponse::Snapshot {
                    data: guard.snapshot(),
                }
            }

            IpcRequest::RelayForward { .. }
            | IpcRequest::RelayFetchInvite { .. }
            | IpcRequest::RelayClaimInvite { .. }
            | IpcRequest::RelayCheckPresence { .. } => IpcResponse::Error {
                message: "Relay proxy requests are only supported over local IPC.".into(),
            },
        }
    }

    /// Handles an E2E-encrypted remote IPC request received from `from_peer` (verified via X25519 DH).
    /// - Binds `from_peer` to `UnlockAsPeer` and `RedeemInvite` so a remote caller cannot spoof
    ///   another peer's ID inside the JSON payload.
    /// - Enforces host privacy: remote admins cannot inspect running processes, installed games,
    ///   local executables, or blocked connection history, and cannot add brand-new app rules
    ///   (only configure rules the local user has added).
    pub fn handle_remote_request(&self, from_peer: &str, req: IpcRequest) -> IpcResponse {
        match &req {
            IpcRequest::UnlockAsPeer { peer_id, .. } | IpcRequest::RedeemInvite { peer_id, .. } => {
                if !peer_id.trim().eq_ignore_ascii_case(from_peer.trim()) {
                    return IpcResponse::Error {
                        message: "Authenticated peer ID mismatch.".into(),
                    };
                }
            }
            IpcRequest::ListRunningApps { .. } => {
                return IpcResponse::Error {
                    message: "Remote admins cannot view running processes on this device. Ask the user to add the app locally.".into(),
                };
            }
            IpcRequest::InspectExecutable { .. } => {
                return IpcResponse::Error {
                    message: "Remote admins cannot inspect files on this device. Ask the user to add the app locally.".into(),
                };
            }
            IpcRequest::ListSteamGames | IpcRequest::DiscoverPresetItems { .. } => {
                return IpcResponse::Error {
                    message: "Remote admins cannot browse installed games on this device. Ask the user to add the app locally.".into(),
                };
            }
            IpcRequest::AddLocalRule { .. } => {
                return IpcResponse::Error {
                    message: "Only the local user can add apps on this device.".into(),
                };
            }
            IpcRequest::UpsertRule { rule, .. } => {
                let exists = self
                    .state
                    .lock_or_recover()
                    .config
                    .rules
                    .iter()
                    .any(|r| r.id == rule.id);
                if !exists {
                    return IpcResponse::Error {
                        message: "Remote admins cannot add new apps. Ask the user to add the app locally, then enable it here.".into(),
                    };
                }
            }
            IpcRequest::RelayForward { .. }
            | IpcRequest::RelayFetchInvite { .. }
            | IpcRequest::RelayClaimInvite { .. }
            | IpcRequest::RelayCheckPresence { .. } => {
                return IpcResponse::Error {
                    message: "Relay proxy requests are only supported over local IPC.".into(),
                };
            }
            _ => {}
        }
        match self.handle_request(req) {
            IpcResponse::Snapshot { mut data } => {
                // Never expose blocked connection history (attempted apps/domains) to remote admins.
                data.blocked_events.clear();
                IpcResponse::Snapshot { data }
            }
            other => other,
        }
    }

    /// Marks a pending invite as published to the relay dropbox and persists `pending_invites.json`.
    pub fn mark_invite_published(&self, code: &str) {
        let norm = normalize_invite_code(code);
        let mut guard = self.state.lock_or_recover();
        if let Some(inv) = guard.pending_invites.get_mut(&norm) {
            inv.published = true;
            let all: Vec<PendingInviteRecord> = guard.pending_invites.values().cloned().collect();
            let _ = save_pending_invites(&guard.data_dir, &all);
        }
    }

    fn mutate_config<F>(&self, token: &str, update: F) -> IpcResponse
    where
        F: FnOnce(&mut Config),
    {
        let mut guard = self.state.lock_or_recover();
        if !guard.sessions.validate_and_refresh(token) {
            return IpcResponse::Error {
                message: "Admin session locked or expired. Please unlock again.".into(),
            };
        }
        // Apply to a copy and persist first so a failed save never leaves the live
        // (enforced) config diverged from what the UI is told and from disk.
        let mut next = guard.config.clone();
        update(&mut next);
        if let Err(e) = save_config(&guard.data_dir, &next) {
            return IpcResponse::Error {
                message: format!("Failed to persist config: {e}"),
            };
        }
        guard.config = next;
        guard.config_version = guard.config_version.wrapping_add(1);
        guard.sync_config.revision = guard.sync_config.revision.saturating_add(1);
        guard.refresh_playtime_statuses();
        let _ = save_sync_config(&guard.data_dir, &guard.sync_config);
        let snapshot = guard.snapshot();
        drop(guard);
        self.notify_reconcile();
        IpcResponse::Snapshot { data: snapshot }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use curb_core::config::EnforcementMode;
    use uuid::Uuid;

    #[test]
    fn ipc_rejects_mutations_without_valid_session_token() {
        let dir = std::env::temp_dir().join(format!("curb_engine_{}", Uuid::new_v4()));
        let engine = ServiceEngine::new(dir.clone()).unwrap();

        let resp = engine.handle_request(IpcRequest::SetMode {
            token: "fake-token".into(),
            mode: EnforcementMode::Disabled,
        });
        assert!(matches!(resp, IpcResponse::Error { .. }));

        let unlocked = engine.handle_request(IpcRequest::Unlock {
            password: "secret-password".into(),
        });
        let token = match unlocked {
            IpcResponse::Unlocked { token } => token,
            other => panic!("expected Unlocked, got {other:?}"),
        };

        let resp = engine.handle_request(IpcRequest::SetMode {
            token,
            mode: EnforcementMode::Disabled,
        });
        assert!(matches!(resp, IpcResponse::Snapshot { .. }));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn evaluates_direct_rules_subprocess_inheritance_and_dns_ips() {
        use curb_core::config::{ExecutableMatcher, SubprocessPolicy};
        use curb_core::verify::SignatureInfo;
        use std::net::Ipv4Addr;

        let dir = std::env::temp_dir().join(format!("curb_eval_{}", Uuid::new_v4()));
        let mut state = EngineState::load(dir.clone()).unwrap();

        // Steam preset is enabled by default with Store DNS whitelist.
        let webhelper = BinaryIdentity {
            path: r"C:\Program Files (x86)\Steam\bin\cef\steamwebhelper.exe".into(),
            filename: "steamwebhelper.exe".into(),
            sha256: "deadbeef".into(),
            signature: Some(SignatureInfo {
                trusted: true,
                subject_cn: "Valve Corp.".into(),
                issuer_cn: "DigiCert".into(),
            }),
            product_name: Some("Steam".into()),
            original_filename: Some("steamwebhelper.exe".into()),
            file_description: None,
        };

        let (label, net, _) = state
            .evaluate_process(None, &webhelper)
            .expect("steamwebhelper allowed via Steam preset");
        assert!(label.contains("Steam Web Helper"));

        let store_ip = IpAddr::V4(Ipv4Addr::new(23, 50, 1, 10));
        state.dns_cache.record("store.steampowered.com", &[store_ip], 120);
        let ips = state.allowed_ips_for_network(&net).expect("dns-scoped IPs");
        assert_eq!(ips, vec![store_ip]);

        // Track an allowed parent process and verify sub-process inheritance blocks Edge.
        let game = BinaryIdentity {
            path: r"D:\Games\DRG\game.exe".into(),
            filename: "game.exe".into(),
            sha256: "1122".into(),
            signature: Some(SignatureInfo {
                trusted: true,
                subject_cn: "Ghost Ship Games".into(),
                issuer_cn: "DigiCert".into(),
            }),
            product_name: Some("DRG".into()),
            original_filename: Some("game.exe".into()),
            file_description: None,
        };
        let helper = BinaryIdentity {
            path: r"D:\Games\DRG\helper.exe".into(),
            filename: "helper.exe".into(),
            sha256: "3344".into(),
            signature: None,
            product_name: None,
            original_filename: None,
            file_description: None,
        };
        let edge = BinaryIdentity {
            path: r"C:\Program Files\Edge\msedge.exe".into(),
            filename: "msedge.exe".into(),
            sha256: "5566".into(),
            signature: None,
            product_name: None,
            original_filename: None,
            file_description: None,
        };

        state.tracked_processes.insert(
            4242,
            TrackedProcess {
                pid: 4242,
                identity: game,
                rule_label: "DRG".into(),
                network: NetworkPolicy::default(),
                allow_subprocesses: SubprocessPolicy::SameSignerOrDir,
                dynamic_filter_ids: vec![1, 2],
            },
        );
        assert_eq!(state.tracked_processes[&4242].pid, 4242);
        assert!(state.evaluate_process(Some(4242), &helper).is_some());
        assert!(state.evaluate_process(Some(4242), &edge).is_none());

        let _unused = ExecutableMatcher::Hash {
            sha256: "00".into(),
            filename_hint: "a.exe".into(),
        };
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn allows_firefox_edge_signal_proactive_paths_and_orphaned_install_dir_helpers() {
        use curb_core::config::{ExecutableMatcher, Rule, SubprocessPolicy};
        use curb_core::verify::SignatureInfo;

        let dir = std::env::temp_dir().join(format!("curb_apps_{}", Uuid::new_v4()));
        let mut state = EngineState::load(dir.clone()).unwrap();

        let signal_path =
            r"C:\Users\alice\AppData\Local\Programs\signal-desktop\Signal.exe".to_string();
        let firefox_path = r"C:\Program Files\Mozilla Firefox\firefox.exe".to_string();
        let edge_path =
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe".to_string();

        state.config.rules = vec![
            Rule {
                id: Uuid::new_v4(),
                name: "Signal".into(),
                enabled: true,
                matcher: ExecutableMatcher::Signature {
                    subject_cn: "Signal Messenger, LLC".into(),
                    issuer_cn: None,
                    product_name: None,
                    original_filename: Some("Signal.exe".into()),
                },
                network: NetworkPolicy::default(),
                subprocesses: SubprocessPolicy::SameSignerOrDir,
                exe_hint: "Signal.exe".into(),
                exe_path: Some(signal_path.clone()),
                playtime_limit: None,
                created_at: Utc::now(),
            },
            Rule {
                id: Uuid::new_v4(),
                name: "Firefox".into(),
                enabled: true,
                matcher: ExecutableMatcher::Signature {
                    subject_cn: "Mozilla Corporation".into(),
                    issuer_cn: None,
                    product_name: None,
                    original_filename: Some("firefox.exe".into()),
                },
                network: NetworkPolicy::default(),
                subprocesses: SubprocessPolicy::SameSignerOrDir,
                exe_hint: "firefox.exe".into(),
                exe_path: Some(firefox_path.clone()),
                playtime_limit: None,
                created_at: Utc::now(),
            },
            Rule {
                id: Uuid::new_v4(),
                name: "Microsoft Edge".into(),
                enabled: true,
                matcher: ExecutableMatcher::Signature {
                    subject_cn: "Microsoft Corporation".into(),
                    issuer_cn: None,
                    product_name: None,
                    original_filename: Some("msedge.exe".into()),
                },
                network: NetworkPolicy::default(),
                subprocesses: SubprocessPolicy::SameSignerOrDir,
                exe_hint: "msedge.exe".into(),
                exe_path: Some(edge_path.clone()),
                playtime_limit: None,
                created_at: Utc::now(),
            },
        ];

        // Candidate paths should include all three enabled rule paths for proactive 0ms WFP filters
        let candidates = state.candidate_rule_paths();
        assert!(candidates.contains(&signal_path));
        assert!(candidates.contains(&firefox_path));
        assert!(candidates.contains(&edge_path));

        // Direct evaluation of Signal, Firefox, and Edge
        let signal_id = BinaryIdentity {
            path: signal_path,
            filename: "Signal.exe".into(),
            sha256: "111".into(),
            signature: Some(SignatureInfo {
                trusted: true,
                subject_cn: "Signal Messenger, LLC".into(),
                issuer_cn: "DigiCert".into(),
            }),
            product_name: None,
            original_filename: None,
            file_description: None,
        };
        assert!(state.evaluate_process(None, &signal_id).is_some());

        // Helper executable in Firefox's install folder when initial launcher stub PID (9999) already exited
        let firefox_helper = BinaryIdentity {
            path: r"C:\Program Files\Mozilla Firefox\plugin-container.exe".into(),
            filename: "plugin-container.exe".into(),
            sha256: "222".into(),
            signature: None,
            product_name: None,
            original_filename: None,
            file_description: None,
        };
        assert!(state.evaluate_process(Some(9999), &firefox_helper).is_some());

        // Unrelated app outside allowed install folders must remain blocked
        let chrome = BinaryIdentity {
            path: r"C:\Program Files\Google\Chrome\Application\chrome.exe".into(),
            filename: "chrome.exe".into(),
            sha256: "333".into(),
            signature: None,
            product_name: None,
            original_filename: None,
            file_description: None,
        };
        assert!(state.evaluate_process(Some(9999), &chrome).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn change_password_verifies_current_and_rotates_sessions() {
        let dir = std::env::temp_dir().join(format!("curb_pw_{}", Uuid::new_v4()));
        let engine = ServiceEngine::new(dir.clone()).unwrap();

        // First unlock sets initial password
        let t1 = match engine.handle_request(IpcRequest::Unlock {
            password: "initial-pass".into(),
        }) {
            IpcResponse::Unlocked { token } => token,
            other => panic!("expected Unlocked, got {other:?}"),
        };

        // Open a second session
        let t2 = match engine.handle_request(IpcRequest::Unlock {
            password: "initial-pass".into(),
        }) {
            IpcResponse::Unlocked { token } => token,
            other => panic!("expected Unlocked, got {other:?}"),
        };

        // Wrong current password must fail
        let bad = engine.handle_request(IpcRequest::ChangePassword {
            token: t1.clone(),
            current_password: "wrong".into(),
            new_password: "new-password".into(),
        });
        assert!(matches!(bad, IpcResponse::Error { .. }));

        // Valid change succeeds
        let ok = engine.handle_request(IpcRequest::ChangePassword {
            token: t1.clone(),
            current_password: "initial-pass".into(),
            new_password: "new-password".into(),
        });
        assert!(matches!(ok, IpcResponse::Ok));

        // Caller's session remains valid, other session is revoked
        assert!(matches!(
            engine.handle_request(IpcRequest::SetMode {
                token: t1,
                mode: EnforcementMode::Enforcing,
            }),
            IpcResponse::Snapshot { .. }
        ));
        assert!(matches!(
            engine.handle_request(IpcRequest::SetMode {
                token: t2,
                mode: EnforcementMode::Disabled,
            }),
            IpcResponse::Error { .. }
        ));

        // Old password no longer unlocks; new password unlocks
        assert!(matches!(
            engine.handle_request(IpcRequest::Unlock {
                password: "initial-pass".into(),
            }),
            IpcResponse::Error { .. }
        ));
        assert!(matches!(
            engine.handle_request(IpcRequest::Unlock {
                password: "new-password".into(),
            }),
            IpcResponse::Unlocked { .. }
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wfp_dns_sync_waits_when_active_and_returns_immediately_when_inactive() {
        let dir = std::env::temp_dir().join(format!("curb_dns_sync_{}", Uuid::new_v4()));
        let engine = ServiceEngine::new(dir.clone()).unwrap();

        // Inactive loop should never block DNS replies.
        engine
            .wait_for_wfp_dns_sync(5, std::time::Duration::from_secs(2))
            .await;

        // Active loop should wait until mark_wfp_dns_applied reaches target_version.
        engine.set_wfp_loop_active(true);
        let eng_bg = engine.clone();
        let handle = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            eng_bg.mark_wfp_dns_applied(5);
        });

        let start = std::time::Instant::now();
        engine
            .wait_for_wfp_dns_sync(5, std::time::Duration::from_secs(2))
            .await;
        assert!(start.elapsed() < std::time::Duration::from_millis(500));
        handle.await.unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn playtime_overtime_cuts_game_and_admin_reset_or_global_disable_restores_access() {
        use curb_core::config::{Rule, SubprocessPolicy, VerificationMethod};
        use curb_core::playtime::{PlaytimeBudget, PlaytimeLimitConfig};
        use curb_core::verify::SignatureInfo;

        let dir = std::env::temp_dir().join(format!("curb_playtime_{}", Uuid::new_v4()));
        let engine = ServiceEngine::new(dir.clone()).unwrap();
        let token = match engine.handle_request(IpcRequest::Unlock {
            password: "admin-secret".into(),
        }) {
            IpcResponse::Unlocked { token } => token,
            other => panic!("expected Unlocked, got {other:?}"),
        };

        let rule_id = Uuid::new_v4();
        let halo_rule = Rule {
            id: rule_id,
            name: "Halo: The Master Chief Collection".into(),
            enabled: true,
            matcher: ExecutableMatcher::SteamGame {
                app_id: 976730,
                install_dir: r"D:\SteamLibrary\steamapps\common\Halo The Master Chief Collection"
                    .into(),
                verification: VerificationMethod::Hash {
                    sha256: "halo-sha".into(),
                    filename_hint: "MCC-Win64-Shipping.exe".into(),
                },
            },
            network: NetworkPolicy::default(),
            subprocesses: SubprocessPolicy::SameSignerOrDir,
            exe_hint: "MCC-Win64-Shipping.exe".into(),
            exe_path: Some(
                r"D:\SteamLibrary\steamapps\common\Halo The Master Chief Collection\MCC\Binaries\Win64\MCC-Win64-Shipping.exe"
                    .into(),
            ),
            playtime_limit: Some(PlaytimeLimitConfig {
                enabled: true,
                budget: PlaytimeBudget::Daily { hours: 1.0 },
                wait_for_match_end: true,
                max_overtime_minutes: 30,
                carry_over_debt: true,
            }),
            created_at: Utc::now(),
        };

        let _ = engine.handle_request(IpcRequest::UpsertRule {
            token: token.clone(),
            rule: halo_rule,
        });

        let halo_bin = BinaryIdentity {
            path: r"D:\SteamLibrary\steamapps\common\Halo The Master Chief Collection\MCC\Binaries\Win64\MCC-Win64-Shipping.exe"
                .into(),
            filename: "MCC-Win64-Shipping.exe".into(),
            sha256: "halo-sha".into(),
            signature: None,
            product_name: None,
            original_filename: None,
            file_description: None,
        };
        let steam_bin = BinaryIdentity {
            path: r"C:\Program Files (x86)\Steam\steam.exe".into(),
            filename: "steam.exe".into(),
            sha256: "steam-sha".into(),
            signature: Some(SignatureInfo {
                trusted: true,
                subject_cn: "Valve Corp.".into(),
                issuer_cn: "DigiCert".into(),
            }),
            product_name: Some("Steam".into()),
            original_filename: Some("steam.exe".into()),
            file_description: None,
        };

        // Initially allowed (full 1h budget remaining) and recognized as first-class.
        {
            let guard = engine.state.lock_or_recover();
            assert!(guard.evaluate_process(None, &halo_bin).is_some());
            assert!(guard.playtime_statuses[&rule_id].first_class);
        }

        // Exhaust budget -> Overtime cuts Halo internet access while Steam stays online.
        {
            let mut guard = engine.state.lock_or_recover();
            let limit = guard.config.rules[0].playtime_limit.clone().unwrap();
            let chip = guard
                .usage_ledger
                .record_tick(rule_id, &limit, 3600, false, true, Local::now());
            assert_eq!(chip, PlaytimeChipState::Overtime);
            guard.refresh_playtime_statuses();
            assert!(guard.evaluate_process(None, &halo_bin).is_none());
            assert!(guard.evaluate_process(None, &steam_bin).is_some());
        }

        // Global disable restores Halo immediately without wiping usage.
        let _ = engine.handle_request(IpcRequest::SetPlaytimeLimitsEnabled {
            token: token.clone(),
            enabled: false,
        });
        assert!(engine
            .state
            .lock()
            .unwrap()
            .evaluate_process(None, &halo_bin)
            .is_some());

        // Re-enabling global limits cuts Halo again.
        let _ = engine.handle_request(IpcRequest::SetPlaytimeLimitsEnabled {
            token: token.clone(),
            enabled: true,
        });
        assert!(engine
            .state
            .lock()
            .unwrap()
            .evaluate_process(None, &halo_bin)
            .is_none());

        // Admin reset restores Halo immediately.
        let _ = engine.handle_request(IpcRequest::ResetPlaytimeLimit { token, rule_id });
        assert!(engine
            .state
            .lock()
            .unwrap()
            .evaluate_process(None, &halo_bin)
            .is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_admin_invite_rename_and_revocation_lifecycle() {
        let dir = std::env::temp_dir().join(format!("curb_remote_{}", Uuid::new_v4()));
        let auth = hash_password("owner-local-secret").unwrap();
        save_auth(&dir, &auth).unwrap();

        let engine = ServiceEngine::new(dir.clone()).unwrap();
        let local_token = match engine.handle_request(IpcRequest::Unlock {
            password: "owner-local-secret".into(),
        }) {
            IpcResponse::Unlocked { token } => token,
            other => panic!("Expected unlock, got {other:?}"),
        };

        // Rename device
        let renamed = engine.handle_request(IpcRequest::RenameDevice {
            token: local_token.clone(),
            name: "Jordan's PC".into(),
        });
        match renamed {
            IpcResponse::Snapshot { data } => {
                assert_eq!(data.remote_status.device_name, "Jordan's PC");
            }
            other => panic!("Expected snapshot after rename, got {other:?}"),
        }

        // Create single-use friend invite
        let (uri, code) = match engine.handle_request(IpcRequest::CreateInvite {
            token: local_token.clone(),
            kind: InviteKind::FriendAdmin,
        }) {
            IpcResponse::InviteCreated { uri, code, .. } => (uri, code),
            other => panic!("Expected InviteCreated, got {other:?}"),
        };
        let parsed = InviteToken::parse_uri(&uri).expect("valid invite URI");
        assert_eq!(parsed.device_name, "Jordan's PC");
        assert_eq!(parsed.code, code);

        // Friend redeems invite and sets their own personal password
        let friend_peer = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
        let redeemed = engine.handle_request(IpcRequest::RedeemInvite {
            code: code.clone(),
            peer_id: friend_peer.into(),
            name: "Alex".into(),
            password: "alex-own-password".into(),
        });
        assert!(matches!(
            redeemed,
            IpcResponse::InviteRedeemed { device_name, .. } if device_name == "Jordan's PC"
        ));

        // Reusing the burned one-time invite code fails
        let replay = engine.handle_request(IpcRequest::RedeemInvite {
            code,
            peer_id: friend_peer.into(),
            name: "Eve".into(),
            password: "evil-password".into(),
        });
        assert!(matches!(replay, IpcResponse::Error { .. }));

        // Friend unlocks with their own password
        let friend_token = match engine.handle_request(IpcRequest::UnlockAsPeer {
            peer_id: friend_peer.into(),
            password: "alex-own-password".into(),
        }) {
            IpcResponse::Unlocked { token } => token,
            other => panic!("Expected friend unlock, got {other:?}"),
        };
        assert!(!friend_token.is_empty());

        // Revoke friend admin -> friend can no longer unlock
        let admin_id = match engine.handle_request(IpcRequest::GetSnapshot) {
            IpcResponse::Snapshot { data } => {
                assert_eq!(data.remote_status.admins.len(), 1);
                assert_eq!(data.remote_status.admins[0].name, "Alex");
                data.remote_status.admins[0].id
            }
            other => panic!("Expected snapshot, got {other:?}"),
        };
        let _ = engine.handle_request(IpcRequest::RemoveAdmin {
            token: local_token,
            admin_id,
        });
        let revoked_unlock = engine.handle_request(IpcRequest::UnlockAsPeer {
            peer_id: friend_peer.into(),
            password: "alex-own-password".into(),
        });
        assert!(matches!(revoked_unlock, IpcResponse::Error { .. }));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn first_run_remote_friend_admin_works_without_local_password_and_binds_peer_id() {
        let dir = std::env::temp_dir().join(format!("curb-remote-only-{}", Uuid::new_v4()));
        let engine = ServiceEngine::new(dir.clone()).unwrap();

        // First-run: no local password, no admins -> unauthenticated CreateInvite succeeds!
        let (code, short_uri) = match engine.handle_request(IpcRequest::CreateInvite {
            token: String::new(),
            kind: InviteKind::FriendAdmin,
        }) {
            IpcResponse::InviteCreated {
                code, short_uri, ..
            } => (code, short_uri),
            other => panic!("Expected InviteCreated without token on first-run, got {other:?}"),
        };
        assert!(!short_uri.is_empty());

        // Remote caller with mismatched X25519 peer_id is rejected
        let friend_peer = "1122334455667788990011223344556677889900112233445566778899001122";
        let spoofed = engine.handle_remote_request(
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            IpcRequest::RedeemInvite {
                code: code.clone(),
                peer_id: friend_peer.into(),
                name: "Alex".into(),
                password: "alex-password".into(),
            },
        );
        assert!(matches!(spoofed, IpcResponse::Error { .. }));

        // Authenticated friend redeems invite (without any local password ever being set)
        let redeemed = engine.handle_remote_request(
            friend_peer,
            IpcRequest::RedeemInvite {
                code,
                peer_id: friend_peer.into(),
                name: "Alex".into(),
                password: "alex-password".into(),
            },
        );
        assert!(matches!(redeemed, IpcResponse::InviteRedeemed { .. }));

        // Snapshot shows remote-only state: has_any_admin=true, password_configured=false
        match engine.handle_request(IpcRequest::GetSnapshot) {
            IpcResponse::Snapshot { data } => {
                assert!(data.has_any_admin);
                assert!(!data.password_configured);
                assert_eq!(data.remote_status.admins.len(), 1);
            }
            other => panic!("Expected snapshot, got {other:?}"),
        }

        // Local user cannot hijack the device by calling Unlock to set a local password
        let local_hijack = engine.handle_request(IpcRequest::Unlock {
            password: "my-own-password".into(),
        });
        assert!(matches!(local_hijack, IpcResponse::Error { .. }));

        // Unauthenticated CreateInvite is now blocked because an admin exists
        let unauth_invite = engine.handle_request(IpcRequest::CreateInvite {
            token: String::new(),
            kind: InviteKind::FriendAdmin,
        });
        assert!(matches!(unauth_invite, IpcResponse::Error { .. }));

        // Friend can unlock remotely via handle_remote_request with matching peer_id
        let unlocked = engine.handle_remote_request(
            friend_peer,
            IpcRequest::UnlockAsPeer {
                peer_id: friend_peer.into(),
                password: "alex-password".into(),
            },
        );
        assert!(matches!(unlocked, IpcResponse::Unlocked { .. }));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_local_password_requires_friend_admin_and_switches_to_remote_only() {
        let dir = std::env::temp_dir().join(format!("curb-rm-local-pw-{}", Uuid::new_v4()));
        let engine = ServiceEngine::new(dir.clone()).unwrap();

        let local_token = match engine.handle_request(IpcRequest::Unlock {
            password: "local-secret".into(),
        }) {
            IpcResponse::Unlocked { token } => token,
            other => panic!("Expected unlock, got {other:?}"),
        };

        // Rejected when no remote friend admin is configured yet
        let denied = engine.handle_request(IpcRequest::RemoveLocalPassword {
            token: local_token.clone(),
        });
        assert!(matches!(denied, IpcResponse::Error { .. }));

        // Add a remote friend admin
        let code = match engine.handle_request(IpcRequest::CreateInvite {
            token: local_token.clone(),
            kind: InviteKind::FriendAdmin,
        }) {
            IpcResponse::InviteCreated { code, .. } => code,
            other => panic!("Expected InviteCreated, got {other:?}"),
        };
        let friend_peer = "2233445566778899001122334455667788990011223344556677889900112233";
        assert!(matches!(
            engine.handle_remote_request(
                friend_peer,
                IpcRequest::RedeemInvite {
                    code,
                    peer_id: friend_peer.into(),
                    name: "Sam".into(),
                    password: "sam-password".into(),
                },
            ),
            IpcResponse::InviteRedeemed { .. }
        ));

        // Now removing the local password succeeds
        match engine.handle_request(IpcRequest::RemoveLocalPassword { token: local_token }) {
            IpcResponse::Snapshot { data } => {
                assert!(!data.password_configured);
                assert!(data.has_any_admin);
            }
            other => panic!("Expected Snapshot, got {other:?}"),
        }

        // Local password no longer works, but remote friend admin still unlocks
        assert!(matches!(
            engine.handle_request(IpcRequest::Unlock {
                password: "local-secret".into(),
            }),
            IpcResponse::Error { .. }
        ));
        assert!(matches!(
            engine.handle_remote_request(
                friend_peer,
                IpcRequest::UnlockAsPeer {
                    peer_id: friend_peer.into(),
                    password: "sam-password".into(),
                },
            ),
            IpcResponse::Unlocked { .. }
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_add_rule_succeeds_without_token_forces_disabled_and_cannot_overwrite() {
        use curb_core::config::{Rule, SubprocessPolicy};

        let dir = std::env::temp_dir().join(format!("curb-local-add-{}", Uuid::new_v4()));
        let engine = ServiceEngine::new(dir.clone()).unwrap();

        let rule_id = Uuid::new_v4();
        let make_rule = |enabled: bool, name: &str| Rule {
            id: rule_id,
            name: name.into(),
            enabled,
            matcher: ExecutableMatcher::Hash {
                sha256: "aabbcc".into(),
                filename_hint: "discord.exe".into(),
            },
            network: NetworkPolicy::default(),
            subprocesses: SubprocessPolicy::SameSignerOrDir,
            exe_hint: "discord.exe".into(),
            exe_path: Some("/usr/bin/discord".into()),
            playtime_limit: None,
            created_at: Utc::now(),
        };

        let initial_rev = engine.state.lock_or_recover().sync_config.revision;

        // Even if the caller sends `enabled: true`, the service must force it to `false`.
        match engine.handle_request(IpcRequest::AddLocalRule {
            rule: make_rule(true, "Discord"),
        }) {
            IpcResponse::Snapshot { data } => {
                assert_eq!(data.config.rules.len(), 1);
                assert_eq!(data.config.rules[0].id, rule_id);
                assert!(!data.config.rules[0].enabled);
                assert!(data.remote_status.revision > initial_rev);
            }
            other => panic!("Expected Snapshot, got {other:?}"),
        }

        // Verify rule is persisted to disk as disabled and does NOT permit traffic yet.
        let reloaded = EngineState::load(dir.clone()).unwrap();
        assert_eq!(reloaded.config.rules.len(), 1);
        assert!(!reloaded.config.rules[0].enabled);
        let discord_id = BinaryIdentity {
            path: "/usr/bin/discord".into(),
            filename: "discord.exe".into(),
            sha256: "aabbcc".into(),
            signature: None,
            product_name: Some("Discord".into()),
            original_filename: None,
            file_description: None,
        };
        assert!(
            reloaded.evaluate_process(None, &discord_id).is_none(),
            "locally added rule must remain blocked until an admin enables it"
        );

        // Attempting to overwrite an existing rule via AddLocalRule must be rejected.
        let overwrite = engine.handle_request(IpcRequest::AddLocalRule {
            rule: make_rule(true, "Discord Modified"),
        });
        assert!(matches!(overwrite, IpcResponse::Error { .. }));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_admin_privacy_blocks_processes_games_files_blocked_events_and_new_rules() {
        use curb_core::config::{Rule, SubprocessPolicy};

        let dir = std::env::temp_dir().join(format!("curb-remote-privacy-{}", Uuid::new_v4()));
        let engine = ServiceEngine::new(dir.clone()).unwrap();

        // Seed a blocked event on the host.
        {
            let mut guard = engine.state.lock_or_recover();
            guard.record_blocked_event(BlockedEvent {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                app_name: "SecretBrowser".into(),
                exe: "secret.exe".into(),
                path: "/usr/bin/secret".into(),
                destination: "private.example".into(),
                signed: false,
                signer: None,
                is_steam_community: false,
            });
        }

        // Local snapshot sees the blocked event.
        match engine.handle_request(IpcRequest::GetSnapshot) {
            IpcResponse::Snapshot { data } => assert_eq!(data.blocked_events.len(), 1),
            other => panic!("Expected Snapshot, got {other:?}"),
        }

        // Set up a remote friend admin and unlock remotely.
        let code = match engine.handle_request(IpcRequest::CreateInvite {
            token: String::new(),
            kind: InviteKind::FriendAdmin,
        }) {
            IpcResponse::InviteCreated { code, .. } => code,
            other => panic!("Expected InviteCreated, got {other:?}"),
        };
        let friend_peer = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
        assert!(matches!(
            engine.handle_remote_request(
                friend_peer,
                IpcRequest::RedeemInvite {
                    code,
                    peer_id: friend_peer.into(),
                    name: "Alex".into(),
                    password: "alex-password".into(),
                },
            ),
            IpcResponse::InviteRedeemed { .. }
        ));
        let remote_token = match engine.handle_remote_request(
            friend_peer,
            IpcRequest::UnlockAsPeer {
                peer_id: friend_peer.into(),
                password: "alex-password".into(),
            },
        ) {
            IpcResponse::Unlocked { token } => token,
            other => panic!("Expected Unlocked, got {other:?}"),
        };

        // Remote snapshot must NOT leak blocked_events.
        match engine.handle_remote_request(friend_peer, IpcRequest::GetSnapshot) {
            IpcResponse::Snapshot { data } => assert!(data.blocked_events.is_empty()),
            other => panic!("Expected Snapshot, got {other:?}"),
        }

        // Privacy-sensitive discovery requests must be rejected remotely.
        assert!(matches!(
            engine.handle_remote_request(
                friend_peer,
                IpcRequest::ListRunningApps { visible_pids: None }
            ),
            IpcResponse::Error { .. }
        ));
        assert!(matches!(
            engine.handle_remote_request(friend_peer, IpcRequest::ListSteamGames),
            IpcResponse::Error { .. }
        ));
        assert!(matches!(
            engine.handle_remote_request(
                friend_peer,
                IpcRequest::DiscoverPresetItems {
                    preset_id: "steam".into(),
                }
            ),
            IpcResponse::Error { .. }
        ));
        assert!(matches!(
            engine.handle_remote_request(
                friend_peer,
                IpcRequest::InspectExecutable {
                    path: "/bin/sh".into(),
                }
            ),
            IpcResponse::Error { .. }
        ));

        let new_rule = Rule {
            id: Uuid::new_v4(),
            name: "Obsidian".into(),
            enabled: true,
            matcher: ExecutableMatcher::Hash {
                sha256: "deadbeef".into(),
                filename_hint: "obsidian".into(),
            },
            network: NetworkPolicy::default(),
            subprocesses: SubprocessPolicy::SameSignerOrDir,
            exe_hint: "obsidian".into(),
            exe_path: Some("/usr/bin/obsidian".into()),
            playtime_limit: None,
            created_at: Utc::now(),
        };

        // Remote admin cannot add a new rule via AddLocalRule or UpsertRule.
        assert!(matches!(
            engine.handle_remote_request(
                friend_peer,
                IpcRequest::AddLocalRule {
                    rule: new_rule.clone(),
                }
            ),
            IpcResponse::Error { .. }
        ));
        assert!(matches!(
            engine.handle_remote_request(
                friend_peer,
                IpcRequest::UpsertRule {
                    token: remote_token.clone(),
                    rule: new_rule.clone(),
                }
            ),
            IpcResponse::Error { .. }
        ));

        // Local user adds the rule (starts OFF).
        assert!(matches!(
            engine.handle_request(IpcRequest::AddLocalRule {
                rule: new_rule.clone(),
            }),
            IpcResponse::Snapshot { .. }
        ));

        // Remote admin CAN now enable and configure that existing rule, and blocked_events stay stripped.
        let rule_id = new_rule.id;
        match engine.handle_remote_request(
            friend_peer,
            IpcRequest::UpsertRule {
                token: remote_token.clone(),
                rule: new_rule,
            },
        ) {
            IpcResponse::Snapshot { data } => {
                assert!(data.blocked_events.is_empty());
                assert_eq!(data.config.rules.len(), 1);
                assert!(data.config.rules[0].enabled);
            }
            other => panic!("Expected Snapshot, got {other:?}"),
        }

        // Enabled rule now permits the process on the host.
        let obsidian_id = BinaryIdentity {
            path: "/usr/bin/obsidian".into(),
            filename: "obsidian".into(),
            sha256: "deadbeef".into(),
            signature: None,
            product_name: Some("Obsidian".into()),
            original_filename: None,
            file_description: None,
        };
        assert!(
            engine
                .state
                .lock_or_recover()
                .evaluate_process(None, &obsidian_id)
                .is_some(),
            "rule enabled by remote admin should permit process"
        );

        // Remote admin CAN delete the rule and toggle mode; blocked_events remain stripped in every snapshot.
        match engine.handle_remote_request(
            friend_peer,
            IpcRequest::DeleteRule {
                token: remote_token.clone(),
                id: rule_id,
            },
        ) {
            IpcResponse::Snapshot { data } => {
                assert!(data.blocked_events.is_empty());
                assert!(data.config.rules.is_empty());
            }
            other => panic!("Expected Snapshot, got {other:?}"),
        }

        match engine.handle_remote_request(
            friend_peer,
            IpcRequest::SetMode {
                token: remote_token,
                mode: EnforcementMode::Disabled,
            },
        ) {
            IpcResponse::Snapshot { data } => {
                assert!(data.blocked_events.is_empty());
                assert_eq!(data.config.mode, EnforcementMode::Disabled);
            }
            other => panic!("Expected Snapshot, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
