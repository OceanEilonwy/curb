#[cfg(windows)]
pub mod adapter_dns;
#[cfg(windows)]
pub mod etw;
#[cfg(windows)]
pub mod etw_dns;
#[cfg(windows)]
pub mod wfp;

#[cfg(windows)]
pub use runtime::run_windows_enforcement_loop;

#[cfg(windows)]
mod runtime {
    use std::collections::{HashMap, HashSet};
    use std::net::{IpAddr, SocketAddr};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use chrono::{DateTime, Utc};
    use curb_core::config::NetworkPolicy;
    use curb_core::ipc::BlockedEvent;
    use curb_core::adaptors::BinaryVerifier;
    use curb_core::verify::BinaryIdentity;
    use curb_windows::WindowsBinaryVerifier;
    use tracing::{info, warn};
    use uuid::Uuid;
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, BOOLEAN, FILETIME, HANDLE};
    use windows::Win32::NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, NotifyIpInterfaceChange, MIB_IPINTERFACE_ROW,
        MIB_NOTIFICATION_TYPE,
    };
    use windows::Win32::Networking::WinSock::AF_UNSPEC;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    use crate::engine::{LockExt, ServiceEngine, TrackedProcess};

    use super::adapter_dns::{enable_local_dns_redirect, restore_original_adapter_dns};
    use super::etw::ImageLockTable;
    use super::etw_dns::{DnsEtwWatcher, HashPidMap};
    use super::wfp::WfpController;

    /// How often to re-apply adapter DNS redirection as a periodic safety net.
    const DNS_REDIRECT_REFRESH: Duration = Duration::from_secs(300);
    /// Back-off before retrying a failed adapter DNS redirect.
    const DNS_REDIRECT_RETRY: Duration = Duration::from_secs(15);
    /// Minimum interval between event-driven DNS redirect refreshes (e.g. bursts of
    /// `NotifyIpInterfaceChange` events during Wi-Fi roaming or VPN connect).
    const DNS_EVENT_DEBOUNCE: Duration = Duration::from_secs(2);
    /// How often to refresh Microsoft NCSI probe IPs (well under their 600s cache TTL floor)
    /// so Windows never loses NCSI connectivity checks during WFP filter updates.
    const NCSI_PREWARM_REFRESH: Duration = Duration::from_secs(240);

    /// RAII guard for Windows `NotifyIpInterfaceChange` so network/VPN/Wi-Fi changes
    /// immediately wake Curb to re-apply `127.0.0.1` adapter DNS redirection.
    struct IpChangeSubscription {
        handle: HANDLE,
        notify_ptr: *const tokio::sync::Notify,
    }

    unsafe impl Send for IpChangeSubscription {}

    impl IpChangeSubscription {
        fn register(notify: std::sync::Arc<tokio::sync::Notify>) -> Option<Self> {
            unsafe extern "system" fn callback(
                caller_context: *const std::ffi::c_void,
                _row: *const MIB_IPINTERFACE_ROW,
                _notification_type: MIB_NOTIFICATION_TYPE,
            ) {
                if !caller_context.is_null() {
                    let n = &*(caller_context as *const tokio::sync::Notify);
                    n.notify_one();
                }
            }

            let raw_ptr = std::sync::Arc::into_raw(notify);
            let mut handle = HANDLE::default();
            let status = unsafe {
                NotifyIpInterfaceChange(
                    AF_UNSPEC,
                    Some(callback),
                    Some(raw_ptr as *const std::ffi::c_void),
                    BOOLEAN(0),
                    &mut handle,
                )
            };
            if status.0 == 0 {
                Some(Self {
                    handle,
                    notify_ptr: raw_ptr,
                })
            } else {
                unsafe {
                    drop(std::sync::Arc::from_raw(raw_ptr));
                }
                warn!("NotifyIpInterfaceChange registration failed: {}", status.0);
                None
            }
        }
    }

    impl Drop for IpChangeSubscription {
        fn drop(&mut self) {
            unsafe {
                let _ = CancelMibChangeNotify2(self.handle);
                drop(std::sync::Arc::from_raw(self.notify_ptr));
            }
        }
    }

    /// Dynamic WFP permit filters shared by every running process of the same executable.
    /// `ALE_APP_ID` filters apply per executable path, so one filter set per exe avoids
    /// duplicate filters and repeated ALE reauthorization when apps spawn many processes.
    struct ExeGroup {
        exe_path: String,
        user_sid: Option<String>,
        network: NetworkPolicy,
        ips: Option<Vec<IpAddr>>,
        filter_ids: Vec<u64>,
        updated_hash_rule: Option<(Uuid, String)>,
    }

    struct DesiredGroup {
        exe_path: String,
        user_sid: Option<String>,
        network: NetworkPolicy,
        ips: Option<Vec<IpAddr>>,
        updated_hash_rule: Option<(Uuid, String)>,
    }

    struct LoopState {
        groups: HashMap<String, ExeGroup>,
        learned_paths: HashSet<String>,
        ncsi_filter_ids: Vec<u64>,
        ncsi_ips: Option<Vec<IpAddr>>,
        locks: ImageLockTable,
        locked_pids: HashSet<u32>,
        hash_pids: HashPidMap,
        last_event_poll: DateTime<Utc>,
    }

    /// Coordinates persistent WFP default-deny filters, adapter DNS redirection,
    /// NTFS `FILE_SHARE_READ`-only image locking, and dynamic per-executable WFP
    /// permit filters as processes start and exit, rules change, or DNS answers arrive.
    pub async fn run_windows_enforcement_loop(
        hub: crate::multi_user::MultiUserHub,
        data_dir: PathBuf,
        fallback_upstream: SocketAddr,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) {
        let engine = hub.fallback_engine().clone();
        // If Curb starts while not enforcing (e.g. after a crash while enforcing and a
        // later emergency-disable), make sure no stale default-deny filters or loopback
        // DNS settings are left behind that could strand the machine offline.
        let starts_enforcing = hub.any_enforcing(Utc::now());
        if !starts_enforcing {
            let dir = data_dir.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = curb_windows::purge_all_curb_wfp_objects();
                if curb_core::store::load_dns_backup(&dir).ok().flatten().is_some() {
                    let _ = restore_original_adapter_dns(&dir);
                }
            })
            .await;
        }

        // Retry opening WFP with backoff in case Windows Base Filtering Engine (BFE) is
        // still starting at boot, honoring shutdown requests cleanly.
        let mut wfp = loop {
            match WfpController::open() {
                Ok(ctrl) => break ctrl,
                Err(e) => {
                    warn!("Could not open WFP engine yet ({e}); retrying in 2s");
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                return;
                            }
                        }
                    }
                    if *shutdown_rx.borrow() {
                        return;
                    }
                }
            }
        };

        let _ip_change_sub = IpChangeSubscription::register(engine.dns_refresh_notify.clone());

        let service_exe = std::env::current_exe().ok();
        let hash_pids: HashPidMap = std::sync::Arc::new(std::sync::RwLock::new(HashMap::new()));
        let _etw_dns_watcher = match DnsEtwWatcher::start(engine.clone(), hash_pids.clone()) {
            Ok(w) => Some(w),
            Err(e) => {
                warn!("Could not start Windows DNS-Client ETW watcher ({e}); hash-rule domain learning disabled");
                None
            }
        };
        let mut st = LoopState {
            groups: HashMap::new(),
            learned_paths: HashSet::new(),
            ncsi_filter_ids: Vec::new(),
            ncsi_ips: None,
            locks: ImageLockTable::default(),
            locked_pids: HashSet::new(),
            hash_pids,
            last_event_poll: Utc::now(),
        };

        let mut was_enforcing = false;
        let mut last_baseline = None;
        let mut last_config_version: Option<u64> = None;
        let mut last_dns_version: u64 = 0;
        let mut dns_redirected = false;
        let mut logged_dns_wait = false;
        // Adapter DNS redirection shells out to PowerShell (slow, no timeout), so it runs
        // as a background task polled each tick instead of blocking this loop.
        let mut dns_task: Option<tokio::task::JoinHandle<Result<Vec<SocketAddr>, String>>> =
            None;
        let mut last_dns_attempt: Option<Instant> = None;
        let mut last_ncsi_prewarm: Option<Instant> = None;
        let mut last_good_upstreams: Vec<SocketAddr> = Vec::new();

        let notify = engine.reconcile_notify.clone();
        let dns_refresh = engine.dns_refresh_notify.clone();
        let mut ticker = tokio::time::interval(Duration::from_millis(300));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            let mut woke_by_notify = false;
            let mut woke_by_net_change = false;
            tokio::select! {
                _ = ticker.tick() => {}
                _ = notify.notified() => {
                    woke_by_notify = true;
                }
                _ = dns_refresh.notified() => {
                    woke_by_net_change = true;
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
            if *shutdown_rx.borrow() {
                break;
            }

            let (enforcing, baseline, config_version, dns_version) = {
                let now = Utc::now();
                let mut guard = engine.state.lock_or_recover();
                guard.dns_cache.prune_expired();
                let mut combined_ver = guard.config_version;
                let dns_ver = guard.dns_cache.version();
                drop(guard);
                for (_, eng) in hub.all_tenants() {
                    let mut g = eng.state.lock_or_recover();
                    g.dns_cache.prune_expired();
                    combined_ver = combined_ver.wrapping_add(g.config_version);
                }
                (
                    hub.any_enforcing(now),
                    hub.effective_baseline(),
                    combined_ver,
                    dns_ver,
                )
            };

            // Do not install default-deny until the local DNS proxy is listening: with it
            // down (e.g. port 53 already taken) every DNS lookup would fail while Curb
            // claims to be protecting. Mirrors the Linux behaviour.
            if enforcing && !was_enforcing && !engine.is_dns_v4_ready() {
                if !logged_dns_wait {
                    warn!("Waiting for local DNS proxy on 127.0.0.1:53 before enabling WFP enforcement");
                    logged_dns_wait = true;
                }
                continue;
            }
            logged_dns_wait = false;

            // Handle transitions between Enforcing and Paused/Disabled (or baseline changes).
            if enforcing && (!was_enforcing || last_baseline.as_ref() != Some(&baseline)) {
                let svc = service_exe.clone();
                let res = tokio::task::block_in_place(|| {
                    wfp.install_default_deny_and_baseline(&baseline, svc.as_deref())
                });
                if let Err(e) = res {
                    warn!("Failed to apply WFP default-deny baseline: {e}");
                    if !was_enforcing {
                        continue;
                    }
                } else {
                    if !was_enforcing {
                        last_config_version = None;
                        st.last_event_poll = Utc::now();
                    }
                    st.ncsi_ips = None; // force NCSI permit refresh
                    was_enforcing = true;
                    engine.set_wfp_loop_active(true);
                    last_baseline = Some(baseline.clone());
                }
            } else if !enforcing && was_enforcing {
                engine.set_wfp_loop_active(false);
                // An in-flight redirect must finish before we restore, or it could
                // re-point adapters at 127.0.0.1 after the restore.
                if let Some(h) = dns_task.take() {
                    let _ = h.await;
                }
                let dns_restored = tokio::task::block_in_place(|| {
                    // Remove persistent default-deny BLOCK filters FIRST so active TCP/UDP
                    // connections are never hit by an ALE reauthorization wave against
                    // default-deny when dynamic PERMIT filters are torn down.
                    wfp.clear_persistent_filters();
                    release_everything(&hub, &mut wfp, &mut st);
                    match restore_original_adapter_dns(&data_dir) {
                        Ok(()) => true,
                        Err(e) => {
                            warn!("Failed to restore adapter DNS: {e}");
                            false
                        }
                    }
                });
                if dns_restored {
                    engine.set_upstream_dns(Vec::new());
                    dns_redirected = false;
                }
                last_dns_attempt = None;
                last_ncsi_prewarm = None;
                last_config_version = None;
                was_enforcing = false;
                continue;
            }

            if !enforcing {
                if curb_core::store::dns_backup_path(&data_dir).exists() {
                    let dir = data_dir.clone();
                    let _ = tokio::task::spawn_blocking(move || restore_original_adapter_dns(&dir))
                        .await;
                }
                continue;
            }

            let config_changed = last_config_version != Some(config_version);

            // Fast path: when woken up by a new DNS resolution while rules are unchanged,
            // immediately update DNS-scoped WFP permit filters (e.g. steamwebhelper.exe &
            // NCSI) and signal the DNS proxy BEFORE returning the DNS reply to the app.
            // This avoids the race where Chromium receives an IP and connects before WFP
            // permits it (causing immediate WSAEACCES page load failures).
            if woke_by_notify && !config_changed && dns_version != last_dns_version {
                tokio::task::block_in_place(|| {
                    sync_dns_scoped_filters(&engine, &wfp, &mut st);
                });
                last_dns_version = dns_version;
                engine.mark_wfp_dns_applied(dns_version);
                continue;
            }

            // Point active interfaces at Curb's DNS proxy once it is listening, reacting
            // immediately on network/VPN/sleep events (debounced) and periodically as a
            // safety net.
            let due = match last_dns_attempt {
                None => true,
                Some(t) if woke_by_net_change => t.elapsed() >= DNS_EVENT_DEBOUNCE,
                Some(t) if !dns_redirected => t.elapsed() >= DNS_REDIRECT_RETRY,
                Some(t) => t.elapsed() >= DNS_REDIRECT_REFRESH,
            };
            if dns_task.as_ref().is_some_and(|h| h.is_finished()) {
                let res = match dns_task.take() {
                    Some(h) => h.await.unwrap_or_else(|e| Err(e.to_string())),
                    None => Err(String::new()),
                };
                match res {
                    Ok(upstreams) => {
                        if !upstreams.is_empty() {
                            last_good_upstreams = upstreams.clone();
                            engine.set_upstream_dns(upstreams);
                        } else if !last_good_upstreams.is_empty() {
                            engine.set_upstream_dns(last_good_upstreams.clone());
                        }
                        if !dns_redirected {
                            dns_redirected = true;
                        }
                    }
                    Err(e) => warn!("Failed to point adapter DNS to 127.0.0.1: {e}"),
                }
            }
            if due && dns_task.is_none() && engine.is_dns_v4_ready() {
                last_dns_attempt = Some(Instant::now());
                let include_v6 = engine.is_dns_v6_ready();
                let dir = data_dir.clone();
                dns_task = Some(tokio::task::spawn_blocking(move || {
                    enable_local_dns_redirect(&dir, include_v6)
                }));
            }

            // Keep Microsoft NCSI probe IPs warm before their 600s cache TTL floor expires
            // (and immediately after network/sleep events) so Windows never flags "No Internet".
            let ncsi_refresh_due = dns_redirected
                && baseline.ncsi
                && (woke_by_net_change
                    || last_ncsi_prewarm.is_none_or(|t| t.elapsed() >= NCSI_PREWARM_REFRESH));
            if ncsi_refresh_due {
                last_ncsi_prewarm = Some(Instant::now());
                let eng = engine.clone();
                tokio::spawn(async move {
                    crate::dns_proxy::prewarm_ncsi_dns(&eng, fallback_upstream).await;
                });
            }

            last_config_version = Some(config_version);

            tokio::task::block_in_place(|| {
                reconcile(&hub, &wfp, &mut st, config_changed);
            });
            last_dns_version = dns_version;
            engine.mark_wfp_dns_applied(dns_version);
        }

        // Clean teardown when CurbService stops or shuts down so the machine is never left
        // stranded with 127.0.0.1 adapter DNS or persistent default-deny filters while the
        // service is stopped.
        engine.set_wfp_loop_active(false);
        if let Some(h) = dns_task.take() {
            let _ = h.await;
        }
        if was_enforcing {
            info!("CurbService stopping — restoring adapter DNS and clearing WFP filters");
            tokio::task::block_in_place(|| {
                wfp.clear_persistent_filters();
                release_everything(&hub, &mut wfp, &mut st);
                if let Err(e) = restore_original_adapter_dns(&data_dir) {
                    warn!("Failed to restore adapter DNS on service stop: {e}");
                }
            });
        }
    }

    /// Fast-path WFP update for DNS-scoped app groups (e.g. `steamwebhelper.exe`) and
    /// Windows NCSI probes when a new DNS answer arrives, skipping process enumeration.
    fn sync_dns_scoped_filters(engine: &ServiceEngine, wfp: &WfpController, st: &mut LoopState) {
        let (updates, ncsi_enabled, ncsi_ips) = {
            let guard = engine.state.lock_or_recover();
            let mut updates = Vec::new();
            for (key, g) in &st.groups {
                if g.network.dns_whitelist.is_some() {
                    let new_ips = guard.allowed_ips_for_network(&g.network);
                    if g.ips != new_ips {
                        updates.push((key.clone(), new_ips));
                    }
                }
            }
            (
                updates,
                guard.config.baseline.ncsi,
                guard.ncsi_allowed_ips(),
            )
        };

        for (key, new_ips) in updates {
            if let Some(g) = st.groups.get_mut(&key) {
                match wfp.replace_app_dynamic(
                    &g.filter_ids,
                    Path::new(&g.exe_path),
                    &g.network,
                    new_ips.as_deref(),
                    None,
                ) {
                    Ok(ids) => {
                        g.ips = new_ips;
                        g.filter_ids = ids;
                    }
                    Err(e) => warn!("Failed fast-path WFP DNS update for {}: {e}", g.exe_path),
                }
            }
        }

        update_ncsi_filters(wfp, st, ncsi_enabled, ncsi_ips);
    }

    /// Updates dynamic WFP permit filters for Windows NCSI (`svchost.exe` / `NlaSvc`)
    /// on TCP 80 and TCP 443 to resolved Microsoft connectivity-check IPs.
    /// While `ncsi_enabled` is true, keeps existing NCSI permit filters pinned if the
    /// cache momentarily empties between refreshes rather than tearing them down.
    fn update_ncsi_filters(
        wfp: &WfpController,
        st: &mut LoopState,
        ncsi_enabled: bool,
        ncsi_ips: Vec<IpAddr>,
    ) {
        let should_update = if !ncsi_enabled {
            !st.ncsi_filter_ids.is_empty() || st.ncsi_ips.as_ref().is_some_and(|v| !v.is_empty())
        } else {
            !ncsi_ips.is_empty() && st.ncsi_ips.as_ref() != Some(&ncsi_ips)
        };
        if !should_update {
            return;
        }

        let svchost = system32_path("svchost.exe");
        let res = if !ncsi_enabled {
            if wfp.remove_dynamic_filters(&st.ncsi_filter_ids) {
                Ok(Vec::new())
            } else {
                // Keep tracking the ids so the next tick retries the removal.
                Ok(st.ncsi_filter_ids.clone())
            }
        } else {
            wfp.replace_app_dynamic_ports(
                &st.ncsi_filter_ids,
                &svchost,
                &NetworkPolicy {
                    allow_tcp: true,
                    allow_udp: false,
                    dns_whitelist: None,
                },
                Some(&ncsi_ips),
                &[80, 443],
            )
        };
        match res {
            Ok(ids) => {
                st.ncsi_filter_ids = ids;
                st.ncsi_ips = Some(if ncsi_enabled { ncsi_ips } else { Vec::new() });
            }
            Err(e) => warn!("Failed to apply NCSI connectivity-check WFP filters: {e}"),
        }
    }

    /// Desired-state reconciliation: evaluates live processes per OS user, computes one
    /// SID-scoped WFP filter set per allowed `(user_sid, executable)`, and atomically applies
    /// only the differences.
    fn reconcile(
        hub: &crate::multi_user::MultiUserHub,
        wfp: &WfpController,
        st: &mut LoopState,
        config_changed: bool,
    ) {
        let live_all = snapshot_live_processes();
        let tenants = hub.all_tenants();
        let scopes: Vec<(Option<curb_core::user::OsUserKey>, ServiceEngine)> = if tenants.is_empty()
        {
            vec![(None, hub.fallback_engine().clone())]
        } else {
            tenants
                .into_iter()
                .map(|(k, e)| (Some(k), e))
                .collect()
        };

        let mut desired: HashMap<String, DesiredGroup> = HashMap::new();
        let mut tracked_pids: HashSet<u32> = HashSet::new();
        let mut tracked_paths: HashMap<u32, String> = HashMap::new();
        let mut active_hash_pids: HashMap<u32, Uuid> = HashMap::new();
        let mut active_learned: HashSet<String> = HashSet::new();

        for (owner_key, engine) in &scopes {
            let user_sid = owner_key
                .as_ref()
                .and_then(|k| k.windows_sid_str().map(ToString::to_string));

            let live: Vec<(u32, u32, String)> = match owner_key {
                Some(target) => live_all
                    .iter()
                    .filter(|(pid, _, _)| curb_games::process::pid_owner_user(*pid).as_ref() == Some(target))
                    .cloned()
                    .collect(),
                None => live_all.clone(),
            };

            let prev_tracked = {
                let mut guard = engine.state.lock_or_recover();
                std::mem::take(&mut guard.tracked_processes)
            };

            let mut pending: Vec<(u32, u32, String)> = Vec::new();
            {
                let mut guard = engine.state.lock_or_recover();
                for (pid, ppid, path) in &live {
                    if !config_changed {
                        if let Some(t) = prev_tracked.get(pid) {
                            if t.identity.path.eq_ignore_ascii_case(path) {
                                guard.tracked_processes.insert(*pid, t.clone());
                                continue;
                            }
                        }
                    }
                    pending.push((*pid, *ppid, path.clone()));
                }
            }

            let mut rules_updated = false;
            for _pass in 0..3 {
                let mut progressed = false;
                let mut remaining = Vec::new();
                for (pid, ppid, path) in pending {
                    let locked_now = if !st.locked_pids.contains(&pid) {
                        st.locks.lock_for_pid(pid, Path::new(&path))
                    } else {
                        false
                    };
                    let Ok(identity) = WindowsBinaryVerifier.inspect_binary(Path::new(&path)) else {
                        if locked_now {
                            st.locks.release_pid(pid);
                        }
                        continue;
                    };
                    let mut guard = engine.state.lock_or_recover();
                    for rule in &mut guard.config.rules {
                        if rule.enabled
                            && rule.matcher.matches(&identity)
                            && rule
                                .exe_path
                                .as_deref()
                                .is_none_or(|p| !p.eq_ignore_ascii_case(&identity.path))
                        {
                            rule.exe_path = Some(identity.path.clone());
                            rules_updated = true;
                        }
                    }
                    match guard.evaluate_process_detailed(Some(ppid), &identity) {
                        Some(m) => {
                            if !prev_tracked.contains_key(&pid) {
                                info!(
                                    "Allowed PID {pid} ({}) via rule '{}'{}",
                                    identity.filename,
                                    m.rule_label,
                                    if m.updated_hash_fallback {
                                        " [updated hash fallback]"
                                    } else {
                                        ""
                                    }
                                );
                            }
                            if locked_now {
                                st.locked_pids.insert(pid);
                            }
                            if is_admin_protected_path(&identity.path) && !m.updated_hash_fallback {
                                st.learned_paths.insert(identity.path.clone());
                            }
                            guard.tracked_processes.insert(
                                pid,
                                TrackedProcess {
                                    pid,
                                    identity,
                                    rule_id: m.rule_id,
                                    rule_label: m.rule_label,
                                    network: m.network,
                                    allow_subprocesses: m.subprocesses,
                                    is_hash_exact: m.is_hash_exact,
                                    updated_hash_fallback: m.updated_hash_fallback,
                                    dynamic_filter_ids: Vec::new(),
                                },
                            );
                            progressed = true;
                        }
                        None => {
                            if locked_now {
                                st.locks.release_pid(pid);
                            }
                            remaining.push((pid, ppid, path));
                        }
                    }
                }
                pending = remaining;
                if !progressed || pending.is_empty() {
                    break;
                }
            }

            if rules_updated {
                let cfg = engine.state.lock_or_recover().config.clone();
                engine.db_writer.save_config_async(cfg);
            }

            let candidate_paths = {
                let guard = engine.state.lock_or_recover();
                let mut paths = Vec::new();
                for p in guard.candidate_rule_paths() {
                    if is_admin_protected_path(&p)
                        && !paths.iter().any(|x: &String| x.eq_ignore_ascii_case(&p))
                    {
                        paths.push(p);
                    }
                }
                for p in &st.learned_paths {
                    if is_admin_protected_path(p)
                        && !paths.iter().any(|x| x.eq_ignore_ascii_case(p))
                    {
                        paths.push(p.clone());
                    }
                }
                paths
            };

            let mut verified_proactive: Vec<(BinaryIdentity, NetworkPolicy)> = Vec::new();
            for path in candidate_paths {
                let Ok(identity) = WindowsBinaryVerifier.inspect_binary(Path::new(&path)) else {
                    continue;
                };
                let verdict = {
                    let guard = engine.state.lock_or_recover();
                    guard.evaluate_process_detailed(None, &identity)
                };
                if let Some(m) = verdict {
                    if !m.updated_hash_fallback {
                        active_learned.insert(identity.path.clone());
                        verified_proactive.push((identity, m.network));
                    }
                }
            }

            let guard = engine.state.lock_or_recover();
            let mut pids: Vec<&u32> = guard.tracked_processes.keys().collect();
            pids.sort();
            let sid_prefix = user_sid.as_deref().unwrap_or("*");
            for pid in pids {
                let t = &guard.tracked_processes[pid];
                tracked_pids.insert(*pid);
                tracked_paths.insert(*pid, t.identity.path.clone());
                if t.is_hash_exact {
                    if let Some(rid) = t.rule_id {
                        active_hash_pids.insert(*pid, rid);
                    }
                }
                let updated_hash_rule = if t.updated_hash_fallback {
                    t.rule_id.map(|rid| (rid, t.identity.sha256.clone()))
                } else {
                    None
                };
                let key = format!("{sid_prefix}|{}", t.identity.path.to_ascii_lowercase());
                desired.entry(key).or_insert_with(|| DesiredGroup {
                    exe_path: t.identity.path.clone(),
                    user_sid: user_sid.clone(),
                    network: t.network.clone(),
                    ips: guard.allowed_ips_for_network(&t.network),
                    updated_hash_rule,
                });
            }
            for (identity, network) in verified_proactive {
                let key = format!("{sid_prefix}|{}", identity.path.to_ascii_lowercase());
                desired.entry(key).or_insert_with(|| DesiredGroup {
                    exe_path: identity.path,
                    user_sid: user_sid.clone(),
                    ips: guard.allowed_ips_for_network(&network),
                    network,
                    updated_hash_rule: None,
                });
            }
        }

        st.learned_paths = active_learned;
        let engine = hub.fallback_engine();
        let (ncsi_enabled, ncsi_ips) = {
            let b = hub.effective_baseline();
            let ips = engine.state.lock_or_recover().ncsi_allowed_ips();
            (b.ncsi, ips)
        };
        if let Ok(mut map) = st.hash_pids.write() {
            *map = active_hash_pids;
        }

        // Ensure every tracked running PID holds an NTFS image lock, and release exited PIDs.
        for pid in &tracked_pids {
            if !st.locked_pids.contains(pid) {
                if let Some(p) = tracked_paths.get(pid) {
                    if st.locks.lock_for_pid(*pid, Path::new(p)) {
                        st.locked_pids.insert(*pid);
                    }
                }
            }
        }
        let stale_locks: Vec<u32> = st
            .locked_pids
            .iter()
            .filter(|p| !tracked_pids.contains(p))
            .copied()
            .collect();
        for pid in stale_locks {
            st.locks.release_pid(pid);
            st.locked_pids.remove(&pid);
        }

        // Remove groups that are no longer desired.
        let obsolete: Vec<String> = st
            .groups
            .keys()
            .filter(|k| !desired.contains_key(*k))
            .cloned()
            .collect();
        for key in obsolete {
            // Only forget the group once its filters are really gone; otherwise keep it so
            // the next tick retries instead of leaving a stale PERMIT behind.
            let removed = st
                .groups
                .get(&key)
                .map(|g| wfp.remove_dynamic_filters(&g.filter_ids))
                .unwrap_or(true);
            if removed {
                st.groups.remove(&key);
            } else {
                warn!("Failed to remove dynamic WFP filters for {key}; will retry");
            }
        }

        // Add or atomically update groups whose policy or resolved IPs changed.
        for (key, d) in desired {
            let unchanged = st.groups.get(&key).is_some_and(|g| {
                g.user_sid == d.user_sid
                    && g.network == d.network
                    && g.ips == d.ips
                    && g.updated_hash_rule == d.updated_hash_rule
            });
            if unchanged {
                continue;
            }
            let old_ids = st
                .groups
                .get(&key)
                .map(|g| g.filter_ids.clone())
                .unwrap_or_default();
            match wfp.replace_app_dynamic_for_user(
                &old_ids,
                Path::new(&d.exe_path),
                &d.network,
                d.ips.as_deref(),
                None,
                d.user_sid.as_deref(),
            ) {
                Ok(ids) => {
                    st.groups.insert(
                        key,
                        ExeGroup {
                            exe_path: d.exe_path,
                            user_sid: d.user_sid,
                            network: d.network,
                            ips: d.ips,
                            filter_ids: ids,
                            updated_hash_rule: d.updated_hash_rule,
                        },
                    );
                }
                Err(e) => warn!("Failed to apply dynamic WFP filters for {}: {e}", d.exe_path),
            }
        }

        // Windows NCSI: allow the Network List Service (svchost.exe) to reach the
        // resolved Microsoft connectivity-check hosts on TCP 80 & 443 so Windows does not
        // flag Wi-Fi as "No Internet" and bounce the connection.
        update_ncsi_filters(wfp, st, ncsi_enabled, ncsi_ips);

        // Poll recent WFP classify-drop events so blocked apps appear in the UI's
        // "Recently blocked" feed and Running Apps picker with their real exe path.
        let now_utc = Utc::now();
        if (now_utc - st.last_event_poll).num_milliseconds() >= 900 {
            let start_ft = datetime_to_filetime(st.last_event_poll);
            let end_ft = datetime_to_filetime(now_utc);
            st.last_event_poll = now_utc;

            let drops = wfp.poll_classify_drops(start_ft, end_ft);
            for (win32_path, remote_ip, remote_port) in drops {
                // Skip LAN multicast discovery noise (e.g. SSDP 239.255.255.250:1900, mDNS
                // 224.0.0.251:5353) from the UI feed; WFP still blocks it cleanly.
                if remote_ip.is_multicast() {
                    continue;
                }
                // Skip if the app is already in an unrestricted allowed group.
                if st
                    .groups
                    .values()
                    .any(|g| g.exe_path.eq_ignore_ascii_case(&win32_path) && g.ips.is_none())
                {
                    continue;
                }
                // If this drop belongs to an updated hash-verified rule running in
                // domain-pinned fallback mode, flag it for admin re-approval.
                if let Some((rule_id, new_sha)) = st
                    .groups
                    .values()
                    .find(|g| g.exe_path.eq_ignore_ascii_case(&win32_path))
                    .and_then(|g| g.updated_hash_rule.clone())
                {
                    for (_, eng) in &scopes {
                        let mut guard = eng.state.lock_or_recover();
                        guard.flag_reapproval_needed(rule_id, new_sha.clone());
                    }
                }
                let filename = Path::new(&win32_path)
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| win32_path.clone());
                if filename.eq_ignore_ascii_case("svchost.exe")
                    || filename.eq_ignore_ascii_case("curb-service.exe")
                {
                    continue;
                }

                let peeked = WindowsBinaryVerifier.peek_binary(Path::new(&win32_path)).ok();
                let signed = peeked
                    .as_ref()
                    .and_then(|i| i.signature.as_ref())
                    .is_some();
                let app_name = peeked
                    .as_ref()
                    .and_then(|i| i.product_name.clone())
                    .unwrap_or_else(|| {
                        filename
                            .strip_suffix(".exe")
                            .or_else(|| filename.strip_suffix(".EXE"))
                            .unwrap_or(&filename)
                            .to_string()
                    });
                let signer = peeked
                    .and_then(|i| i.signature)
                    .map(|s| s.subject_cn);

                let destination = {
                    let guard = engine.state.lock_or_recover();
                    guard
                        .dns_cache
                        .domain_for_ip(remote_ip)
                        .unwrap_or_else(|| format!("{remote_ip}:{remote_port}"))
                };
                let is_steam_community = destination
                    .to_ascii_lowercase()
                    .contains("steamcommunity.com");
                let event = BlockedEvent {
                    id: Uuid::new_v4(),
                    timestamp: now_utc,
                    app_name: if is_steam_community {
                        "Steam Community".into()
                    } else {
                        app_name
                    },
                    exe: filename,
                    path: win32_path,
                    destination,
                    signed,
                    signer,
                    is_steam_community,
                };
                for (_, eng) in &scopes {
                    let mut guard = eng.state.lock_or_recover();
                    guard.record_blocked_event(event.clone());
                }
            }
        }

        // Update active filter count for UI status reporting.
        let total: usize = st.groups.values().map(|g| g.filter_ids.len()).sum::<usize>()
            + st.ncsi_filter_ids.len();
        engine.state.lock_or_recover().active_wfp_filters = total;
        for (_, eng) in &scopes {
            eng.state.lock_or_recover().active_wfp_filters = total;
        }
        let _ = st.groups.values().map(|g| &g.exe_path).count();
    }

    fn release_everything(
        hub: &crate::multi_user::MultiUserHub,
        wfp: &mut WfpController,
        st: &mut LoopState,
    ) {
        for (_, g) in st.groups.drain() {
            wfp.remove_dynamic_filters(&g.filter_ids);
        }
        st.learned_paths.clear();
        wfp.remove_dynamic_filters(&st.ncsi_filter_ids);
        st.ncsi_filter_ids.clear();
        st.ncsi_ips = None;
        for pid in st.locked_pids.drain() {
            st.locks.release_pid(pid);
        }
        {
            let mut guard = hub.fallback_engine().state.lock_or_recover();
            guard.tracked_processes.clear();
            guard.active_wfp_filters = 0;
        }
        for (_, eng) in hub.all_tenants() {
            let mut guard = eng.state.lock_or_recover();
            guard.tracked_processes.clear();
            guard.active_wfp_filters = 0;
        }
    }

    fn system32_path(exe: &str) -> PathBuf {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        PathBuf::from(root).join("System32").join(exe)
    }

    /// Converts a `DateTime<Utc>` to a Windows `FILETIME` (100-ns intervals since 1601-01-01).
    fn datetime_to_filetime(dt: DateTime<Utc>) -> FILETIME {
        const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
        let secs = dt.timestamp().saturating_add(EPOCH_DIFF_SECS).max(0) as u64;
        let nanos = dt.timestamp_subsec_nanos() as u64;
        let ticks = secs.saturating_mul(10_000_000).saturating_add(nanos / 100);
        FILETIME {
            dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        }
    }

    fn snapshot_live_processes() -> Vec<(u32, u32, String)> {
        let mut out = Vec::new();
        unsafe {
            let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
                return out;
            };
            let mut entry = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            if Process32FirstW(snap, &mut entry).is_ok() {
                loop {
                    let pid = entry.th32ProcessID;
                    let ppid = entry.th32ParentProcessID;
                    if let Some(path) = query_path(pid) {
                        out.push((pid, ppid, path));
                    }
                    if Process32NextW(snap, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }
        out
    }

    unsafe fn query_path(pid: u32) -> Option<String> {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_FORMAT(0),
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        );
        let _ = CloseHandle(handle);
        if ok.is_ok() && len > 0 {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        } else {
            None
        }
    }

    /// Returns true if `path` resides under a standard Windows admin-writable-only
    /// directory (`Program Files`, `Program Files (x86)`, or `Windows`), where a
    /// non-admin user cannot rename-and-swap a closed executable.
    fn is_admin_protected_path(path: &str) -> bool {
        let norm = path.replace('/', "\\").to_ascii_lowercase();
        let roots = [
            std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into()),
            std::env::var("ProgramFiles(x86)")
                .unwrap_or_else(|_| r"C:\Program Files (x86)".into()),
            std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()),
        ];
        roots.iter().any(|root| {
            let mut prefix = root
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            prefix.push('\\');
            norm.starts_with(&prefix)
        })
    }

    #[cfg(test)]
    mod tests {
        use super::is_admin_protected_path;

        #[test]
        fn admin_protected_path_excludes_user_writable_and_prefix_collisions() {
            assert!(is_admin_protected_path(
                r"C:\Program Files\Mozilla Firefox\firefox.exe"
            ));
            assert!(is_admin_protected_path(
                r"C:\Program Files (x86)\Steam\steam.exe"
            ));
            assert!(is_admin_protected_path(r"C:\Windows\System32\svchost.exe"));

            assert!(!is_admin_protected_path(
                r"C:\Users\alice\AppData\Local\Programs\signal-desktop\Signal.exe"
            ));
            assert!(!is_admin_protected_path(
                r"D:\SteamLibrary\steamapps\common\DRG\game.exe"
            ));
            assert!(!is_admin_protected_path(
                r"C:\Program Files Evil\fake.exe"
            ));
        }
    }
}
