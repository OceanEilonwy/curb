use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use curb_core::auth::{hash_password, verify_password, AuthRecord, SessionManager};
use curb_core::config::Config;
use curb_core::dns::domain_matches_any;
use curb_core::ipc::{
    record_grouped_blocked_event, BlockedEvent, IpcRequest, IpcResponse, ProtectionTier,
    ServiceSnapshot, MAX_BLOCKED_HISTORY,
};
use curb_core::presets::PresetPlugin;
use curb_core::store::{load_auth, load_config, save_auth, save_config};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle;
use uuid::Uuid;

pub const LOCAL_PROXY_PORT: u16 = 48921;

static STANDARD_PROXY_CLEARED: AtomicBool = AtomicBool::new(false);

/// Returns the per-user Curb data directory (`%LOCALAPPDATA%\Curb` on Windows, XDG on Linux).
pub fn user_data_dir() -> PathBuf {
    crate::elevate::user_data_dir()
}

pub fn standard_mode_marker(dir: &Path) -> PathBuf {
    dir.join("standard_mode.flag")
}

pub fn is_standard_mode_configured() -> bool {
    standard_mode_marker(&user_data_dir()).exists()
}

pub struct LocalEngineState {
    pub data_dir: PathBuf,
    pub config: Config,
    pub auth: Option<AuthRecord>,
    pub sessions: SessionManager,
    pub blocked_events: VecDeque<BlockedEvent>,
    pub proxy_started: bool,
}

#[derive(Clone)]
pub struct LocalStandardRuntime {
    pub state: Arc<Mutex<LocalEngineState>>,
    rt_handle: Handle,
}

impl LocalStandardRuntime {
    pub fn load(rt_handle: Handle) -> Self {
        let data_dir = user_data_dir();
        let config = load_config(&data_dir).unwrap_or_default();
        let auth = load_auth(&data_dir).ok().flatten();
        Self {
            state: Arc::new(Mutex::new(LocalEngineState {
                data_dir,
                config,
                auth,
                sessions: SessionManager::default(),
                blocked_events: VecDeque::with_capacity(MAX_BLOCKED_HISTORY),
                proxy_started: false,
            })),
            rt_handle,
        }
    }

    /// Initializes Standard Mode (writes marker, sets initial password, starts local proxy + HKCU proxy).
    pub fn activate(&self, initial_password: &str) -> Result<String, String> {
        let mut guard = self.state.lock().unwrap();
        let record = hash_password(initial_password).map_err(|e| e.to_string())?;
        save_auth(&guard.data_dir, &record).map_err(|e| e.to_string())?;
        save_config(&guard.data_dir, &guard.config).map_err(|e| e.to_string())?;
        let _ = std::fs::write(standard_mode_marker(&guard.data_dir), b"standard");

        let token = guard
            .sessions
            .unlock(initial_password, &record)
            .map_err(|e| e.to_string())?;
        guard.auth = Some(record);

        let should_start = !guard.proxy_started;
        guard.proxy_started = true;
        let enforcing = guard.config.mode.is_actively_enforcing(Utc::now());
        drop(guard);

        if should_start {
            self.spawn_proxy();
        }
        STANDARD_PROXY_CLEARED.store(false, Ordering::Release);
        set_windows_user_proxy(enforcing);
        Ok(token)
    }

    /// Ensures the local proxy is running when launching in an already-configured Standard Mode.
    pub fn ensure_started(&self) {
        let (should_start, enforcing) = {
            let mut guard = self.state.lock().unwrap();
            let start = !guard.proxy_started;
            guard.proxy_started = true;
            (start, guard.config.mode.is_actively_enforcing(Utc::now()))
        };
        if should_start {
            self.spawn_proxy();
        }
        STANDARD_PROXY_CLEARED.store(false, Ordering::Release);
        set_windows_user_proxy(enforcing);
    }

    /// Disables the HKCU proxy (called when exiting the tray or upgrading to Full Protection).
    pub fn deactivate_proxy(&self) {
        set_windows_user_proxy(false);
    }

    /// Disables Standard Mode's HKCU/desktop proxy and removes `standard_mode.flag` once
    /// Full Protection (`CurbService`) is active so the two modes never conflict.
    pub fn clear_standard_mode_for_full_service(&self) {
        let marker = standard_mode_marker(&user_data_dir());
        let had_marker = marker.exists();
        if had_marker || !STANDARD_PROXY_CLEARED.swap(true, Ordering::AcqRel) {
            set_windows_user_proxy(false);
            if had_marker {
                let _ = std::fs::remove_file(marker);
            }
        }
    }

    fn spawn_proxy(&self) {
        let runtime = self.clone();
        self.rt_handle.spawn(async move {
            let addr = format!("127.0.0.1:{LOCAL_PROXY_PORT}");
            let Ok(listener) = TcpListener::bind(&addr).await else {
                return;
            };
            while let Ok((stream, _)) = listener.accept().await {
                let rt = runtime.clone();
                tokio::spawn(async move {
                    let _ = handle_proxy_conn(stream, rt).await;
                });
            }
        });
    }

    pub fn is_host_allowed(&self, host: &str) -> bool {
        let guard = self.state.lock().unwrap();
        if !guard.config.mode.is_actively_enforcing(Utc::now()) {
            return true;
        }
        let mut allowed_domains = curb_preset_steam::SteamPresetPlugin::webhelper_domains(
            &guard.config.presets.steam.to_preset_state(),
        );
        for rule in &guard.config.rules {
            if rule.enabled {
                match &rule.network.dns_whitelist {
                    Some(domains) => allowed_domains.extend(domains.iter().cloned()),
                    None => return true,
                }
            }
        }
        if guard.config.baseline.ncsi {
            allowed_domains.extend(
                curb_core::dns::NCSI_DOMAINS
                    .iter()
                    .map(|s| (*s).to_string()),
            );
        }
        domain_matches_any(host, &allowed_domains)
    }

    fn record_blocked(&self, host: String) {
        let mut guard = self.state.lock().unwrap();
        let is_steam_community = host.to_ascii_lowercase().contains("steamcommunity.com");
        record_grouped_blocked_event(
            &mut guard.blocked_events,
            BlockedEvent {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                app_name: if is_steam_community {
                    "Steam Community".into()
                } else {
                    "Browser / App".into()
                },
                exe: "proxy".into(),
                path: String::new(),
                destination: host,
                signed: false,
                signer: None,
                is_steam_community,
            },
            MAX_BLOCKED_HISTORY,
        );
    }

    pub fn snapshot(&self, configured: bool) -> ServiceSnapshot {
        let guard = self.state.lock().unwrap();
        let registry = curb_games::DetectorRegistry::default();
        let playtime_statuses = guard
            .config
            .rules
            .iter()
            .filter_map(|r| {
                let app_id = match &r.matcher {
                    curb_core::config::ExecutableMatcher::SteamGame { app_id, .. } => Some(*app_id),
                    _ => None,
                };
                let fc = app_id.and_then(|id| registry.info(id));
                if r.playtime_limit.is_none() && fc.is_none() {
                    return None;
                }
                let limit_enabled = r.playtime_limit.as_ref().is_some_and(|l| l.enabled);
                let daily_secs = r
                    .playtime_limit
                    .as_ref()
                    .map(|l| {
                        l.budget
                            .effective_policy()
                            .caps
                            .first()
                            .map(|c| (c.minutes as u64) * 60)
                            .unwrap_or(7200)
                    })
                    .unwrap_or(0);
                let awareness = if guard.config.presence_accounts.has_any_connected() {
                    fc.as_ref()
                        .map(|i| i.awareness)
                        .unwrap_or(curb_core::playtime::AwarenessLevel::ProcessOnly)
                } else {
                    curb_core::playtime::AwarenessLevel::ProcessOnly
                };
                let first_class = awareness.is_presence_aware();
                Some(curb_core::playtime::PlaytimeRuleStatus {
                    rule_id: r.id,
                    chip_state: curb_core::playtime::PlaytimeChipState::Playing,
                    limits_active: r.enabled
                        && guard.config.playtime_limits_enabled
                        && limit_enabled,
                    is_exempt_today: false,
                    daily_budget_secs: daily_secs,
                    remaining_today_secs: daily_secs,
                    used_today_secs: 0,
                    overtime_debt_secs: 0,
                    first_class,
                    awareness,
                    detector_name: if first_class {
                        fc.map(|i| i.plugin_name.to_string())
                    } else {
                        None
                    },
                    live_telemetry: None,
                    is_running: false,
                })
            })
            .collect();
        ServiceSnapshot {
            config: guard.config.clone(),
            password_configured: guard.auth.as_ref().is_some_and(|a| a.has_local_password()),
            has_any_admin: guard.auth.as_ref().is_some_and(|a| a.has_any_admin()),
            blocked_events: guard.blocked_events.iter().cloned().collect(),
            active_wfp_filters: 0,
            protection_tier: if configured {
                ProtectionTier::StandardUser
            } else {
                ProtectionTier::Unconfigured
            },
            service_version: env!("CARGO_PKG_VERSION").to_string(),
            playtime_statuses,
            remote_status: Default::default(),
            reapproval_needed_rule_ids: Vec::new(),
        }
    }

    pub fn handle_request(&self, req: IpcRequest) -> IpcResponse {
        match req {
            IpcRequest::GetSnapshot => IpcResponse::Snapshot {
                data: self.snapshot(is_standard_mode_configured()),
            },
            IpcRequest::ListRunningApps { visible_pids } => {
                let blocked_snapshot = {
                    let guard = self.state.lock().unwrap();
                    guard.blocked_events.iter().cloned().collect::<Vec<_>>()
                };
                let adaptors = crate::elevate::service_adaptors();
                let apps = adaptors
                    .processes
                    .collect_running_apps(&blocked_snapshot, visible_pids.as_deref());
                IpcResponse::RunningApps { apps }
            }
            IpcRequest::ListSteamGames => {
                let adaptors = crate::elevate::service_adaptors();
                let games = curb_preset_steam::SteamPresetPlugin
                    .discover_items(adaptors.preset_host.as_ref())
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(curb_preset_steam::SteamPresetPlugin::to_discovered_steam_game)
                    .collect();
                IpcResponse::SteamGames { games }
            }
            IpcRequest::ListPresets => {
                let mut reg = curb_core::presets::PresetRegistry::new();
                reg.register(Arc::new(curb_preset_steam::SteamPresetPlugin));
                IpcResponse::Presets {
                    presets: reg.descriptors(),
                }
            }
            IpcRequest::DiscoverPresetItems { preset_id } => {
                let adaptors = crate::elevate::service_adaptors();
                let mut reg = curb_core::presets::PresetRegistry::new();
                reg.register(Arc::new(curb_preset_steam::SteamPresetPlugin));
                let items = reg
                    .get(&preset_id)
                    .and_then(|p| p.discover_items(adaptors.preset_host.as_ref()).ok())
                    .unwrap_or_default();
                IpcResponse::PresetItems { items }
            }
            IpcRequest::UpdatePreset {
                token,
                preset_id,
                state,
            } => self.mutate(&token, |cfg| {
                cfg.presets.set_state(&preset_id, state);
            }),
            IpcRequest::InspectExecutable { path } => {
                let adaptors = crate::elevate::service_adaptors();
                match adaptors.verifier.inspect_binary(Path::new(&path)) {
                    Ok(identity) => IpcResponse::Inspected { identity },
                    Err(e) => IpcResponse::Error {
                        message: format!("Could not inspect file: {e}"),
                    },
                }
            }
            IpcRequest::Unlock { password } => {
                let mut guard = self.state.lock().unwrap();
                let Some(record) = guard.auth.clone() else {
                    return match hash_password(&password) {
                        Ok(new_record) => {
                            let _ = save_auth(&guard.data_dir, &new_record);
                            let token = guard.sessions.unlock(&password, &new_record).unwrap();
                            guard.auth = Some(new_record);
                            IpcResponse::Unlocked { token }
                        }
                        Err(e) => IpcResponse::Error {
                            message: e.to_string(),
                        },
                    };
                };
                match guard.sessions.unlock(&password, &record) {
                    Ok(token) => IpcResponse::Unlocked { token },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::Lock { token } => {
                self.state.lock().unwrap().sessions.lock(&token);
                IpcResponse::Ok
            }
            IpcRequest::SetMode { token, mode } => {
                let resp = self.mutate(&token, |cfg| cfg.mode = mode);
                if matches!(resp, IpcResponse::Snapshot { .. }) {
                    let enforcing = self
                        .state
                        .lock()
                        .unwrap()
                        .config
                        .mode
                        .is_actively_enforcing(Utc::now());
                    set_windows_user_proxy(enforcing);
                }
                resp
            }
            IpcRequest::UpdateSteamPreset { token, steam } => {
                self.mutate(&token, |cfg| cfg.presets.steam = steam)
            }
            IpcRequest::UpdateBaseline { token, baseline } => {
                self.mutate(&token, |cfg| cfg.baseline = baseline)
            }
            IpcRequest::UpsertRule { token, rule } => self.mutate(&token, |cfg| {
                if let Some(existing) = cfg.rules.iter_mut().find(|r| r.id == rule.id) {
                    *existing = rule;
                } else {
                    cfg.rules.insert(0, rule);
                }
            }),
            IpcRequest::AddLocalRule { mut rule } => {
                rule.enabled = false;
                let mut guard = self.state.lock().unwrap();
                if guard.config.rules.iter().any(|r| r.id == rule.id) {
                    return IpcResponse::Error {
                        message: "Cannot modify an existing rule without unlocking.".into(),
                    };
                }
                guard.config.rules.insert(0, rule);
                if let Err(e) = save_config(&guard.data_dir, &guard.config) {
                    return IpcResponse::Error {
                        message: format!("Failed to save config: {e}"),
                    };
                }
                drop(guard);
                IpcResponse::Snapshot {
                    data: self.snapshot(is_standard_mode_configured()),
                }
            }
            IpcRequest::DeleteRule { token, id } => {
                self.mutate(&token, |cfg| cfg.rules.retain(|r| r.id != id))
            }
            IpcRequest::ReapproveRule { token, .. } => self.mutate(&token, |_| {}),
            IpcRequest::SetPlaytimeLimitsEnabled { token, enabled } => {
                self.mutate(&token, |cfg| cfg.playtime_limits_enabled = enabled)
            }
            IpcRequest::SetPresenceAccounts { token, accounts } => {
                self.mutate(&token, |cfg| cfg.presence_accounts = accounts)
            }
            IpcRequest::ResetPlaytimeLimit { token, .. }
            | IpcRequest::ResetAllPlaytimeLimits { token } => self.mutate(&token, |_| {}),
            IpcRequest::ChangePassword {
                token,
                current_password,
                new_password,
            } => {
                let mut guard = self.state.lock().unwrap();
                if !guard.sessions.validate_and_refresh(&token) {
                    return IpcResponse::Error {
                        message: "Admin session expired. Please unlock again.".into(),
                    };
                }
                if let Some(record) = &guard.auth {
                    if !verify_password(&current_password, record) {
                        return IpcResponse::Error {
                            message: "Current password is incorrect.".into(),
                        };
                    }
                }
                match hash_password(&new_password) {
                    Ok(new_record) => {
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
            IpcRequest::RemoveLocalPassword { .. } => IpcResponse::Error {
                message: "Removing the local password requires at least one remote friend admin (Full Protection)."
                    .into(),
            },
            IpcRequest::UnlockAsPeer { .. }
            | IpcRequest::RenameDevice { .. }
            | IpcRequest::CreateInvite { .. }
            | IpcRequest::RedeemInvite { .. }
            | IpcRequest::RemoveAdmin { .. }
            | IpcRequest::SetRelayConfig { .. }
            | IpcRequest::RetryRelayConnection
            | IpcRequest::RelayForward { .. }
            | IpcRequest::RelayFetchInvite { .. }
            | IpcRequest::RelayClaimInvite { .. }
            | IpcRequest::RelayCheckPresence { .. } => IpcResponse::Error {
                message: "Remote admin & sync hosting requires Full Protection (Curb service)."
                    .into(),
            },
            IpcRequest::CheckForUpdate | IpcRequest::ApplyUpdate => IpcResponse::Error {
                message: "Updates in Standard Mode are handled directly by the Curb app.".into(),
            },
        }
    }

    fn mutate<F: FnOnce(&mut Config)>(&self, token: &str, f: F) -> IpcResponse {
        let mut guard = self.state.lock().unwrap();
        if !guard.sessions.validate_and_refresh(token) {
            return IpcResponse::Error {
                message: "Admin session locked or expired. Please unlock again.".into(),
            };
        }
        f(&mut guard.config);
        if let Err(e) = save_config(&guard.data_dir, &guard.config) {
            return IpcResponse::Error {
                message: format!("Failed to save config: {e}"),
            };
        }
        drop(guard);
        IpcResponse::Snapshot {
            data: self.snapshot(true),
        }
    }
}

async fn handle_proxy_conn(
    mut client: TcpStream,
    runtime: LocalStandardRuntime,
) -> std::io::Result<()> {
    let (request_line, headers) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut reader = BufReader::new(&mut client);
        let mut req_line = String::new();
        if reader.read_line(&mut req_line).await? == 0 {
            return Ok::<_, std::io::Error>((String::new(), Vec::new()));
        }

        let mut hdrs = Vec::new();
        while hdrs.len() < 64 {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            hdrs.push(line);
        }
        Ok((req_line, hdrs))
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "proxy header read timeout"))??;

    if request_line.is_empty() {
        return Ok(());
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();

    let (raw_host, port) = if method.eq_ignore_ascii_case("CONNECT") {
        let (h, p) = target.rsplit_once(':').unwrap_or((target, "443"));
        (h, p.parse::<u16>().unwrap_or(443))
    } else {
        let stripped = target
            .strip_prefix("http://")
            .or_else(|| target.strip_prefix("https://"))
            .unwrap_or(target);
        let authority = stripped.split('/').next().unwrap_or(stripped);
        let (h, p) = authority.rsplit_once(':').unwrap_or((authority, "80"));
        (h, p.parse::<u16>().unwrap_or(80))
    };
    let host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();

    if !runtime.is_host_allowed(&host) {
        runtime.record_blocked(host);
        let _ = client
            .write_all(
                b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nBlocked by Curb (Standard Mode)\r\n",
            )
            .await;
        return Ok(());
    }

    let mut upstream = TcpStream::connect((host.as_str(), port)).await?;
    if method.eq_ignore_ascii_case("CONNECT") {
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
    } else {
        upstream.write_all(request_line.as_bytes()).await?;
        for h in headers {
            upstream.write_all(h.as_bytes()).await?;
        }
        upstream.write_all(b"\r\n").await?;
    }

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

/// Configures per-user desktop proxy settings via the active `DesktopIntegration` adaptor.
fn set_windows_user_proxy(enable: bool) {
    crate::elevate::set_user_proxy(enable, LOCAL_PROXY_PORT);
}

#[cfg(test)]
mod tests {
    use super::*;
    use curb_core::config::{ExecutableMatcher, NetworkPolicy, Rule, SubprocessPolicy};

    #[test]
    fn local_standard_runtime_add_local_rule_forces_disabled_persists_and_rejects_overwrite() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = std::env::temp_dir().join(format!("curb-local-mode-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let runtime = LocalStandardRuntime {
            state: Arc::new(Mutex::new(LocalEngineState {
                data_dir: dir.clone(),
                config: Config::default(),
                auth: None,
                sessions: SessionManager::default(),
                blocked_events: VecDeque::with_capacity(MAX_BLOCKED_HISTORY),
                proxy_started: false,
            })),
            rt_handle: rt.handle().clone(),
        };

        let rule_id = Uuid::new_v4();
        let make_rule = |enabled: bool| Rule {
            id: rule_id,
            name: "Spotify".into(),
            enabled,
            matcher: ExecutableMatcher::Hash {
                sha256: "123456".into(),
                filename_hint: "spotify".into(),
            },
            network: NetworkPolicy::default(),
            subprocesses: SubprocessPolicy::SameSignerOrDir,
            exe_hint: "spotify".into(),
            exe_path: Some("/usr/bin/spotify".into()),
            playtime_limit: None,
            created_at: Utc::now(),
        };

        // Even when passed enabled=true, AddLocalRule forces enabled=false without requiring unlock.
        match runtime.handle_request(IpcRequest::AddLocalRule {
            rule: make_rule(true),
        }) {
            IpcResponse::Snapshot { data } => {
                assert_eq!(data.config.rules.len(), 1);
                assert_eq!(data.config.rules[0].id, rule_id);
                assert!(!data.config.rules[0].enabled);
            }
            other => panic!("expected Snapshot, got {other:?}"),
        }

        // Persisted to disk with enabled=false.
        let on_disk = load_config(&dir).unwrap();
        assert_eq!(on_disk.rules.len(), 1);
        assert!(!on_disk.rules[0].enabled);

        // Overwriting an existing rule ID without unlocking is rejected.
        assert!(matches!(
            runtime.handle_request(IpcRequest::AddLocalRule {
                rule: make_rule(true),
            }),
            IpcResponse::Error { .. }
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
