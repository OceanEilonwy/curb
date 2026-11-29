use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrono::Local;
use curb_core::config::ExecutableMatcher;
use curb_core::playtime::{AwarenessLevel, PlaytimeChipState, PlaytimeRuleStatus};
use curb_core::user::OsUserKey;
use curb_games::process::{find_matching_pids_for_user, steam_root_for_user};
use curb_games::{DetectorRegistry, GameState, PresenceConfig, PresencePoller};
use tracing::info;
use uuid::Uuid;

use crate::engine::{LockExt, ServiceEngine};
use crate::multi_user::MultiUserHub;

/// Maps `(awareness, state)` to `(protected, confident)` for playtime cutoff decisions.
///
/// - `MatchAware`: `Match` -> `(true, true)`, `Lobby | Menu` -> `(false, true)`, `Unknown` -> `(false, false)`
/// - `LobbyAware`: `Match | Lobby` -> `(true, true)`, `Menu` -> `(false, true)`, `Unknown` -> `(false, false)`
/// - `ProcessOnly`: `_` -> `(false, false)`
pub fn evaluate_awareness(awareness: AwarenessLevel, state: GameState) -> (bool, bool) {
    match (awareness, state) {
        (AwarenessLevel::MatchAware, GameState::Match) => (true, true),
        (AwarenessLevel::MatchAware, GameState::Lobby | GameState::Menu) => (false, true),
        (AwarenessLevel::MatchAware, GameState::Unknown) => (false, false),
        (AwarenessLevel::LobbyAware, GameState::Match | GameState::Lobby) => (true, true),
        (AwarenessLevel::LobbyAware, GameState::Menu) => (false, true),
        (AwarenessLevel::LobbyAware, GameState::Unknown) => (false, false),
        (AwarenessLevel::ProcessOnly, _) => (false, false),
    }
}

struct TenantPlaytimeState {
    registry: DetectorRegistry,
    poller: PresencePoller,
    running_rules: HashSet<Uuid>,
    last_persist: Instant,
    last_xbox_refresh_attempt: Option<Instant>,
}

impl Default for TenantPlaytimeState {
    fn default() -> Self {
        Self {
            registry: DetectorRegistry::default(),
            poller: PresencePoller::new(),
            running_rules: HashSet::new(),
            last_persist: Instant::now(),
            last_xbox_refresh_attempt: None,
        }
    }
}

/// Background 2-second loop that tracks active game playtime per OS user, queries each
/// user's own Steam / Discord / Xbox Live presence for match-aware games, persists each
/// user's usage ledger to SQLite, and notifies firewall reconciliation whenever a game enters or
/// exits `Overtime` (internet cut).
pub async fn run_playtime_loop(
    hub: MultiUserHub,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut tenant_states: HashMap<String, TenantPlaytimeState> = HashMap::new();
    let mut last_tick = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_secs(2));

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    let tenants = hub.all_tenants();
                    if tenants.is_empty() {
                        let eng = hub.fallback_engine();
                        let ledger = eng.state.lock_or_recover().usage_ledger.clone();
                        let _ = eng.db_writer.save_usage_sync(ledger);
                    } else {
                        for (_, eng) in tenants {
                            let ledger = eng.state.lock_or_recover().usage_ledger.clone();
                            let _ = eng.db_writer.save_usage_sync(ledger);
                        }
                    }
                    break;
                }
            }
            _ = tick.tick() => {}
        }

        let now_instant = Instant::now();
        let delta_secs = now_instant.duration_since(last_tick).as_secs().clamp(1, 10);
        last_tick = now_instant;
        let now_local = Local::now();

        let tenants = hub.all_tenants();
        let scopes: Vec<(Option<OsUserKey>, ServiceEngine)> = if tenants.is_empty() {
            vec![(None, hub.fallback_engine().clone())]
        } else {
            tenants.into_iter().map(|(k, e)| (Some(k), e)).collect()
        };

        let mut trigger_reconcile = false;

        for (owner_key, engine) in scopes {
            let state_key = owner_key
                .as_ref()
                .map(|k| k.as_str().to_string())
                .unwrap_or_else(|| "fallback".to_string());
            let st = tenant_states.entry(state_key).or_default();

            if tick_tenant_playtime(
                owner_key.as_ref(),
                &engine,
                st,
                delta_secs,
                now_local,
                None,
                find_matching_pids_for_user,
            )
            .await
            {
                trigger_reconcile = true;
            }
        }

        if trigger_reconcile {
            hub.notify_reconcile();
        }
    }
}

/// Evaluates one playtime tick for a single OS-user tenant. Returns `true` if firewall
/// reconciliation should be triggered (a game entered or exited `Overtime`).
async fn tick_tenant_playtime<F>(
    owner_key: Option<&OsUserKey>,
    engine: &ServiceEngine,
    st: &mut TenantPlaytimeState,
    delta_secs: u64,
    now_local: chrono::DateTime<Local>,
    base_presence_override: Option<&PresenceConfig>,
    mut find_pids: F,
) -> bool
where
    F: FnMut(Option<&std::path::Path>, &[&str], Option<&OsUserKey>) -> Vec<u32>,
{
    let mut trigger_reconcile = false;

    let (steam_root, global_enabled, mut presence_accounts, rule_infos) = {
        let guard = engine.state.lock_or_recover();
        let root = owner_key
            .and_then(steam_root_for_user)
            .or_else(|| {
                curb_preset_steam::SteamPresetPlugin::find_steam_root(
                    guard.preset_host.as_ref(),
                )
            });
        let infos: Vec<_> = guard
            .config
            .rules
            .iter()
            .map(|r| {
                let (app_id, install_dir) = match &r.matcher {
                    ExecutableMatcher::SteamGame {
                        app_id,
                        install_dir,
                        ..
                    } => (Some(*app_id), Some(PathBuf::from(install_dir))),
                    _ => (None, None),
                };
                (
                    r.id,
                    r.name.clone(),
                    r.enabled,
                    r.exe_hint.clone(),
                    app_id,
                    install_dir,
                    r.playtime_limit.clone(),
                )
            })
            .collect();
        (
            root,
            guard.config.playtime_limits_enabled,
            guard.config.presence_accounts.clone(),
            infos,
        )
    };

    let mut any_running_limited = false;
    let mut persist_now = false;
    let presence_connected = presence_accounts.has_any_connected();

    for (rule_id, rule_name, rule_enabled, exe_hint, app_id_opt, install_dir, limit_opt) in
        rule_infos
    {
        let detector_info = app_id_opt.and_then(|id| st.registry.info(id));
        let awareness = if presence_connected {
            detector_info
                .as_ref()
                .map(|i| i.awareness)
                .unwrap_or(AwarenessLevel::ProcessOnly)
        } else {
            AwarenessLevel::ProcessOnly
        };
        let first_class = awareness.is_presence_aware();
        let detector_name = if first_class {
            detector_info.as_ref().map(|i| i.plugin_name.to_string())
        } else {
            None
        };

        let Some(limit) = limit_opt else {
            if first_class {
                let mut guard = engine.state.lock_or_recover();
                guard.playtime_statuses.insert(
                    rule_id,
                    PlaytimeRuleStatus {
                        rule_id,
                        chip_state: PlaytimeChipState::Playing,
                        limits_active: false,
                        is_exempt_today: false,
                        daily_budget_secs: 0,
                        remaining_today_secs: 0,
                        used_today_secs: 0,
                        overtime_debt_secs: 0,
                        first_class,
                        awareness,
                        detector_name,
                        live_telemetry: None,
                        is_running: false,
                    },
                );
            }
            continue;
        };

        let limits_active = rule_enabled && global_enabled && limit.enabled;
        let mut exe_hints: Vec<&str> = Vec::new();
        if !exe_hint.is_empty() {
            exe_hints.push(exe_hint.as_str());
        }
        if let Some(info) = &detector_info {
            exe_hints.extend_from_slice(info.exe_hints);
        }

        let pids = find_pids(install_dir.as_deref(), &exe_hints, owner_key);
        let is_running = !pids.is_empty();

        let (protected, confident, live_telemetry) = if is_running {
            if let Some(app_id) = app_id_opt {
                if first_class && st.registry.is_first_class(app_id) {
                    // Silently refresh THIS user's Xbox Live XSTS token if connected and expiring.
                    if let Some(ref refresh_tok) = presence_accounts.xbox_refresh_token.clone() {
                        let needs_refresh = curb_games::auth::is_xsts_expired_or_expiring(
                            presence_accounts.xbox_xsts_expires_at.as_deref(),
                        );
                        let can_retry = st
                            .last_xbox_refresh_attempt
                            .is_none_or(|t| t.elapsed() >= Duration::from_secs(300));
                        if needs_refresh && can_retry {
                            st.last_xbox_refresh_attempt = Some(Instant::now());
                            if let Ok(fresh) =
                                curb_games::auth::refresh_xbox_live_xsts(refresh_tok).await
                            {
                                presence_accounts.xbox_xuid = Some(fresh.xuid);
                                if fresh.gamertag.is_some() {
                                    presence_accounts.xbox_gamertag = fresh.gamertag;
                                }
                                presence_accounts.xbox_refresh_token = Some(fresh.refresh_token);
                                presence_accounts.xbox_xsts_token = Some(fresh.xsts_header);
                                presence_accounts.xbox_xsts_expires_at = fresh.xsts_expires_at;

                                let mut guard = engine.state.lock_or_recover();
                                guard.config.presence_accounts = presence_accounts.clone();
                                let cfg_to_save = guard.config.clone();
                                drop(guard);
                                engine.db_writer.save_config_async(cfg_to_save);
                            }
                        }
                    }

                    let mut presence_cfg = match base_presence_override {
                        Some(base) => base.clone(),
                        None => PresenceConfig::from_env_and_steam(steam_root.as_deref()),
                    };
                    if let Some(id) = presence_accounts.steam_id64 {
                        presence_cfg.steam_id64 = Some(id);
                    }
                    if let Some(key) = presence_accounts
                        .steam_api_key
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        presence_cfg.steam_api_key = Some(key.to_string());
                    }
                    if let Some(ref xuid) = presence_accounts.xbox_xuid {
                        presence_cfg.xbox_xuid = Some(xuid.clone());
                    }
                    if let Some(ref xsts) = presence_accounts.xbox_xsts_token {
                        presence_cfg.xbox_xsts_token = Some(xsts.clone());
                    }
                    if let Some(id) = presence_accounts
                        .discord_user_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        presence_cfg.discord_user_id = Some(id.to_string());
                    }
                    if let Some(url) = presence_accounts
                        .discord_lanyard_base_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        presence_cfg.discord_lanyard_base_url = Some(url.to_string());
                    }

                    let snap = st.poller.poll(app_id, pids, &presence_cfg).await;
                    if let Some(detector) = st.registry.get_mut(app_id) {
                        let info = detector.info();
                        let det = detector.detect(&snap);
                        let (is_protected, is_confident) =
                            evaluate_awareness(info.awareness, det.state);
                        (is_protected, is_confident, Some(det.reason))
                    } else {
                        (false, false, None)
                    }
                } else {
                    (false, false, None)
                }
            } else {
                (false, false, None)
            }
        } else {
            if st.running_rules.remove(&rule_id) {
                if let Some(app_id) = app_id_opt {
                    if let Some(detector) = st.registry.get_mut(app_id) {
                        detector.reset();
                    }
                }
                let mut guard = engine.state.lock_or_recover();
                guard.usage_ledger.on_game_exit(rule_id);
                persist_now = true;
            }
            (false, false, None)
        };

        if is_running {
            st.running_rules.insert(rule_id);
        }

        let mut guard = engine.state.lock_or_recover();
        let prev_expired = guard
            .playtime_statuses
            .get(&rule_id)
            .is_some_and(|s| s.limits_active && s.chip_state == PlaytimeChipState::Overtime);

        let chip_state = if !limits_active {
            let _ = guard
                .usage_ledger
                .remaining_today(rule_id, &limit, now_local);
            PlaytimeChipState::Playing
        } else if is_running {
            any_running_limited = true;
            guard.usage_ledger.record_tick(
                rule_id,
                &limit,
                delta_secs,
                protected,
                confident,
                now_local,
            )
        } else {
            let (rem, _, exempt) = guard
                .usage_ledger
                .remaining_today(rule_id, &limit, now_local);
            let rec = guard.usage_ledger.rules.get(&rule_id);
            if !exempt && (rem == 0 || rec.is_some_and(|r| r.expired_today)) {
                PlaytimeChipState::Overtime
            } else {
                PlaytimeChipState::Playing
            }
        };

        let (remaining_today_secs, daily_budget_secs, is_exempt_today) = guard
            .usage_ledger
            .remaining_today(rule_id, &limit, now_local);
        let (used_today_secs, overtime_debt_secs) = guard
            .usage_ledger
            .rules
            .get(&rule_id)
            .map(|r| (r.used_today_secs, r.total_pending_debt_secs()))
            .unwrap_or((0, 0));

        let now_expired = limits_active && chip_state == PlaytimeChipState::Overtime;
        if prev_expired != now_expired {
            guard.config_version = guard.config_version.wrapping_add(1);
            trigger_reconcile = true;
            persist_now = true;
            if now_expired {
                info!(
                    "Playtime limit reached for '{}' — cutting internet access (Overtime)",
                    rule_name
                );
            } else {
                info!(
                    "Playtime limit restored for '{}' — allowing internet access",
                    rule_name
                );
            }
        }

        guard.playtime_statuses.insert(
            rule_id,
            PlaytimeRuleStatus {
                rule_id,
                chip_state,
                limits_active,
                is_exempt_today,
                daily_budget_secs,
                remaining_today_secs,
                used_today_secs,
                overtime_debt_secs,
                first_class,
                awareness,
                detector_name,
                live_telemetry,
                is_running,
            },
        );
    }

    if persist_now || (any_running_limited && st.last_persist.elapsed() >= Duration::from_secs(30)) {
        let ledger = engine.state.lock_or_recover().usage_ledger.clone();
        engine.db_writer.save_usage_async(ledger);
        st.last_persist = Instant::now();
    }

    trigger_reconcile
}

#[cfg(test)]
mod e2e_tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use chrono::Utc;
    use curb_core::adaptors::ServiceAdaptors;
    use curb_core::config::{
        NetworkPolicy, PresenceAccountsConfig, Rule, SubprocessPolicy, VerificationMethod,
    };
    use curb_core::ipc::{IpcRequest, IpcResponse};
    use curb_core::playtime::{PlaytimeBudget, PlaytimeLimitConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const HALO_MCC_APP_ID: u32 = 976_730;
    const ASTRO_PARTY_APP_ID: u32 = 4_178_190;
    const STEAM_ID64_BASE: u64 = 76_561_197_960_265_728;

    #[derive(Default)]
    struct FakePresenceState {
        xbox_rich_presence: Option<String>,
        steam_rich_presence: Option<String>,
        steam_summary_app_id: Option<u32>,
        steam_summary_game_name: Option<String>,
        steam_summary_lobby_id: Option<String>,
        steam_summary_server_ip: Option<String>,
        discord_lanyard_json: Option<String>,
        requests: Vec<(String, String)>, // (request_line, headers)
    }

    /// Spawns a local HTTP server emulating Xbox Live Presence, Steam Community Miniprofile,
    /// and Steam Web API `GetPlayerSummaries` endpoints so E2E tests exercise real HTTP polling.
    async fn spawn_fake_presence_server(
        state: Arc<Mutex<FakePresenceState>>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base_url = format!("http://127.0.0.1:{port}");

        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let state = state.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = match stream.read(&mut buf).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let first_line = req.lines().next().unwrap_or("").to_string();
                    let path = first_line.split_whitespace().nth(1).unwrap_or("");

                    let body: Option<String> = {
                        let mut st = state.lock().unwrap();
                        st.requests.push((first_line.clone(), req.clone()));

                        if path.starts_with("/users/xuid(") {
                            Some(match &st.xbox_rich_presence {
                                Some(rp) => serde_json::json!({
                                    "xuid": "2533274790000001",
                                    "state": "Online",
                                    "devices": [{
                                        "type": "Win32",
                                        "titles": [{
                                            "id": "1144039928",
                                            "name": "Halo: The Master Chief Collection",
                                            "placement": "Full",
                                            "activity": { "richPresence": rp }
                                        }]
                                    }]
                                })
                                .to_string(),
                                None => r#"{"xuid":"2533274790000001","state":"Offline","devices":[]}"#.to_string(),
                            })
                        } else if path.starts_with("/miniprofile/") {
                            Some(match &st.steam_rich_presence {
                                Some(rp) => serde_json::json!({
                                    "in_game": {
                                        "name": "Halo: The Master Chief Collection",
                                        "rich_presence": rp
                                    }
                                })
                                .to_string(),
                                None => r#"{"persona_name":"TestPlayer"}"#.to_string(),
                            })
                        } else if path.starts_with("/v1/users/") {
                            Some(
                                st.discord_lanyard_json
                                    .clone()
                                    .unwrap_or_else(|| r#"{"success":true,"data":{"activities":[]}}"#.to_string()),
                            )
                        } else if path.starts_with("/ISteamUser/GetPlayerSummaries/v2/") {
                            let mut player = serde_json::Map::new();
                            if let Some(app_id) = st.steam_summary_app_id {
                                player.insert(
                                    "gameid".to_string(),
                                    serde_json::Value::String(app_id.to_string()),
                                );
                            }
                            if let Some(ref name) = st.steam_summary_game_name {
                                player.insert(
                                    "gameextrainfo".to_string(),
                                    serde_json::Value::String(name.clone()),
                                );
                            }
                            if let Some(ref lobby) = st.steam_summary_lobby_id {
                                player.insert(
                                    "lobbysteamid".to_string(),
                                    serde_json::Value::String(lobby.clone()),
                                );
                            }
                            if let Some(ref ip) = st.steam_summary_server_ip {
                                player.insert(
                                    "gameserverip".to_string(),
                                    serde_json::Value::String(ip.clone()),
                                );
                            }
                            Some(
                                serde_json::json!({
                                    "response": {
                                        "players": [serde_json::Value::Object(player)]
                                    }
                                })
                                .to_string(),
                            )
                        } else {
                            None
                        }
                    };

                    let resp = match body {
                        Some(body) => format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        ),
                        None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                    };
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        (base_url, handle)
    }

    fn make_halo_rule(rule_id: Uuid, daily_minutes: u32) -> Rule {
        Rule {
            id: rule_id,
            name: "Halo: The Master Chief Collection".into(),
            enabled: true,
            matcher: ExecutableMatcher::SteamGame {
                app_id: HALO_MCC_APP_ID,
                install_dir: "/games/HaloMCC".into(),
                verification: VerificationMethod::Hash {
                    sha256: "halo-sha".into(),
                    filename_hint: "MCC-Win64-Shipping.exe".into(),
                },
            },
            network: NetworkPolicy::default(),
            subprocesses: SubprocessPolicy::Disabled,
            exe_hint: "MCC-Win64-Shipping.exe".into(),
            exe_path: Some("/games/HaloMCC/MCC-Win64-Shipping.exe".into()),
            playtime_limit: Some(PlaytimeLimitConfig {
                enabled: true,
                budget: PlaytimeBudget::Daily {
                    hours: daily_minutes as f32 / 60.0,
                },
                wait_for_match_end: true,
                max_overtime_minutes: 30,
                carry_over_debt: true,
                ..PlaytimeLimitConfig::default()
            }),
            created_at: Utc::now(),
        }
    }

    fn make_astro_party_rule(rule_id: Uuid, daily_minutes: u32, max_overtime_minutes: u32) -> Rule {
        Rule {
            id: rule_id,
            name: "Astro Party EX".into(),
            enabled: true,
            matcher: ExecutableMatcher::SteamGame {
                app_id: ASTRO_PARTY_APP_ID,
                install_dir: "/games/AstroPartyEX".into(),
                verification: VerificationMethod::Hash {
                    sha256: "astro-sha".into(),
                    filename_hint: "AstroPartyEX.exe".into(),
                },
            },
            network: NetworkPolicy::default(),
            subprocesses: SubprocessPolicy::Disabled,
            exe_hint: "AstroPartyEX.exe".into(),
            exe_path: Some("/games/AstroPartyEX/AstroPartyEX.exe".into()),
            playtime_limit: Some(PlaytimeLimitConfig {
                enabled: true,
                budget: PlaytimeBudget::Daily {
                    hours: daily_minutes as f32 / 60.0,
                },
                wait_for_match_end: true,
                max_overtime_minutes,
                carry_over_debt: true,
                ..PlaytimeLimitConfig::default()
            }),
            created_at: Utc::now(),
        }
    }

    #[test]
    fn evaluate_awareness_truth_table() {
        // MatchAware: Match protected; Lobby & Menu cut; Unknown falls back.
        assert_eq!(
            evaluate_awareness(AwarenessLevel::MatchAware, GameState::Match),
            (true, true)
        );
        assert_eq!(
            evaluate_awareness(AwarenessLevel::MatchAware, GameState::Lobby),
            (false, true)
        );
        assert_eq!(
            evaluate_awareness(AwarenessLevel::MatchAware, GameState::Menu),
            (false, true)
        );
        assert_eq!(
            evaluate_awareness(AwarenessLevel::MatchAware, GameState::Unknown),
            (false, false)
        );

        // LobbyAware: Match & Lobby protected; Menu cut; Unknown falls back.
        assert_eq!(
            evaluate_awareness(AwarenessLevel::LobbyAware, GameState::Match),
            (true, true)
        );
        assert_eq!(
            evaluate_awareness(AwarenessLevel::LobbyAware, GameState::Lobby),
            (true, true)
        );
        assert_eq!(
            evaluate_awareness(AwarenessLevel::LobbyAware, GameState::Menu),
            (false, true)
        );
        assert_eq!(
            evaluate_awareness(AwarenessLevel::LobbyAware, GameState::Unknown),
            (false, false)
        );

        // ProcessOnly: always (false, false).
        for state in [
            GameState::Match,
            GameState::Lobby,
            GameState::Menu,
            GameState::Unknown,
        ] {
            assert_eq!(
                evaluate_awareness(AwarenessLevel::ProcessOnly, state),
                (false, false)
            );
        }
    }

    fn snapshot_status(engine: &ServiceEngine, rule_id: Uuid) -> PlaytimeRuleStatus {
        match engine.handle_request(IpcRequest::GetSnapshot) {
            IpcResponse::Snapshot { data } => data
                .playtime_statuses
                .into_iter()
                .find(|s| s.rule_id == rule_id)
                .expect("expected playtime status for rule"),
            other => panic!("unexpected snapshot response: {other:?}"),
        }
    }

    #[tokio::test]
    async fn e2e_fake_xbox_live_controls_match_aware_badge_and_cutoff_lifecycle() {
        let dir = std::env::temp_dir().join(format!("curb_e2e_xbox_{}", Uuid::new_v4()));
        let hub = MultiUserHub::open(dir.clone(), ServiceAdaptors::default()).unwrap();
        let alice = OsUserKey::linux_uid(1000);
        let eng = hub.engine_for_user(&alice).unwrap();

        let tok = match eng.handle_request(IpcRequest::Unlock {
            password: "alice-e2e-password".into(),
        }) {
            IpcResponse::Unlocked { token, .. } => token,
            other => panic!("unexpected: {other:?}"),
        };

        let rule_id = Uuid::new_v4();
        let _ = eng.handle_request(IpcRequest::UpsertRule {
            token: tok.clone(),
            rule: make_halo_rule(rule_id, 2), // 2-minute daily budget (120s)
        });

        let fake_state = Arc::new(Mutex::new(FakePresenceState {
            xbox_rich_presence: Some("Halo 3: Team Slayer on Guardian".into()),
            ..Default::default()
        }));
        let (base_url, server_handle) = spawn_fake_presence_server(fake_state.clone()).await;
        let base_cfg = PresenceConfig {
            xbox_presence_base_url: Some(base_url.clone()),
            steam_community_base_url: Some(base_url),
            ..Default::default()
        };

        let mut st = TenantPlaytimeState {
            poller: PresencePoller::with_cache_ttl(Duration::from_secs(0)),
            ..Default::default()
        };
        let now_local = Local::now();

        // 1. Before connecting Xbox Live or Steam: must NOT show "Match-aware" (`first_class == false`)
        //    and must NOT make any external presence requests.
        let status_disconnected = snapshot_status(&eng, rule_id);
        assert!(!status_disconnected.first_class);
        assert_eq!(status_disconnected.awareness, AwarenessLevel::ProcessOnly);
        assert!(status_disconnected.detector_name.is_none());

        let _ = tick_tenant_playtime(
            Some(&alice),
            &eng,
            &mut st,
            60,
            now_local,
            Some(&base_cfg),
            |_, _, _| vec![4242],
        )
        .await;
        assert!(fake_state.lock().unwrap().requests.is_empty());
        assert!(!snapshot_status(&eng, rule_id).first_class);

        // 2. Connect fake Xbox Live account -> "Match-aware" (`first_class == true`) turns ON immediately!
        let future_expiry = (Utc::now() + chrono::Duration::hours(4)).to_rfc3339();
        let _ = eng.handle_request(IpcRequest::SetPresenceAccounts {
            token: tok.clone(),
            accounts: PresenceAccountsConfig {
                xbox_xuid: Some("2533274790000001".into()),
                xbox_gamertag: Some("Spartan117".into()),
                xbox_refresh_token: Some("fake-refresh-token".into()),
                xbox_xsts_token: Some("XBL3.0 x=fakeuhs;fakexsts".into()),
                xbox_xsts_expires_at: Some(future_expiry),
                steam_id64: None,
                steam_display_name: None,
                steam_api_key: None,
                ..Default::default()
            },
        });
        let status_connected = snapshot_status(&eng, rule_id);
        assert!(status_connected.first_class);
        assert_eq!(status_connected.awareness, AwarenessLevel::MatchAware);
        assert!(status_connected
            .detector_name
            .as_deref()
            .is_some_and(|n| n.contains("Halo MCC")));

        // 3. Exhaust remaining budget while fake Xbox Live reports active match ("Team Slayer on Guardian"):
        //    Curb must enter `FinishingMatch` (NOT `Overtime`) so the player isn't cut mid-match!
        let reconciled = tick_tenant_playtime(
            Some(&alice),
            &eng,
            &mut st,
            65, // 60 + 65 = 125s > 120s budget
            now_local,
            Some(&base_cfg),
            |_, _, _| vec![4242],
        )
        .await;
        assert!(!reconciled);
        let st_in_match = snapshot_status(&eng, rule_id);
        assert!(st_in_match.first_class);
        assert_eq!(st_in_match.chip_state, PlaytimeChipState::FinishingMatch);
        assert!(!eng.state.lock_or_recover().is_rule_playtime_expired(rule_id));

        // Verify the fake Xbox Live server actually received the authenticated presence request.
        {
            let guard = fake_state.lock().unwrap();
            assert_eq!(guard.requests.len(), 1);
            assert!(guard.requests[0]
                .0
                .contains("/users/xuid(2533274790000001)/devices/current/titles/current"));
            assert!(guard.requests[0]
                .1
                .contains("XBL3.0 x=fakeuhs;fakexsts"));
            assert!(guard.requests[0]
                .1
                .to_ascii_lowercase()
                .contains("x-xbl-contract-version: 3"));
        }

        // 4. Fake Xbox Live transitions to "Main Menu" (match ended) -> Curb cuts internet immediately (`Overtime`)!
        fake_state.lock().unwrap().xbox_rich_presence = Some("Main Menu".into());
        let reconciled = tick_tenant_playtime(
            Some(&alice),
            &eng,
            &mut st,
            5,
            now_local,
            Some(&base_cfg),
            |_, _, _| vec![4242],
        )
        .await;
        assert!(reconciled);
        let st_overtime = snapshot_status(&eng, rule_id);
        assert_eq!(st_overtime.chip_state, PlaytimeChipState::Overtime);
        assert!(eng.state.lock_or_recover().is_rule_playtime_expired(rule_id));
        assert!(eng
            .state
            .lock_or_recover()
            .effective_rules()
            .iter()
            .all(|r| r.label != "Halo: The Master Chief Collection"));

        // 5. Disconnect Xbox Live -> "Match-aware" (`first_class`) turns OFF again!
        let _ = eng.handle_request(IpcRequest::SetPresenceAccounts {
            token: tok,
            accounts: PresenceAccountsConfig::default(),
        });
        assert!(!snapshot_status(&eng, rule_id).first_class);

        server_handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn e2e_fake_steam_presence_and_multi_user_isolation() {
        let dir = std::env::temp_dir().join(format!("curb_e2e_steam_{}", Uuid::new_v4()));
        let hub = MultiUserHub::open(dir.clone(), ServiceAdaptors::default()).unwrap();

        let alice = OsUserKey::linux_uid(1000);
        let bob = OsUserKey::linux_uid(1001);
        let eng_alice = hub.engine_for_user(&alice).unwrap();
        let eng_bob = hub.engine_for_user(&bob).unwrap();

        let alice_tok = match eng_alice.handle_request(IpcRequest::Unlock {
            password: "alice-steam-password".into(),
        }) {
            IpcResponse::Unlocked { token, .. } => token,
            other => panic!("unexpected: {other:?}"),
        };
        let bob_tok = match eng_bob.handle_request(IpcRequest::Unlock {
            password: "bob-steam-password".into(),
        }) {
            IpcResponse::Unlocked { token, .. } => token,
            other => panic!("unexpected: {other:?}"),
        };

        let alice_rule = Uuid::new_v4();
        let bob_rule = Uuid::new_v4();
        let _ = eng_alice.handle_request(IpcRequest::UpsertRule {
            token: alice_tok.clone(),
            rule: make_halo_rule(alice_rule, 1), // 60s daily budget
        });
        let _ = eng_bob.handle_request(IpcRequest::UpsertRule {
            token: bob_tok,
            rule: make_halo_rule(bob_rule, 1),
        });

        let fake_steam_id64 = STEAM_ID64_BASE + 123456;
        let fake_state = Arc::new(Mutex::new(FakePresenceState {
            steam_rich_presence: Some("Playing Halo 3 - Team Slayer on Guardian".into()),
            ..Default::default()
        }));
        let (base_url, server_handle) = spawn_fake_presence_server(fake_state.clone()).await;
        let base_cfg = PresenceConfig {
            steam_community_base_url: Some(base_url.clone()),
            xbox_presence_base_url: Some(base_url),
            ..Default::default()
        };

        // Connect ONLY Alice to fake Steam; Bob remains disconnected.
        let _ = eng_alice.handle_request(IpcRequest::SetPresenceAccounts {
            token: alice_tok,
            accounts: PresenceAccountsConfig {
                steam_id64: Some(fake_steam_id64),
                steam_display_name: Some("AliceSteam".into()),
                ..Default::default()
            },
        });

        // Alice shows "Match-aware", Bob does NOT.
        assert!(snapshot_status(&eng_alice, alice_rule).first_class);
        assert!(!snapshot_status(&eng_bob, bob_rule).first_class);

        let now_local = Local::now();
        let mut alice_st = TenantPlaytimeState {
            poller: PresencePoller::with_cache_ttl(Duration::from_secs(0)),
            ..Default::default()
        };
        let mut bob_st = TenantPlaytimeState {
            poller: PresencePoller::with_cache_ttl(Duration::from_secs(0)),
            ..Default::default()
        };

        // Exhaust both budgets while fake Steam reports InMatch:
        // - Alice (connected to fake Steam) enters `FinishingMatch`
        // - Bob (disconnected) falls back to `ExtraTime` (Overtime Debt), NOT `FinishingMatch`
        let _ = tick_tenant_playtime(
            Some(&alice),
            &eng_alice,
            &mut alice_st,
            65,
            now_local,
            Some(&base_cfg),
            |_, _, _| vec![1111],
        )
        .await;
        let _ = tick_tenant_playtime(
            Some(&bob),
            &eng_bob,
            &mut bob_st,
            65,
            now_local,
            Some(&base_cfg),
            |_, _, _| vec![2222],
        )
        .await;

        assert_eq!(
            snapshot_status(&eng_alice, alice_rule).chip_state,
            PlaytimeChipState::FinishingMatch
        );
        assert_eq!(
            snapshot_status(&eng_bob, bob_rule).chip_state,
            PlaytimeChipState::ExtraTime
        );
        assert!(fake_state
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|(line, _)| line.contains("/miniprofile/123456/json")));

        // Fake Steam transitions to Lobby ("Matchmaking - Searching for Players"):
        // Alice transitions to `Overtime` (internet cut!), while Bob remains untouched in `ExtraTime`.
        fake_state.lock().unwrap().steam_rich_presence =
            Some("Matchmaking - Searching for Players".into());
        let reconciled = tick_tenant_playtime(
            Some(&alice),
            &eng_alice,
            &mut alice_st,
            5,
            now_local,
            Some(&base_cfg),
            |_, _, _| vec![1111],
        )
        .await;
        assert!(reconciled);
        assert_eq!(
            snapshot_status(&eng_alice, alice_rule).chip_state,
            PlaytimeChipState::Overtime
        );
        assert!(eng_alice
            .state
            .lock_or_recover()
            .is_rule_playtime_expired(alice_rule));
        assert!(!eng_bob
            .state
            .lock_or_recover()
            .is_rule_playtime_expired(bob_rule));

        // Everything persisted in the single SQLite DB (no per-user directories).
        assert!(!dir.join("users").exists());
        assert!(dir.join("curb.db").exists());

        server_handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn e2e_fake_steam_lobby_aware_astro_party_lifecycle() {
        let dir = std::env::temp_dir().join(format!("curb_e2e_astro_{}", Uuid::new_v4()));
        let hub = MultiUserHub::open(dir.clone(), ServiceAdaptors::default()).unwrap();
        let alice = OsUserKey::linux_uid(1000);
        let eng = hub.engine_for_user(&alice).unwrap();

        let tok = match eng.handle_request(IpcRequest::Unlock {
            password: "alice-astro-password".into(),
        }) {
            IpcResponse::Unlocked { token, .. } => token,
            other => panic!("unexpected: {other:?}"),
        };

        let rule_id = Uuid::new_v4();
        let _ = eng.handle_request(IpcRequest::UpsertRule {
            token: tok.clone(),
            rule: make_astro_party_rule(rule_id, 2, 30), // 2m budget, 30m max overtime
        });

        // Disconnected -> ProcessOnly
        let status_disconnected = snapshot_status(&eng, rule_id);
        assert!(!status_disconnected.first_class);
        assert_eq!(status_disconnected.awareness, AwarenessLevel::ProcessOnly);

        let fake_steam_id64 = STEAM_ID64_BASE + 654321;
        let fake_state = Arc::new(Mutex::new(FakePresenceState {
            steam_summary_app_id: Some(ASTRO_PARTY_APP_ID),
            steam_summary_game_name: Some("Astro Party EX".into()),
            steam_summary_lobby_id: Some("109775240961234567".into()),
            ..Default::default()
        }));
        let (base_url, server_handle) = spawn_fake_presence_server(fake_state.clone()).await;
        let base_cfg = PresenceConfig {
            steam_community_base_url: Some(base_url.clone()),
            steam_api_base_url: Some(base_url),
            steam_api_key: Some("env-fallback-key".into()),
            ..Default::default()
        };

        // Connect Steam with config-level steam_api_key (must override env fallback).
        let _ = eng.handle_request(IpcRequest::SetPresenceAccounts {
            token: tok,
            accounts: PresenceAccountsConfig {
                steam_id64: Some(fake_steam_id64),
                steam_display_name: Some("AstroPilot".into()),
                steam_api_key: Some("config-steam-key".into()),
                ..Default::default()
            },
        });
        let status_connected = snapshot_status(&eng, rule_id);
        assert!(status_connected.first_class);
        assert_eq!(status_connected.awareness, AwarenessLevel::LobbyAware);
        assert!(status_connected
            .detector_name
            .as_deref()
            .is_some_and(|n| n.contains("Astro Party EX")));

        let mut st = TenantPlaytimeState {
            poller: PresencePoller::with_cache_ttl(Duration::from_secs(0)),
            ..Default::default()
        };
        let now_local = Local::now();

        // Exhaust 2m budget while in Steam lobby -> LobbyAware protects lobby (FinishingMatch).
        let reconciled = tick_tenant_playtime(
            Some(&alice),
            &eng,
            &mut st,
            125,
            now_local,
            Some(&base_cfg),
            |_, _, _| vec![9001],
        )
        .await;
        assert!(!reconciled);
        let st_lobby = snapshot_status(&eng, rule_id);
        assert_eq!(st_lobby.awareness, AwarenessLevel::LobbyAware);
        assert_eq!(st_lobby.chip_state, PlaytimeChipState::FinishingMatch);
        assert!(!eng.state.lock_or_recover().is_rule_playtime_expired(rule_id));

        // Verify config steam_api_key overrode base_cfg env fallback.
        {
            let guard = fake_state.lock().unwrap();
            assert!(guard
                .requests
                .iter()
                .any(|(line, _)| line.contains("key=config-steam-key")));
        }

        // Player leaves lobby and returns to Astro Party EX menu -> cuts immediately to Overtime!
        fake_state.lock().unwrap().steam_summary_lobby_id = None;
        let reconciled = tick_tenant_playtime(
            Some(&alice),
            &eng,
            &mut st,
            5,
            now_local,
            Some(&base_cfg),
            |_, _, _| vec![9001],
        )
        .await;
        assert!(reconciled);
        let st_menu = snapshot_status(&eng, rule_id);
        assert_eq!(st_menu.chip_state, PlaytimeChipState::Overtime);
        assert!(eng.state.lock_or_recover().is_rule_playtime_expired(rule_id));

        server_handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn e2e_lobby_aware_respects_max_overtime_cap_and_env_steam_key_fallback() {
        let dir = std::env::temp_dir().join(format!("curb_e2e_astro_cap_{}", Uuid::new_v4()));
        let hub = MultiUserHub::open(dir.clone(), ServiceAdaptors::default()).unwrap();
        let alice = OsUserKey::linux_uid(1000);
        let eng = hub.engine_for_user(&alice).unwrap();

        let tok = match eng.handle_request(IpcRequest::Unlock {
            password: "alice-astro-cap-password".into(),
        }) {
            IpcResponse::Unlocked { token, .. } => token,
            other => panic!("unexpected: {other:?}"),
        };

        let rule_id = Uuid::new_v4();
        let _ = eng.handle_request(IpcRequest::UpsertRule {
            token: tok.clone(),
            rule: make_astro_party_rule(rule_id, 1, 1), // 60s budget, 60s max overtime cap
        });

        let fake_steam_id64 = STEAM_ID64_BASE + 777777;
        let fake_state = Arc::new(Mutex::new(FakePresenceState {
            steam_summary_app_id: Some(ASTRO_PARTY_APP_ID),
            steam_summary_game_name: Some("Astro Party EX".into()),
            steam_summary_lobby_id: Some("109775240968888888".into()),
            ..Default::default()
        }));
        let (base_url, server_handle) = spawn_fake_presence_server(fake_state.clone()).await;
        let base_cfg = PresenceConfig {
            steam_community_base_url: Some(base_url.clone()),
            steam_api_base_url: Some(base_url),
            steam_api_key: Some("env-fallback-key".into()),
            ..Default::default()
        };

        // Connect Steam WITHOUT config steam_api_key -> must preserve env fallback key.
        let _ = eng.handle_request(IpcRequest::SetPresenceAccounts {
            token: tok,
            accounts: PresenceAccountsConfig {
                steam_id64: Some(fake_steam_id64),
                steam_display_name: Some("AstroPilot".into()),
                steam_api_key: None,
                ..Default::default()
            },
        });

        let mut st = TenantPlaytimeState {
            poller: PresencePoller::with_cache_ttl(Duration::from_secs(0)),
            ..Default::default()
        };
        let now_local = Local::now();

        // 1. Cross 60s budget by 30s while in lobby -> FinishingMatch.
        let reconciled = tick_tenant_playtime(
            Some(&alice),
            &eng,
            &mut st,
            90,
            now_local,
            Some(&base_cfg),
            |_, _, _| vec![9002],
        )
        .await;
        assert!(!reconciled);
        assert_eq!(
            snapshot_status(&eng, rule_id).chip_state,
            PlaytimeChipState::FinishingMatch
        );
        assert!(fake_state
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|(line, _)| line.contains("key=env-fallback-key")));

        // 2. Stay in lobby another 35s (total 65s overtime >= 60s max_overtime_minutes cap) -> Overtime!
        let reconciled = tick_tenant_playtime(
            Some(&alice),
            &eng,
            &mut st,
            35,
            now_local,
            Some(&base_cfg),
            |_, _, _| vec![9002],
        )
        .await;
        assert!(reconciled);
        assert_eq!(
            snapshot_status(&eng, rule_id).chip_state,
            PlaytimeChipState::Overtime
        );

        server_handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn e2e_lobby_aware_unknown_presence_falls_back_to_extra_time() {
        let dir = std::env::temp_dir().join(format!("curb_e2e_astro_unk_{}", Uuid::new_v4()));
        let hub = MultiUserHub::open(dir.clone(), ServiceAdaptors::default()).unwrap();
        let alice = OsUserKey::linux_uid(1000);
        let eng = hub.engine_for_user(&alice).unwrap();

        let tok = match eng.handle_request(IpcRequest::Unlock {
            password: "alice-astro-unk-password".into(),
        }) {
            IpcResponse::Unlocked { token, .. } => token,
            other => panic!("unexpected: {other:?}"),
        };

        let rule_id = Uuid::new_v4();
        let _ = eng.handle_request(IpcRequest::UpsertRule {
            token: tok.clone(),
            rule: make_astro_party_rule(rule_id, 1, 30),
        });

        let fake_steam_id64 = STEAM_ID64_BASE + 888888;
        // Steam returns no active game -> AstroPartyDetector returns GameState::Unknown.
        let fake_state = Arc::new(Mutex::new(FakePresenceState::default()));
        let (base_url, server_handle) = spawn_fake_presence_server(fake_state).await;
        let base_cfg = PresenceConfig {
            steam_community_base_url: Some(base_url.clone()),
            steam_api_base_url: Some(base_url),
            ..Default::default()
        };

        let _ = eng.handle_request(IpcRequest::SetPresenceAccounts {
            token: tok,
            accounts: PresenceAccountsConfig {
                steam_id64: Some(fake_steam_id64),
                steam_display_name: Some("AstroPilot".into()),
                steam_api_key: Some("fake-key".into()),
                ..Default::default()
            },
        });

        let mut st = TenantPlaytimeState {
            poller: PresencePoller::with_cache_ttl(Duration::from_secs(0)),
            ..Default::default()
        };
        let now_local = Local::now();

        let reconciled = tick_tenant_playtime(
            Some(&alice),
            &eng,
            &mut st,
            70,
            now_local,
            Some(&base_cfg),
            |_, _, _| vec![9003],
        )
        .await;
        assert!(!reconciled);
        let status = snapshot_status(&eng, rule_id);
        assert_eq!(status.awareness, AwarenessLevel::LobbyAware);
        assert_eq!(status.chip_state, PlaytimeChipState::ExtraTime);

        server_handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn e2e_fake_lanyard_discord_sdk_drives_match_aware_and_lobby_aware() {
        let dir = std::env::temp_dir().join(format!("curb_e2e_lanyard_{}", Uuid::new_v4()));
        let hub = MultiUserHub::open(dir.clone(), ServiceAdaptors::default()).unwrap();
        let alice = OsUserKey::linux_uid(1000);
        let eng = hub.engine_for_user(&alice).unwrap();

        let tok = match eng.handle_request(IpcRequest::Unlock {
            password: "alice-e2e-password".into(),
        }) {
            IpcResponse::Unlocked { token, .. } => token,
            other => panic!("unexpected: {other:?}"),
        };

        let halo_rule_id = Uuid::new_v4();
        let astro_rule_id = Uuid::new_v4();
        let _ = eng.handle_request(IpcRequest::UpsertRule {
            token: tok.clone(),
            rule: make_halo_rule(halo_rule_id, 1), // 1m daily budget
        });
        let _ = eng.handle_request(IpcRequest::UpsertRule {
            token: tok.clone(),
            rule: make_astro_party_rule(astro_rule_id, 1, 30), // 1m daily budget
        });

        let fake_state = Arc::new(Mutex::new(FakePresenceState {
            discord_lanyard_json: Some(
                r#"{
                    "success": true,
                    "data": {
                        "discord_user": { "id": "123456789012345678", "username": "pilot" },
                        "activities": [{
                            "type": 0,
                            "name": "Halo: The Master Chief Collection",
                            "details": "Halo 3: Team Slayer",
                            "state": "In Match"
                        }]
                    }
                }"#
                .into(),
            ),
            ..Default::default()
        }));
        let (base_url, server_handle) = spawn_fake_presence_server(fake_state.clone()).await;

        // Connect ONLY Discord via Lanyard (no Steam, no Xbox Live).
        let _ = eng.handle_request(IpcRequest::SetPresenceAccounts {
            token: tok,
            accounts: PresenceAccountsConfig {
                discord_user_id: Some("123456789012345678".into()),
                discord_username: Some("pilot".into()),
                discord_lanyard_base_url: Some(base_url),
                ..Default::default()
            },
        });

        let halo_status = snapshot_status(&eng, halo_rule_id);
        assert!(halo_status.first_class);
        assert_eq!(halo_status.awareness, AwarenessLevel::MatchAware);
        let astro_status = snapshot_status(&eng, astro_rule_id);
        assert!(astro_status.first_class);
        assert_eq!(astro_status.awareness, AwarenessLevel::LobbyAware);

        let mut st = TenantPlaytimeState {
            poller: PresencePoller::with_cache_ttl(Duration::from_secs(0)),
            ..Default::default()
        };
        let now_local = Local::now();

        // 1. Halo MCC in match via Lanyard -> protects overtime in FinishingMatch.
        let reconciled = tick_tenant_playtime(
            Some(&alice),
            &eng,
            &mut st,
            65,
            now_local,
            None,
            |_, hints, _| {
                if hints.iter().any(|h| h.contains("MCC")) {
                    vec![7001]
                } else {
                    vec![]
                }
            },
        )
        .await;
        assert!(!reconciled);
        let halo_match = snapshot_status(&eng, halo_rule_id);
        assert_eq!(halo_match.chip_state, PlaytimeChipState::FinishingMatch);
        assert!(halo_match
            .live_telemetry
            .as_deref()
            .is_some_and(|t| t.contains("Discord:")));

        // 2. Astro Party EX in Discord SDK party via Lanyard -> LobbyAware protects lobby in FinishingMatch.
        fake_state.lock().unwrap().discord_lanyard_json = Some(
            r#"{
                "success": true,
                "data": {
                    "activities": [{
                        "type": 0,
                        "name": "Astro Party EX",
                        "party": { "id": "astro-sdk-party-99", "size": [3, 4] }
                    }]
                }
            }"#
            .into(),
        );
        let _ = tick_tenant_playtime(
            Some(&alice),
            &eng,
            &mut st,
            65,
            now_local,
            None,
            |_, hints, _| {
                if hints.iter().any(|h| h.contains("AstroPartyEX")) {
                    vec![7002]
                } else {
                    vec![]
                }
            },
        )
        .await;
        let astro_lobby = snapshot_status(&eng, astro_rule_id);
        assert_eq!(astro_lobby.chip_state, PlaytimeChipState::FinishingMatch);
        assert!(astro_lobby
            .live_telemetry
            .as_deref()
            .is_some_and(|t| t.contains("astro-sdk-party-99")));

        // 3. Astro Party EX returns to Main Menu -> LobbyAware cuts access (Overtime).
        fake_state.lock().unwrap().discord_lanyard_json = Some(
            r#"{
                "success": true,
                "data": {
                    "activities": [{
                        "type": 0,
                        "name": "Astro Party EX",
                        "details": "Main Menu"
                    }]
                }
            }"#
            .into(),
        );
        let _ = tick_tenant_playtime(
            Some(&alice),
            &eng,
            &mut st,
            5,
            now_local,
            None,
            |_, hints, _| {
                if hints.iter().any(|h| h.contains("AstroPartyEX")) {
                    vec![7002]
                } else {
                    vec![]
                }
            },
        )
        .await;
        let astro_menu = snapshot_status(&eng, astro_rule_id);
        assert_eq!(astro_menu.chip_state, PlaytimeChipState::Overtime);

        server_handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
