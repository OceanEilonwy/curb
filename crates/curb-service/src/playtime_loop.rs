use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrono::Local;
use curb_core::config::ExecutableMatcher;
use curb_core::playtime::{PlaytimeChipState, PlaytimeRuleStatus};
use curb_core::user::OsUserKey;
use curb_games::process::{find_matching_pids_for_user, steam_root_for_user};
use curb_games::{DetectorRegistry, MatchState, PresenceConfig, PresencePoller};
use tracing::info;
use uuid::Uuid;

use crate::engine::{LockExt, ServiceEngine};
use crate::multi_user::MultiUserHub;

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
        let first_class_info = app_id_opt.and_then(|id| st.registry.info(id));
        let first_class = first_class_info.is_some() && presence_connected;
        let detector_name = if first_class {
            first_class_info.as_ref().map(|i| i.plugin_name.to_string())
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
                        detector_name,
                        live_telemetry: None,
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
        if let Some(info) = &first_class_info {
            exe_hints.extend_from_slice(info.exe_hints);
        }

        let pids = find_pids(install_dir.as_deref(), &exe_hints, owner_key);
        let is_running = !pids.is_empty();

        let (in_match, confident_match_aware, live_telemetry) = if is_running {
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
                    if let Some(ref xuid) = presence_accounts.xbox_xuid {
                        presence_cfg.xbox_xuid = Some(xuid.clone());
                    }
                    if let Some(ref xsts) = presence_accounts.xbox_xsts_token {
                        presence_cfg.xbox_xsts_token = Some(xsts.clone());
                    }

                    let snap = st.poller.poll(app_id, pids, &presence_cfg).await;
                    if let Some(detector) = st.registry.get_mut(app_id) {
                        let det = detector.detect(&snap);
                        match det.state {
                            MatchState::InMatch => (true, true, Some(det.reason)),
                            MatchState::LobbyOrMenu => (false, true, Some(det.reason)),
                            MatchState::Unknown => (false, false, Some(det.reason)),
                        }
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
                in_match,
                confident_match_aware,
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
                detector_name,
                live_telemetry,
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
    const STEAM_ID64_BASE: u64 = 76_561_197_960_265_728;

    #[derive(Default)]
    struct FakePresenceState {
        xbox_rich_presence: Option<String>,
        steam_rich_presence: Option<String>,
        requests: Vec<(String, String)>, // (request_line, headers)
    }

    /// Spawns a local HTTP server emulating both Xbox Live Presence and Steam Community
    /// Miniprofile JSON endpoints so E2E tests exercise real HTTP polling and header auth.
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
            steam_rich_presence: None,
            requests: Vec::new(),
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
            },
        });
        let status_connected = snapshot_status(&eng, rule_id);
        assert!(status_connected.first_class);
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
            xbox_rich_presence: None,
            steam_rich_presence: Some("Playing Halo 3 - Team Slayer on Guardian".into()),
            requests: Vec::new(),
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
}
