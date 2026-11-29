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

            let (steam_root, global_enabled, mut presence_accounts, rule_infos) = {
                let guard = engine.state.lock_or_recover();
                let root = owner_key
                    .as_ref()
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

            for (rule_id, rule_name, rule_enabled, exe_hint, app_id_opt, install_dir, limit_opt) in
                rule_infos
            {
                let first_class_info = app_id_opt.and_then(|id| st.registry.info(id));
                let first_class = first_class_info.is_some();
                let detector_name = first_class_info.as_ref().map(|i| i.plugin_name.to_string());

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

                let pids = find_matching_pids_for_user(
                    install_dir.as_deref(),
                    &exe_hints,
                    owner_key.as_ref(),
                );
                let is_running = !pids.is_empty();

                let (in_match, confident_match_aware, live_telemetry) = if is_running {
                    if let Some(app_id) = app_id_opt {
                        if st.registry.is_first_class(app_id) {
                            // Silently refresh THIS user's Xbox Live XSTS token if connected and expiring.
                            if let Some(ref refresh_tok) =
                                presence_accounts.xbox_refresh_token.clone()
                            {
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
                                        presence_accounts.xbox_refresh_token =
                                            Some(fresh.refresh_token);
                                        presence_accounts.xbox_xsts_token = Some(fresh.xsts_header);
                                        presence_accounts.xbox_xsts_expires_at =
                                            fresh.xsts_expires_at;

                                        let mut guard = engine.state.lock_or_recover();
                                        guard.config.presence_accounts = presence_accounts.clone();
                                        let cfg_to_save = guard.config.clone();
                                        drop(guard);
                                        engine.db_writer.save_config_async(cfg_to_save);
                                    }
                                }
                            }

                            let mut presence_cfg =
                                PresenceConfig::from_env_and_steam(steam_root.as_deref());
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
                    let (rem, _, exempt) =
                        guard
                            .usage_ledger
                            .remaining_today(rule_id, &limit, now_local);
                    let rec = guard.usage_ledger.rules.get(&rule_id);
                    if !exempt && (rem == 0 || rec.is_some_and(|r| r.expired_today)) {
                        PlaytimeChipState::Overtime
                    } else {
                        PlaytimeChipState::Playing
                    }
                };

                let (remaining_today_secs, daily_budget_secs, is_exempt_today) =
                    guard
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

            if persist_now
                || (any_running_limited && st.last_persist.elapsed() >= Duration::from_secs(30))
            {
                let ledger = engine.state.lock_or_recover().usage_ledger.clone();
                engine.db_writer.save_usage_async(ledger);
                st.last_persist = Instant::now();
            }
        }

        if trigger_reconcile {
            hub.notify_reconcile();
        }
    }
}
