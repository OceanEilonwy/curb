use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use curb_core::adaptors::{AppIcon, AppIconRequest};
use curb_core::config::{
    BaselinePolicy, EnforcementMode, ExecutableMatcher, NetworkPolicy, Rule, SubprocessPolicy,
    VerificationMethod,
};
use curb_core::ipc::{ProtectionTier, RunningAppInfo, ServiceSnapshot};
use curb_core::presets::SteamPresetConfig;
use curb_core::steam::DiscoveredSteamGame;
use curb_core::verify::BinaryIdentity;
use slint::{
    Color, ComponentHandle, Image, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, Timer,
    TimerMode, VecModel, Weak,
};
use uuid::Uuid;

use crate::backend::CurbBackend;
use crate::window_placement::{capture_geometry, SavedWindowGeometry};

slint::include_modules!();

const AVATAR_COLORS: [(u8, u8, u8); 8] = [
    (0x5c, 0x42, 0xcc),
    (0x47, 0x52, 0xc4),
    (0x18, 0x7e, 0x45),
    (0x03, 0x69, 0xa1),
    (0xbe, 0x12, 0x3c),
    (0xb4, 0x53, 0x09),
    (0x0e, 0x74, 0x90),
    (0x47, 0x55, 0x69),
];

pub fn avatar_color_for(name: &str) -> Color {
    let mut hash: u32 = 0;
    for ch in name.encode_utf16() {
        hash = hash.wrapping_mul(31).wrapping_add(ch as u32);
    }
    let (r, g, b) = AVATAR_COLORS[(hash as usize) % AVATAR_COLORS.len()];
    Color::from_rgb_u8(r, g, b)
}

pub fn initials_for(name: &str) -> String {
    let parts: Vec<&str> = name.split_whitespace().collect();
    if parts.len() >= 2 {
        let a = parts[0].chars().next().unwrap_or_default();
        let b = parts[1].chars().next().unwrap_or_default();
        format!("{a}{b}").to_uppercase()
    } else {
        name.chars().take(2).collect::<String>().to_uppercase()
    }
}

fn app_icon_to_slint_image(icon: AppIcon) -> Option<Image> {
    match icon {
        AppIcon::Rgba {
            width,
            height,
            data,
        } => {
            if width == 0 || height == 0 || data.len() != (width as usize) * (height as usize) * 4 {
                return None;
            }
            let buf = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&data, width, height);
            Some(Image::from_rgba8(buf))
        }
        AppIcon::Path(path) => Image::load_from_path(&path).ok(),
    }
}

pub fn format_relative_time(ts: chrono::DateTime<Utc>) -> String {
    let diff = Utc::now().signed_duration_since(ts).num_seconds().max(0);
    if diff < 45 {
        "Just now".into()
    } else if diff < 3600 {
        format!("{}m ago", diff / 60)
    } else {
        format!("{}h ago", diff / 3600)
    }
}

pub fn matcher_detail(matcher: &ExecutableMatcher) -> String {
    match matcher {
        ExecutableMatcher::Signature { subject_cn, .. } => format!("Signer: {subject_cn}"),
        ExecutableMatcher::Hash { sha256, .. } => {
            let short: String = sha256.chars().take(12).collect();
            format!("SHA-256: {short}…")
        }
        ExecutableMatcher::Path { path, .. } => format!("Path: {path}"),
        ExecutableMatcher::SteamGame { verification, .. } => match verification {
            VerificationMethod::Signature { subject_cn, .. } => format!("Signer: {subject_cn}"),
            VerificationMethod::Hash { sha256, .. } => {
                let short: String = sha256.chars().take(12).collect();
                format!("SHA-256: {short}…")
            }
        },
    }
}

pub fn subprocess_to_int(p: SubprocessPolicy) -> i32 {
    match p {
        SubprocessPolicy::Disabled => 0,
        SubprocessPolicy::SameSignerOrDir => 1,
        SubprocessPolicy::AnyExceptRestricted => 2,
    }
}

pub fn int_to_subprocess(v: i32) -> SubprocessPolicy {
    match v {
        0 => SubprocessPolicy::Disabled,
        2 => SubprocessPolicy::AnyExceptRestricted,
        _ => SubprocessPolicy::SameSignerOrDir,
    }
}

pub fn steam_summary(steam: &SteamPresetConfig) -> String {
    if !steam.enabled {
        return "Blocked".into();
    }
    let mut parts = vec!["Downloads"];
    if steam.store_and_library {
        parts.push("Store");
    }
    if steam.community_and_workshop {
        parts.push("Community");
    }
    if steam.friends_and_voice {
        parts.push("Friends");
    }
    parts.join(" · ")
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PromptPurpose {
    None,
    AddDomain(Uuid),
    BrowseExe,
    RenameDevice,
    ConnectInviteUri,
    ConnectInviteName { uri: String },
    ConnectInvitePassword { uri: String, name: String },
    ShowInviteUri,
}

#[derive(Clone)]
struct SelectedSummary {
    is_steam: bool,
    name: String,
    exe: String,
    path: String,
    signed: bool,
    signer: Option<String>,
    sha256: String,
    app_id: Option<u32>,
    install_dir: Option<String>,
}

struct AppController {
    gen_id: u64,
    backend: CurbBackend,
    win: Weak<MainWindow>,
    on_window_dropped: Rc<dyn Fn()>,
    theme_dark_pref: Rc<Cell<bool>>,
    last_geometry: Rc<RefCell<Option<SavedWindowGeometry>>>,

    snapshot: Option<ServiceSnapshot>,
    host_env: curb_core::install_check::HostEnvironment,
    local_device_name: RefCell<String>,
    peer_presence: HashMap<String, curb_core::sync::PeerPresence>,
    token: Option<String>,
    pending_open_allow: bool,
    admin_onboarding_done: bool,

    expanded_id: Option<String>,
    adv_open: HashSet<String>,

    locking: bool,
    hiding_to_tray: bool,
    close_quits_app: bool,
    busy_steam: bool,
    busy_baseline: bool,
    pending_mode: Option<i32>,
    busy_rules: HashSet<Uuid>,
    deleting_rule: Option<Uuid>,
    allowing_blocked: Option<Uuid>,
    notified_reapproval_ids: RefCell<HashMap<Option<Uuid>, HashSet<Uuid>>>,

    // Picker state
    running_apps: Vec<RunningAppInfo>,
    steam_games: Vec<DiscoveredSteamGame>,
    loading_running: bool,
    loading_steam: bool,
    running_req_id: u64,
    steam_req_id: u64,
    search: String,
    show_bg: bool,
    selected_key: Option<String>,
    browsed: Option<RunningAppInfo>,
    inspected_by_path: HashMap<String, RunningAppInfo>,
    inspecting_path: Option<String>,
    inspect_req_id: u64,
    inspect_error: Option<String>,
    saving_rule: bool,

    prompt_purpose: PromptPurpose,
    toast_timer: Timer,
    poll_timer: Timer,
    icon_cache: RefCell<HashMap<String, Option<Image>>>,
}

thread_local! {
    static NEXT_GEN: Cell<u64> = const { Cell::new(1) };
    static ACTIVE_CONTROLLER: RefCell<Option<(u64, Rc<RefCell<AppController>>)>> = const { RefCell::new(None) };
}

fn with_controller<F: FnOnce(&mut AppController)>(gen_id: u64, f: F) {
    let rc = ACTIVE_CONTROLLER.with(|cell| {
        let borrow = cell.borrow();
        match borrow.as_ref() {
            Some((id, rc)) if *id == gen_id => Some(rc.clone()),
            _ => None,
        }
    });
    if let Some(rc) = rc {
        let mut guard = rc.borrow_mut();
        f(&mut guard);
    }
}

pub fn clear_active_controller(gen_id: u64) {
    ACTIVE_CONTROLLER.with(|cell| {
        let mut borrow = cell.borrow_mut();
        if matches!(borrow.as_ref(), Some((id, _)) if *id == gen_id) {
            *borrow = None;
        }
    });
}

/// Instantiates a fresh `MainWindow`, wires all callbacks to `CurbBackend`,
/// applies the persisted theme preference, and starts loading the initial snapshot.
pub fn create_main_window(
    backend: CurbBackend,
    theme_dark_pref: Rc<Cell<bool>>,
    last_geometry: Rc<RefCell<Option<SavedWindowGeometry>>>,
    close_quits_app: bool,
    on_window_dropped: Rc<dyn Fn()>,
) -> Result<(u64, MainWindow), slint::PlatformError> {
    let win = MainWindow::new()?;
    win.global::<Theme>().set_is_dark(theme_dark_pref.get());

    let gen_id = NEXT_GEN.with(|c| {
        let id = c.get();
        c.set(id + 1);
        id
    });

    let ctrl = Rc::new(RefCell::new(AppController {
        gen_id,
        backend,
        win: win.as_weak(),
        on_window_dropped,
        theme_dark_pref,
        last_geometry,
        snapshot: None,
        host_env: crate::elevate::inspect_host_environment(),
        local_device_name: RefCell::new("This PC".into()),
        peer_presence: HashMap::new(),
        token: None,
        pending_open_allow: false,
        admin_onboarding_done: false,
        expanded_id: Some("steam".into()),
        adv_open: HashSet::new(),
        locking: false,
        hiding_to_tray: false,
        close_quits_app,
        busy_steam: false,
        busy_baseline: false,
        pending_mode: None,
        busy_rules: HashSet::new(),
        deleting_rule: None,
        allowing_blocked: None,
        notified_reapproval_ids: RefCell::new(HashMap::new()),
        running_apps: Vec::new(),
        steam_games: Vec::new(),
        loading_running: false,
        loading_steam: false,
        running_req_id: 0,
        steam_req_id: 0,
        search: String::new(),
        show_bg: false,
        selected_key: None,
        browsed: None,
        inspected_by_path: HashMap::new(),
        inspecting_path: None,
        inspect_req_id: 0,
        inspect_error: None,
        saving_rule: false,
        prompt_purpose: PromptPurpose::None,
        toast_timer: Timer::default(),
        poll_timer: Timer::default(),
        icon_cache: RefCell::new(HashMap::new()),
    }));

    {
        let (steam_icon, steam_has_icon) = ctrl.borrow().resolve_icon(&AppIconRequest {
            exe_path: None,
            exe_name: Some("steam"),
            app_name: Some("Steam"),
            steam_app_id: None,
        });
        win.set_steam_icon(steam_icon);
        win.set_steam_has_icon(steam_has_icon);
    }

    ACTIVE_CONTROLLER.with(|cell| {
        *cell.borrow_mut() = Some((gen_id, ctrl.clone()));
    });

    wire_callbacks(&win, gen_id);

    // Handle OS window close (Alt+F4 / taskbar close) identically to close-to-tray
    win.window().on_close_requested(move || {
        with_controller(gen_id, |c| c.handle_close_to_tray());
        slint::CloseRequestResponse::KeepWindowShown
    });

    // Kick off initial snapshot fetch + 3s silent background polling while window is open
    {
        let mut c = ctrl.borrow_mut();
        c.sync_setup_preflight(true);
        c.sync_install_health();
        c.refresh_snapshot_opts(false);
        c.poll_timer
            .start(TimerMode::Repeated, Duration::from_secs(3), move || {
                with_controller(gen_id, |c| c.refresh_snapshot_opts(true));
            });
    }

    Ok((gen_id, win))
}

fn wire_callbacks(win: &MainWindow, gen_id: u64) {
    win.on_close_to_tray(move || with_controller(gen_id, |c| c.handle_close_to_tray()));
    win.on_toggle_lock_btn(move || with_controller(gen_id, |c| c.handle_toggle_lock_btn()));
    win.on_open_unlock(move || with_controller(gen_id, |c| c.open_unlock_modal()));
    win.on_close_unlock(move || with_controller(gen_id, |c| c.close_unlock_modal()));
    win.on_submit_unlock(move |pw, cf| {
        with_controller(gen_id, |c| c.handle_submit_unlock(pw.into(), cf.into()))
    });
    win.on_close_prompt(move || with_controller(gen_id, |c| c.close_prompt_modal()));
    win.on_submit_prompt(move |val| {
        with_controller(gen_id, |c| c.handle_submit_prompt(val.into()))
    });
    win.on_tab_selected(move |idx| with_controller(gen_id, |c| c.handle_tab_selected(idx)));
    win.on_open_allow_sheet(move || with_controller(gen_id, |c| c.open_allow_sheet()));

    // Setup
    win.on_setup_mode_changed(move |is_full| {
        with_controller(gen_id, |c| c.sync_setup_preflight(is_full))
    });
    win.on_setup_full(move || with_controller(gen_id, |c| c.handle_setup_full()));
    win.on_setup_standard(move |pw, cf| {
        with_controller(gen_id, |c| c.handle_setup_standard(pw.into(), cf.into()))
    });
    win.on_setup_create_remote_invite(move || {
        with_controller(gen_id, |c| c.handle_setup_create_remote_invite())
    });
    win.on_setup_local_admin(move |pw, cf| {
        with_controller(gen_id, |c| c.handle_setup_local_admin(pw.into(), cf.into()))
    });
    win.on_setup_finish_admin(move || {
        with_controller(gen_id, |c| c.handle_setup_finish_admin())
    });
    win.on_refresh_install_health(move || {
        with_controller(gen_id, |c| c.handle_refresh_install_health())
    });

    // Steam preset
    win.on_toggle_steam_expand(move || with_controller(gen_id, |c| c.toggle_expand("steam")));
    win.on_toggle_steam_adv(move || with_controller(gen_id, |c| c.toggle_adv("steam")));
    win.on_toggle_steam_enabled(move || {
        with_controller(gen_id, |c| c.mutate_steam(|s| s.enabled = !s.enabled))
    });
    win.on_toggle_steam_store(move || {
        with_controller(gen_id, |c| {
            c.mutate_steam(|s| s.store_and_library = !s.store_and_library)
        })
    });
    win.on_toggle_steam_community(move || {
        with_controller(gen_id, |c| {
            c.mutate_steam(|s| s.community_and_workshop = !s.community_and_workshop)
        })
    });
    win.on_toggle_steam_friends(move || {
        with_controller(gen_id, |c| {
            c.mutate_steam(|s| s.friends_and_voice = !s.friends_and_voice)
        })
    });

    // Rules
    win.on_toggle_rule_expand(move |id| with_controller(gen_id, |c| c.toggle_expand(&id)));
    win.on_toggle_rule_adv(move |id| with_controller(gen_id, |c| c.toggle_adv(&id)));
    win.on_toggle_rule_enabled(move |id| {
        with_controller(gen_id, |c| c.mutate_rule(&id, |r| r.enabled = !r.enabled))
    });
    win.on_toggle_rule_helpers(move |id| {
        with_controller(gen_id, |c| {
            c.mutate_rule(&id, |r| {
                r.subprocesses = if r.subprocesses == SubprocessPolicy::Disabled {
                    SubprocessPolicy::SameSignerOrDir
                } else {
                    SubprocessPolicy::Disabled
                };
            })
        })
    });
    win.on_toggle_rule_tcp(move |id| {
        with_controller(gen_id, |c| {
            c.mutate_rule(&id, |r| r.network.allow_tcp = !r.network.allow_tcp)
        })
    });
    win.on_toggle_rule_udp(move |id| {
        with_controller(gen_id, |c| {
            c.mutate_rule(&id, |r| r.network.allow_udp = !r.network.allow_udp)
        })
    });
    win.on_set_rule_subprocesses(move |id, val| {
        with_controller(gen_id, |c| {
            c.mutate_rule(&id, |r| r.subprocesses = int_to_subprocess(val))
        })
    });
    win.on_open_add_domain(move |id| with_controller(gen_id, |c| c.open_add_domain_prompt(&id)));
    win.on_remove_rule_domain(move |id, idx| {
        with_controller(gen_id, |c| c.handle_remove_domain(&id, idx))
    });
    win.on_delete_rule(move |id| with_controller(gen_id, |c| c.handle_delete_rule(&id)));
    win.on_reapprove_rule(move |id| with_controller(gen_id, |c| c.handle_reapprove_rule(&id)));
    win.on_toggle_global_playtime_limits(move || {
        with_controller(gen_id, |c| c.handle_toggle_global_playtime_limits())
    });
    win.on_reset_all_playtime_limits(move || {
        with_controller(gen_id, |c| c.handle_reset_all_playtime_limits())
    });
    win.on_connect_xbox_live(move || {
        with_controller(gen_id, |c| c.handle_connect_xbox_live())
    });
    win.on_disconnect_xbox_live(move || {
        with_controller(gen_id, |c| c.handle_disconnect_xbox_live())
    });
    win.on_connect_steam(move || {
        with_controller(gen_id, |c| c.handle_connect_steam())
    });
    win.on_disconnect_steam(move || {
        with_controller(gen_id, |c| c.handle_disconnect_steam())
    });
    win.on_connect_discord(move |user_id| {
        with_controller(gen_id, |c| c.handle_connect_discord(user_id.to_string()))
    });
    win.on_disconnect_discord(move || {
        with_controller(gen_id, |c| c.handle_disconnect_discord())
    });
    win.on_toggle_rule_playtime(move |id| {
        with_controller(gen_id, |c| {
            c.mutate_rule(&id, |r| {
                if let Some(lim) = &mut r.playtime_limit {
                    lim.enabled = !lim.enabled;
                } else {
                    let mut lim = curb_core::playtime::PlaytimeLimitConfig::default();
                    lim.enabled = true;
                    r.playtime_limit = Some(lim);
                }
            })
        })
    });
    win.on_set_rule_playtime_mode(move |id, mode| {
        with_controller(gen_id, |c| {
            c.mutate_rule(&id, |r| {
                let lim = r
                    .playtime_limit
                    .get_or_insert_with(curb_core::playtime::PlaytimeLimitConfig::default);
                lim.enabled = true;
                lim.budget = match mode {
                    1 => curb_core::playtime::PlaytimeBudget::Weekly { hours: 10.0 },
                    2 => {
                        let expr = "5h per day, 10h per week, except sunday".to_string();
                        let parsed =
                            curb_core::playtime::parse_custom_budget(&expr).unwrap_or_default();
                        curb_core::playtime::PlaytimeBudget::Custom {
                            expression: expr,
                            parsed,
                        }
                    }
                    _ => curb_core::playtime::PlaytimeBudget::Daily { hours: 2.0 },
                };
            })
        })
    });
    win.on_set_rule_playtime_daily(move |id, text| {
        if let Ok(hours) = text.trim().parse::<f32>() {
            if hours > 0.0 && hours <= 24.0 {
                with_controller(gen_id, |c| {
                    c.mutate_rule(&id, |r| {
                        let lim = r
                            .playtime_limit
                            .get_or_insert_with(curb_core::playtime::PlaytimeLimitConfig::default);
                        lim.enabled = true;
                        lim.budget = curb_core::playtime::PlaytimeBudget::Daily { hours };
                    })
                });
            }
        }
    });
    win.on_set_rule_playtime_weekly(move |id, text| {
        if let Ok(hours) = text.trim().parse::<f32>() {
            if hours > 0.0 && hours <= 168.0 {
                with_controller(gen_id, |c| {
                    c.mutate_rule(&id, |r| {
                        let lim = r
                            .playtime_limit
                            .get_or_insert_with(curb_core::playtime::PlaytimeLimitConfig::default);
                        lim.enabled = true;
                        lim.budget = curb_core::playtime::PlaytimeBudget::Weekly { hours };
                    })
                });
            }
        }
    });
    win.on_set_rule_playtime_custom(move |id, expr| {
        let trimmed = expr.trim().to_string();
        if let Ok(parsed) = curb_core::playtime::parse_custom_budget(&trimmed) {
            with_controller(gen_id, |c| {
                c.mutate_rule(&id, |r| {
                    let lim = r
                        .playtime_limit
                        .get_or_insert_with(curb_core::playtime::PlaytimeLimitConfig::default);
                    lim.enabled = true;
                    lim.budget = curb_core::playtime::PlaytimeBudget::Custom {
                        expression: trimmed.clone(),
                        parsed: parsed.clone(),
                    };
                })
            });
        }
    });
    win.on_toggle_rule_playtime_wait_match(move |id| {
        with_controller(gen_id, |c| {
            c.mutate_rule(&id, |r| {
                let lim = r
                    .playtime_limit
                    .get_or_insert_with(curb_core::playtime::PlaytimeLimitConfig::default);
                lim.wait_for_match_end = !lim.wait_for_match_end;
            })
        })
    });
    win.on_reset_rule_playtime(move |id| {
        with_controller(gen_id, |c| c.handle_reset_rule_playtime(&id))
    });

    // Blocked
    win.on_allow_blocked_event(move |id| {
        with_controller(gen_id, |c| c.handle_allow_blocked(&id))
    });

    // Settings
    win.set_app_version(env!("CARGO_PKG_VERSION").into());
    win.set_update_repo(curb_core::update::GITHUB_REPO.into());
    win.on_upgrade_to_full(move || with_controller(gen_id, |c| c.handle_upgrade_to_full()));
    win.on_uninstall_service(move || with_controller(gen_id, |c| c.handle_uninstall_service()));
    win.on_check_for_updates(move || with_controller(gen_id, |c| c.handle_check_for_updates()));
    win.on_apply_update(move || with_controller(gen_id, |c| c.handle_apply_update()));
    win.on_restart_after_update(move || {
        with_controller(gen_id, |c| c.handle_restart_after_update())
    });
    win.on_toggle_theme(move || with_controller(gen_id, |c| c.handle_toggle_theme()));
    win.on_set_mode(move |m| with_controller(gen_id, |c| c.handle_set_mode(m)));
    win.on_toggle_baseline_dhcp(move || {
        with_controller(gen_id, |c| c.mutate_baseline(|b| b.dhcp = !b.dhcp))
    });
    win.on_toggle_baseline_loopback(move || {
        with_controller(gen_id, |c| c.mutate_baseline(|b| b.loopback = !b.loopback))
    });
    win.on_toggle_baseline_ntp(move || {
        with_controller(gen_id, |c| c.mutate_baseline(|b| b.ntp = !b.ntp))
    });
    win.on_toggle_baseline_ncsi(move || {
        with_controller(gen_id, |c| c.mutate_baseline(|b| b.ncsi = !b.ncsi))
    });
    win.on_toggle_pw_form(move || with_controller(gen_id, |c| c.handle_toggle_pw_form()));
    win.on_submit_password_change(move |cur, next, conf| {
        with_controller(gen_id, |c| {
            c.handle_change_password(cur.into(), next.into(), conf.into())
        })
    });
    win.on_remove_local_password(move || {
        with_controller(gen_id, |c| c.handle_remove_local_password())
    });
    win.on_select_device(move |id| {
        with_controller(gen_id, |c| c.handle_select_device(&id))
    });
    win.on_disconnect_remote_device(move || {
        with_controller(gen_id, |c| c.handle_disconnect_remote_device())
    });
    win.on_connect_friend_clicked(move || {
        with_controller(gen_id, |c| c.handle_connect_friend_clicked())
    });
    win.on_rename_device_clicked(move || {
        with_controller(gen_id, |c| c.handle_rename_device_clicked())
    });
    win.on_add_friend_admin_clicked(move || {
        with_controller(gen_id, |c| c.handle_add_friend_admin_clicked())
    });
    win.on_remove_friend_admin(move |id| {
        with_controller(gen_id, |c| c.handle_remove_friend_admin(&id))
    });
    win.on_save_relay_config(move |url, backup| {
        with_controller(gen_id, |c| c.handle_save_relay_config(url.into(), backup))
    });
    win.on_retry_relay_connection(move || {
        with_controller(gen_id, |c| c.handle_retry_relay_connection())
    });

    // AllowAppSheet picker
    win.on_picker_cancel(move || with_controller(gen_id, |c| c.close_allow_sheet()));
    win.on_picker_refresh(move || with_controller(gen_id, |c| c.refresh_picker_sources()));
    win.on_picker_search_changed(move |q| {
        with_controller(gen_id, |c| {
            c.search = q.into();
            c.sync_picker();
        })
    });
    win.on_picker_toggle_bg(move || {
        with_controller(gen_id, |c| {
            c.show_bg = !c.show_bg;
            c.sync_picker();
        })
    });
    win.on_picker_select(move |key| with_controller(gen_id, |c| c.select_picker_entry(key.into())));
    win.on_picker_retry_inspect(move || with_controller(gen_id, |c| c.retry_inspect_selected()));
    win.on_picker_open_browse(move || with_controller(gen_id, |c| c.open_browse_prompt()));
    win.on_picker_confirm(move || with_controller(gen_id, |c| c.handle_confirm_allow()));
}

impl AppController {
    fn window(&self) -> Option<MainWindow> {
        self.win.upgrade()
    }

    fn show_toast(&mut self, msg: impl Into<String>) {
        let Some(win) = self.window() else { return };
        win.set_toast_message(SharedString::from(msg.into()));
        let win_weak = self.win.clone();
        self.toast_timer
            .start(TimerMode::SingleShot, Duration::from_millis(2400), move || {
                if let Some(w) = win_weak.upgrade() {
                    w.set_toast_message(SharedString::default());
                }
            });
    }

    fn require_token(&mut self) -> Option<String> {
        if let Some(t) = &self.token {
            Some(t.clone())
        } else {
            self.open_unlock_modal();
            None
        }
    }

    fn open_unlock_modal(&mut self) {
        let Some(win) = self.window() else { return };
        win.set_unlock_password(SharedString::default());
        win.set_unlock_confirm(SharedString::default());
        win.set_unlock_error(SharedString::default());
        win.set_unlock_busy(false);
        win.set_unlock_open(true);
        win.invoke_focus_unlock();
    }

    fn close_unlock_modal(&mut self) {
        self.pending_open_allow = false;
        if let Some(win) = self.window() {
            win.set_unlock_open(false);
            win.set_unlock_password(SharedString::default());
            win.set_unlock_confirm(SharedString::default());
            win.set_unlock_error(SharedString::default());
            win.set_unlock_busy(false);
        }
    }

    fn close_prompt_modal(&mut self) {
        self.prompt_purpose = PromptPurpose::None;
        if let Some(win) = self.window() {
            win.set_prompt_open(false);
            win.set_prompt_value(SharedString::default());
            win.set_prompt_error(SharedString::default());
            win.set_prompt_busy(false);
        }
    }

    fn sync_all(&self) {
        let Some(win) = self.window() else { return };

        win.set_unlocked(self.token.is_some());
        win.set_locking(self.locking);
        win.set_hiding_to_tray(self.hiding_to_tray);
        win.set_busy_steam(self.busy_steam);
        win.set_busy_baseline(self.busy_baseline);
        win.set_pending_mode(self.pending_mode.unwrap_or(-1));
        win.set_any_allowing_blocked(self.allowing_blocked.is_some());

        let Some(snap) = &self.snapshot else {
            win.set_screen(0);
            return;
        };

        win.set_password_configured(snap.password_configured);
        win.set_has_any_admin(snap.has_any_admin || snap.password_configured);
        win.set_is_full_service(snap.protection_tier == ProtectionTier::FullService);
        let outdated = snap.protection_tier == ProtectionTier::FullService
            && crate::elevate::is_service_outdated(&snap.service_version);
        win.set_service_outdated(outdated);
        let reported = if snap.service_version.is_empty() {
            "legacy".to_string()
        } else {
            format!("v{}", snap.service_version)
        };
        win.set_service_version_label(
            format!("{reported} → v{}", env!("CARGO_PKG_VERSION")).into(),
        );

        let has_any_admin = snap.has_any_admin || snap.password_configured;
        if snap.protection_tier == ProtectionTier::Unconfigured {
            win.set_setup_step(0);
            win.set_screen(1);
            self.sync_setup_preflight(win.get_setup_choice_full());
            return;
        } else if snap.protection_tier == ProtectionTier::FullService
            && !has_any_admin
            && !self.admin_onboarding_done
            && self.backend.active_remote_peer().is_none()
        {
            win.set_setup_step(1);
            win.set_screen(1);
            return;
        } else if win.get_screen() < 2 {
            win.set_screen(2);
        }

        self.sync_install_health();

        // Mode visual (treat expired PausedUntil as Enforcing)
        let is_standard = snap.protection_tier == ProtectionTier::StandardUser;
        let now = Utc::now();
        let (mode_kind, mode_label) = match snap.config.mode {
            EnforcementMode::Enforcing => (
                0,
                if is_standard {
                    "Standard mode"
                } else {
                    "Internet limited"
                },
            ),
            EnforcementMode::PausedUntil { until } if until > now => (1, "Paused (15 min)"),
            EnforcementMode::PausedUntil { .. } => (
                0,
                if is_standard {
                    "Standard mode"
                } else {
                    "Internet limited"
                },
            ),
            EnforcementMode::Disabled => (2, "Protection off"),
        };
        win.set_mode_kind(mode_kind);
        win.set_mode_label(mode_label.into());

        // Allowed count
        let enabled_rules = snap.config.rules.iter().filter(|r| r.enabled).count();
        let active_count = enabled_rules + usize::from(snap.config.presets.steam.enabled);
        win.set_active_allowed_count(active_count as i32);

        // Steam preset
        let steam = &snap.config.presets.steam;
        win.set_steam_enabled(steam.enabled);
        win.set_steam_store(steam.store_and_library);
        win.set_steam_community(steam.community_and_workshop);
        win.set_steam_friends(steam.friends_and_voice);
        win.set_steam_summary(steam_summary(steam).into());
        win.set_steam_expanded(self.expanded_id.as_deref() == Some("steam"));
        win.set_steam_adv_open(self.adv_open.contains("steam"));
        let steam_doms: Vec<SharedString> =
            curb_preset_steam::SteamPresetPlugin::webhelper_domains(&steam.to_preset_state())
                .into_iter()
                .map(SharedString::from)
                .collect();
        win.set_steam_domains(ModelRc::new(VecModel::from(steam_doms)));

        // Baseline
        win.set_baseline_dhcp(snap.config.baseline.dhcp);
        win.set_baseline_loopback(snap.config.baseline.loopback);
        win.set_baseline_ntp(snap.config.baseline.ntp);
        win.set_baseline_ncsi(snap.config.baseline.ncsi);

        // Remote devices, friendly device name, admins, and relay status
        let active_remote = self.backend.active_remote_peer();
        let is_managing_remote = active_remote.is_some();
        win.set_is_managing_remote(is_managing_remote);
        if is_managing_remote {
            if win.get_active_tab() == 1 {
                win.set_active_tab(0);
            }
            if win.get_screen() == 3 {
                win.set_screen(2);
            }
        }
        let saved_peers = self.backend.saved_remote_peers();
        if active_remote.is_none() {
            let trimmed = snap.remote_status.device_name.trim();
            if !trimmed.is_empty() {
                *self.local_device_name.borrow_mut() = trimmed.to_string();
            }
        }
        let local_name = self.local_device_name.borrow().clone();
        let active_label = match &active_remote {
            Some(peer) => peer.name.clone(),
            None if !saved_peers.is_empty() => local_name.clone(),
            None => "Curb".to_string(),
        };
        win.set_active_device_name(active_label.into());

        let mut dev_items = Vec::new();
        if !saved_peers.is_empty() {
            dev_items.push(RemoteDeviceItem {
                id: "local".into(),
                name: local_name.into(),
                is_remote: false,
                selected: active_remote.is_none(),
                online: true,
                status_label: "This PC".into(),
            });
            for p in &saved_peers {
                let (online, status_label) = match self.peer_presence.get(&p.peer_id) {
                    Some(pres) if pres.online => (true, "Online".to_string()),
                    Some(pres) => (false, format_offline_since(pres.last_seen_at)),
                    None => (false, "Checking…".to_string()),
                };
                dev_items.push(RemoteDeviceItem {
                    id: p.id.to_string().into(),
                    name: p.name.clone().into(),
                    is_remote: true,
                    selected: active_remote.as_ref().is_some_and(|a| a.id == p.id),
                    online,
                    status_label: status_label.into(),
                });
            }
        }
        win.set_remote_devices(ModelRc::new(VecModel::from(dev_items)));

        let admin_items: Vec<RemoteAdminItem> = snap
            .remote_status
            .admins
            .iter()
            .map(|a| RemoteAdminItem {
                id: a.id.to_string().into(),
                name: a.name.clone().into(),
            })
            .collect();
        win.set_remote_admins(ModelRc::new(VecModel::from(admin_items)));
        if win.get_relay_url().is_empty() && !snap.remote_status.relay_url.is_empty() {
            win.set_relay_url(snap.remote_status.relay_url.clone().into());
        }
        let relay_status_str = match snap.remote_status.relay_state {
            curb_core::sync::RelayConnectionState::Connected => "connected",
            curb_core::sync::RelayConnectionState::Connecting => "connecting",
            curb_core::sync::RelayConnectionState::Disconnected => "disconnected",
            curb_core::sync::RelayConnectionState::Disabled => {
                if snap.remote_status.relay_connected {
                    "connected"
                } else {
                    "disabled"
                }
            }
        };
        win.set_relay_status(relay_status_str.into());
        win.set_relay_error(
            snap.remote_status
                .relay_error
                .clone()
                .unwrap_or_default()
                .into(),
        );
        win.set_encrypted_backup_enabled(snap.remote_status.encrypted_backup_enabled);

        let status_by_id: HashMap<Uuid, &curb_core::playtime::PlaytimeRuleStatus> = snap
            .playtime_statuses
            .iter()
            .map(|s| (s.rule_id, s))
            .collect();
        let registry = curb_games::DetectorRegistry::default();
        let has_any_limits = snap
            .config
            .rules
            .iter()
            .any(|r| r.playtime_limit.as_ref().is_some_and(|l| l.enabled));
        win.set_playtime_limits_enabled(snap.config.playtime_limits_enabled);
        win.set_has_any_playtime_limits(has_any_limits);

        // Connected gaming accounts (Xbox Live & Steam)
        let pa = &snap.config.presence_accounts;
        let xbox_connected = pa.xbox_xuid.is_some() && pa.xbox_refresh_token.is_some();
        let xbox_label = if xbox_connected {
            match &pa.xbox_gamertag {
                Some(gt) if !gt.is_empty() => format!("Connected as {gt}"),
                _ => "Connected".to_string(),
            }
        } else {
            "Not connected".to_string()
        };
        win.set_xbox_connected(xbox_connected);
        win.set_xbox_label(xbox_label.into());

        let steam_connected = pa.steam_id64.is_some();
        let steam_label = if steam_connected {
            match &pa.steam_display_name {
                Some(name) if !name.is_empty() => format!("Connected as {name}"),
                _ => "Connected".to_string(),
            }
        } else {
            "Auto-detected from local Steam".to_string()
        };
        win.set_steam_connected(steam_connected);
        win.set_steam_label(steam_label.into());

        let discord_connected = pa.is_discord_connected();
        let discord_label = if discord_connected {
            match (&pa.discord_username, &pa.discord_user_id) {
                (Some(name), _) if !name.trim().is_empty() => format!("Connected as {name}"),
                (_, Some(id)) => format!("Connected ({id})"),
                _ => "Connected".to_string(),
            }
        } else {
            "Not connected".to_string()
        };
        win.set_discord_connected(discord_connected);
        win.set_discord_label(discord_label.into());

        // Track newly flagged hash-verified rules per device (local vs remote peer)
        // so switching devices does not re-trigger toasts.
        let reapproval_set: HashSet<Uuid> =
            snap.reapproval_needed_rule_ids.iter().copied().collect();
        let device_key = active_remote.as_ref().map(|p| p.id);
        let newly_flagged_names: Vec<String> = {
            let mut by_device = self.notified_reapproval_ids.borrow_mut();
            let notified = by_device.entry(device_key).or_default();
            notified.retain(|id| reapproval_set.contains(id));
            let mut names = Vec::new();
            for id in &snap.reapproval_needed_rule_ids {
                if notified.insert(*id) {
                    if let Some(rule) = snap.config.rules.iter().find(|r| r.id == *id) {
                        names.push(rule.name.clone());
                    }
                }
            }
            names
        };
        if !newly_flagged_names.is_empty() {
            let gen_id = self.gen_id;
            let msg = if newly_flagged_names.len() == 1 {
                format!("{} was updated and requires re-approval", newly_flagged_names[0])
            } else {
                format!(
                    "{} and {} other app(s) were updated and require re-approval",
                    newly_flagged_names[0],
                    newly_flagged_names.len() - 1
                )
            };
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| c.show_toast(msg));
            });
        }

        // Rules model
        let rule_items: Vec<RuleItem> = snap
            .config
            .rules
            .iter()
            .map(|r| {
                let id_str = r.id.to_string();
                let dns_list: Vec<SharedString> = r
                    .network
                    .dns_whitelist
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .cloned()
                    .map(SharedString::from)
                    .collect();
                let deleting = self.deleting_rule == Some(r.id);
                let busy = self.busy_rules.contains(&r.id) || deleting;

                let app_id = match &r.matcher {
                    ExecutableMatcher::SteamGame { app_id, .. } => Some(*app_id),
                    _ => None,
                };
                let status = status_by_id.get(&r.id).copied();
                let fc_info = app_id.and_then(|id| registry.info(id));
                let presence_connected = snap.config.presence_accounts.has_any_connected();
                let awareness = status.map(|s| s.awareness).unwrap_or_else(|| {
                    if presence_connected {
                        fc_info
                            .as_ref()
                            .map(|i| i.awareness)
                            .unwrap_or(curb_core::playtime::AwarenessLevel::ProcessOnly)
                    } else {
                        curb_core::playtime::AwarenessLevel::ProcessOnly
                    }
                });
                let first_class = status
                    .map(|s| s.first_class || s.awareness.is_presence_aware())
                    .unwrap_or(awareness.is_presence_aware());
                let awareness_level = match awareness {
                    curb_core::playtime::AwarenessLevel::ProcessOnly => 0,
                    curb_core::playtime::AwarenessLevel::MatchAware => 1,
                    curb_core::playtime::AwarenessLevel::LobbyAware => 2,
                };
                let detector_name = status
                    .and_then(|s| s.detector_name.clone())
                    .or_else(|| {
                        if first_class {
                            fc_info.map(|i| i.plugin_name.to_string())
                        } else {
                            None
                        }
                    })
                    .unwrap_or_default();

                let limit = r.playtime_limit.as_ref();
                let playtime_enabled = limit.is_some_and(|l| l.enabled);
                let playtime_active = status.map(|s| s.limits_active).unwrap_or(
                    r.enabled && snap.config.playtime_limits_enabled && playtime_enabled,
                );
                let chip_state = status
                    .map(|s| match s.chip_state {
                        curb_core::playtime::PlaytimeChipState::Playing => 0,
                        curb_core::playtime::PlaytimeChipState::FinishingMatch => 1,
                        curb_core::playtime::PlaytimeChipState::Overtime => 2,
                        curb_core::playtime::PlaytimeChipState::ExtraTime => 3,
                    })
                    .unwrap_or(0);

                let (remaining_pct, sub_meta, used_label) = if let Some(st) = status {
                    let pct = if st.daily_budget_secs > 0 {
                        (st.remaining_today_secs as f32 / st.daily_budget_secs as f32).clamp(0.0, 1.0)
                    } else {
                        1.0
                    };
                    let full_days_off = if st.daily_budget_secs > 0 {
                        st.overtime_debt_secs / st.daily_budget_secs
                    } else {
                        0
                    };
                    let meta = if !st.limits_active {
                        "Limit off".to_string()
                    } else if st.is_exempt_today {
                        "Exempt today".to_string()
                    } else {
                        match st.chip_state {
                            curb_core::playtime::PlaytimeChipState::Playing => {
                                format!("{} left today", format_playtime_secs(st.remaining_today_secs))
                            }
                            curb_core::playtime::PlaytimeChipState::FinishingMatch => {
                                if awareness == curb_core::playtime::AwarenessLevel::LobbyAware {
                                    "0m left · waiting for menu".to_string()
                                } else {
                                    "0m left · finishing match".to_string()
                                }
                            }
                            curb_core::playtime::PlaytimeChipState::ExtraTime => {
                                if full_days_off >= 2 {
                                    format!("{full_days_off} days off after this")
                                } else if full_days_off == 1 {
                                    "1 day off after this".to_string()
                                } else if st.overtime_debt_secs > 0 {
                                    format!(
                                        "−{} from tomorrow",
                                        format_playtime_secs(st.overtime_debt_secs)
                                    )
                                } else {
                                    "Using tomorrow's time".to_string()
                                }
                            }
                            curb_core::playtime::PlaytimeChipState::Overtime => {
                                if full_days_off >= 2 {
                                    format!("Paused · {full_days_off} days off")
                                } else if full_days_off == 1 {
                                    "Paused · 1 day off".to_string()
                                } else if st.overtime_debt_secs > 0 {
                                    format!(
                                        "Paused · −{} tomorrow",
                                        format_playtime_secs(st.overtime_debt_secs)
                                    )
                                } else {
                                    "Paused until tomorrow".to_string()
                                }
                            }
                        }
                    };
                    let used = if full_days_off >= 2 {
                        format!(
                            "Used today: {} · {full_days_off} days off",
                            format_playtime_secs(st.used_today_secs)
                        )
                    } else if full_days_off == 1 {
                        format!(
                            "Used today: {} · 1 day off",
                            format_playtime_secs(st.used_today_secs)
                        )
                    } else if st.overtime_debt_secs > 0 {
                        format!(
                            "Used today: {} · −{} tomorrow",
                            format_playtime_secs(st.used_today_secs),
                            format_playtime_secs(st.overtime_debt_secs)
                        )
                    } else {
                        format!("Used today: {}", format_playtime_secs(st.used_today_secs))
                    };
                    (pct, meta, used)
                } else {
                    (1.0, "Limit off".to_string(), "Used today: 0m".to_string())
                };

                let (budget_mode, daily_h, weekly_h, custom_expr, custom_summary, custom_error) =
                    match limit.map(|l| &l.budget) {
                        Some(curb_core::playtime::PlaytimeBudget::Daily { hours }) => (
                            0,
                            format_hours_compact(*hours),
                            "10".to_string(),
                            "5h per day, 10h per week, except sunday".to_string(),
                            String::new(),
                            false,
                        ),
                        Some(curb_core::playtime::PlaytimeBudget::Weekly { hours }) => (
                            1,
                            "2".to_string(),
                            format_hours_compact(*hours),
                            "5h per day, 10h per week, except sunday".to_string(),
                            String::new(),
                            false,
                        ),
                        Some(curb_core::playtime::PlaytimeBudget::Custom { expression, .. }) => {
                            match curb_core::playtime::parse_custom_budget(expression) {
                                Ok(parsed) => {
                                    let summary = format_custom_policy_summary(&parsed);
                                    (2, "2".to_string(), "10".to_string(), expression.clone(), summary, false)
                                }
                                Err(err) => (
                                    2,
                                    "2".to_string(),
                                    "10".to_string(),
                                    expression.clone(),
                                    format!("⚠ {err}"),
                                    true,
                                ),
                            }
                        }
                        None => (
                            0,
                            "2".to_string(),
                            "10".to_string(),
                            "5h per day, 10h per week, except sunday".to_string(),
                            String::new(),
                            false,
                        ),
                    };

                let wait_match = limit.map(|l| l.wait_for_match_end).unwrap_or(true);
                let live_telemetry = status
                    .and_then(|s| s.live_telemetry.clone())
                    .unwrap_or_default();

                let exe_path_ref = r.exe_path.as_deref().filter(|p| !p.is_empty()).map(Path::new);
                let (icon, has_icon) = self.resolve_icon(&AppIconRequest {
                    exe_path: exe_path_ref,
                    exe_name: (!r.exe_hint.is_empty()).then_some(r.exe_hint.as_str()),
                    app_name: Some(r.name.as_str()),
                    steam_app_id: app_id,
                });

                RuleItem {
                    id: id_str.clone().into(),
                    name: r.name.clone().into(),
                    icon,
                    has_icon,
                    initials: initials_for(&r.name).into(),
                    avatar_color: avatar_color_for(&r.name),
                    enabled: r.enabled,
                    signed: r.matcher.is_signed(),
                    is_hash: r.matcher.is_hash(),
                    needs_reapproval: reapproval_set.contains(&r.id),
                    is_steam_game: matches!(r.matcher, ExecutableMatcher::SteamGame { .. }),
                    allow_helpers: r.subprocesses != SubprocessPolicy::Disabled,
                    allow_tcp: r.network.allow_tcp,
                    allow_udp: r.network.allow_udp,
                    subprocess_policy: subprocess_to_int(r.subprocesses),
                    dns_whitelist: ModelRc::new(VecModel::from(dns_list)),
                    exe_hint: r.exe_hint.clone().into(),
                    matcher_detail: matcher_detail(&r.matcher).into(),
                    expanded: self.expanded_id.as_deref() == Some(id_str.as_str()),
                    adv_open: self.adv_open.contains(&id_str),
                    busy,
                    deleting,
                    first_class,
                    awareness_level,
                    detector_name: detector_name.into(),
                    playtime_enabled,
                    playtime_active,
                    playtime_running: status.is_some_and(|s| s.is_running),
                    playtime_chip_state: chip_state,
                    playtime_sub_meta: sub_meta.into(),
                    playtime_remaining_pct: remaining_pct,
                    playtime_budget_mode: budget_mode,
                    playtime_daily_hours: daily_h.into(),
                    playtime_weekly_hours: weekly_h.into(),
                    playtime_custom_expr: custom_expr.into(),
                    playtime_custom_summary: custom_summary.into(),
                    playtime_custom_error: custom_error,
                    playtime_wait_match: wait_match,
                    playtime_used_label: used_label.into(),
                    playtime_live_telemetry: live_telemetry.into(),
                }
            })
            .collect();
        win.set_rules(ModelRc::new(VecModel::from(rule_items)));

        // Blocked events model
        let blocked_items: Vec<BlockedEventItem> = snap
            .blocked_events
            .iter()
            .map(|ev| {
                let exe_path_ref = (!ev.path.is_empty()).then_some(Path::new(ev.path.as_str()));
                let (icon, has_icon) = self.resolve_icon(&AppIconRequest {
                    exe_path: exe_path_ref,
                    exe_name: (!ev.exe.is_empty()).then_some(ev.exe.as_str()),
                    app_name: Some(ev.app_name.as_str()),
                    steam_app_id: None,
                });
                BlockedEventItem {
                    id: ev.id.to_string().into(),
                    app_name: ev.app_name.clone().into(),
                    icon,
                    has_icon,
                    initials: initials_for(&ev.app_name).into(),
                    avatar_color: avatar_color_for(&ev.app_name),
                    relative_time: format_relative_time(ev.timestamp).into(),
                    destination: ev.destination.clone().into(),
                    is_steam_community: ev.is_steam_community,
                    allowing: self.allowing_blocked == Some(ev.id),
                }
            })
            .collect();
        win.set_blocked_events(ModelRc::new(VecModel::from(blocked_items)));

        self.sync_picker();
    }

    fn resolve_icon(&self, req: &AppIconRequest<'_>) -> (Image, bool) {
        let key = format!(
            "{}|{}|{}|{:?}",
            req.exe_path
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            req.exe_name.unwrap_or_default(),
            req.app_name.unwrap_or_default(),
            req.steam_app_id
        );

        if let Some(cached) = self.icon_cache.borrow().get(&key) {
            return match cached {
                Some(img) => (img.clone(), true),
                None => (Image::default(), false),
            };
        }

        let loaded = crate::elevate::resolve_app_icon(req).and_then(app_icon_to_slint_image);
        self.icon_cache.borrow_mut().insert(key, loaded.clone());
        match loaded {
            Some(img) => (img, true),
            None => (Image::default(), false),
        }
    }

    fn is_already_allowed(
        &self,
        exe: &str,
        path: Option<&str>,
        steam_app_id: Option<u32>,
    ) -> bool {
        let Some(snap) = &self.snapshot else {
            return false;
        };
        snap.config.rules.iter().any(|r| {
            if let Some(app_id) = steam_app_id {
                if matches!(r.matcher, ExecutableMatcher::SteamGame { app_id: id, .. } if id == app_id)
                {
                    return true;
                }
            }
            if let (Some(p), Some(rule_path)) = (path, r.exe_path.as_deref()) {
                return rule_path.eq_ignore_ascii_case(p);
            }
            if r.exe_path.is_none() {
                return r.exe_hint.eq_ignore_ascii_case(exe);
            }
            false
        })
    }

    fn to_running_item(&self, app: &RunningAppInfo) -> RunningAppItem {
        let already = self.is_already_allowed(&app.exe, Some(&app.path), None);
        let selected = !already && self.selected_key.as_deref() == Some(app.key.as_str());
        let exe_path_ref = (!app.path.is_empty()).then_some(Path::new(app.path.as_str()));
        let (icon, has_icon) = self.resolve_icon(&AppIconRequest {
            exe_path: exe_path_ref,
            exe_name: (!app.exe.is_empty()).then_some(app.exe.as_str()),
            app_name: Some(app.name.as_str()),
            steam_app_id: None,
        });
        RunningAppItem {
            key: app.key.clone().into(),
            name: app.name.clone().into(),
            icon,
            has_icon,
            initials: initials_for(&app.name).into(),
            avatar_color: avatar_color_for(&app.name),
            exe: app.exe.clone().into(),
            path: app.path.clone().into(),
            process_count: app.process_count as i32,
            background: app.background,
            tried_connect: app.tried_connect,
            tried_host: app.tried_host.clone().unwrap_or_default().into(),
            signed: app.signed,
            already_allowed: already,
            selected,
        }
    }

    fn selected_summary(&self) -> Option<SelectedSummary> {
        let key = self.selected_key.as_deref()?;

        if let Some(b) = &self.browsed {
            if b.key == key {
                return Some(SelectedSummary {
                    is_steam: false,
                    name: b.name.clone(),
                    exe: b.exe.clone(),
                    path: b.path.clone(),
                    signed: b.signed,
                    signer: b.signer.clone(),
                    sha256: b.sha256.clone(),
                    app_id: None,
                    install_dir: None,
                });
            }
        }

        if let Some(run) = self.running_apps.iter().find(|a| a.key == key) {
            let norm = run.path.to_ascii_lowercase();
            let verified = self.inspected_by_path.get(&norm);
            let sha256 = verified
                .map(|v| v.sha256.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| run.sha256.clone());
            return Some(SelectedSummary {
                is_steam: false,
                name: run.name.clone(),
                exe: run.exe.clone(),
                path: run.path.clone(),
                signed: verified.map(|v| v.signed).unwrap_or(run.signed),
                signer: verified
                    .map(|v| v.signer.clone())
                    .unwrap_or_else(|| run.signer.clone()),
                sha256,
                app_id: None,
                install_dir: None,
            });
        }

        if let Some(game) = self
            .steam_games
            .iter()
            .find(|g| format!("steam-{}", g.app_id) == key)
        {
            let exe_path = game.exe_path.to_string_lossy().into_owned();
            let norm = exe_path.to_ascii_lowercase();
            let verified = self.inspected_by_path.get(&norm);
            let sha256 = verified
                .map(|v| v.sha256.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| game.sha256.clone());
            return Some(SelectedSummary {
                is_steam: true,
                name: game.name.clone(),
                exe: game.exe_name.clone(),
                path: exe_path,
                signed: verified.map(|v| v.signed).unwrap_or(game.signed),
                signer: verified
                    .map(|v| v.signer.clone())
                    .unwrap_or_else(|| game.signer.clone()),
                sha256,
                app_id: Some(game.app_id),
                install_dir: Some(game.install_dir.to_string_lossy().into_owned()),
            });
        }

        None
    }

    fn sync_picker(&self) {
        let Some(win) = self.window() else { return };
        let q = self.search.trim().to_ascii_lowercase();

        win.set_picker_show_bg(self.show_bg);
        win.set_picker_bg_count(self.running_apps.iter().filter(|a| a.background).count() as i32);
        win.set_picker_loading_running(self.loading_running);
        win.set_picker_loading_steam(self.loading_steam);
        win.set_picker_total_running(self.running_apps.len() as i32);
        win.set_picker_total_steam(self.steam_games.len() as i32);
        win.set_picker_saving(self.saving_rule);

        if let Some(b) = &self.browsed {
            win.set_picker_has_browsed(true);
            win.set_picker_browsed_app(self.to_running_item(b));
        } else {
            win.set_picker_has_browsed(false);
        }

        let mut filtered: Vec<&RunningAppInfo> = self
            .running_apps
            .iter()
            .filter(|a| self.show_bg || !a.background)
            .filter(|a| {
                q.is_empty()
                    || a.name.to_ascii_lowercase().contains(&q)
                    || a.exe.to_ascii_lowercase().contains(&q)
                    || a.signer
                        .as_deref()
                        .map(|s| s.to_ascii_lowercase().contains(&q))
                        .unwrap_or(false)
            })
            .collect();

        filtered.sort_by_key(|a| {
            let already = u8::from(self.is_already_allowed(&a.exe, Some(&a.path), None));
            let not_tried = u8::from(!a.tried_connect);
            (already, not_tried)
        });

        let mut tried = Vec::new();
        let mut other = Vec::new();
        for app in filtered {
            let item = self.to_running_item(app);
            if app.tried_connect && !item.already_allowed {
                tried.push(item);
            } else {
                other.push(item);
            }
        }
        win.set_picker_tried_apps(ModelRc::new(VecModel::from(tried)));
        win.set_picker_other_apps(ModelRc::new(VecModel::from(other)));

        let steam_items: Vec<SteamGameItem> = self
            .steam_games
            .iter()
            .filter(|g| {
                q.is_empty()
                    || g.name.to_ascii_lowercase().contains(&q)
                    || g.exe_name.to_ascii_lowercase().contains(&q)
            })
            .map(|g| {
                let key = format!("steam-{}", g.app_id);
                let exe_path_str = g.exe_path.to_string_lossy().into_owned();
                let already =
                    self.is_already_allowed(&g.exe_name, Some(&exe_path_str), Some(g.app_id));
                let selected = !already && self.selected_key.as_deref() == Some(key.as_str());
                let (icon, has_icon) = self.resolve_icon(&AppIconRequest {
                    exe_path: (!exe_path_str.is_empty()).then_some(g.exe_path.as_path()),
                    exe_name: (!g.exe_name.is_empty()).then_some(g.exe_name.as_str()),
                    app_name: Some(g.name.as_str()),
                    steam_app_id: Some(g.app_id),
                });
                SteamGameItem {
                    key: key.into(),
                    app_id: g.app_id as i32,
                    name: g.name.clone().into(),
                    icon,
                    has_icon,
                    initials: initials_for(&g.name).into(),
                    avatar_color: avatar_color_for(&g.name),
                    exe_name: g.exe_name.clone().into(),
                    exe_path: exe_path_str.into(),
                    signed: g.signed,
                    already_allowed: already,
                    selected,
                }
            })
            .collect();
        win.set_picker_steam_games(ModelRc::new(VecModel::from(steam_items)));

        if let Some(sel) = self.selected_summary() {
            let norm = sel.path.to_ascii_lowercase();
            let inspecting = self.inspecting_path.as_deref() == Some(norm.as_str());
            let (sel_icon, sel_has_icon) = self.resolve_icon(&AppIconRequest {
                exe_path: (!sel.path.is_empty()).then_some(Path::new(sel.path.as_str())),
                exe_name: (!sel.exe.is_empty()).then_some(sel.exe.as_str()),
                app_name: Some(sel.name.as_str()),
                steam_app_id: sel.app_id,
            });
            win.set_picker_has_selection(true);
            win.set_picker_selected_icon(sel_icon);
            win.set_picker_selected_has_icon(sel_has_icon);
            win.set_picker_selected_initials(initials_for(&sel.name).into());
            win.set_picker_selected_avatar_color(avatar_color_for(&sel.name));
            win.set_picker_selected_name(sel.name.into());
            win.set_picker_selected_path(sel.path.into());
            win.set_picker_selected_signed(sel.signed);
            win.set_picker_selected_signer(sel.signer.unwrap_or_default().into());
            win.set_picker_selected_verified(!sel.sha256.is_empty());
            win.set_picker_inspecting(inspecting);
            win.set_picker_inspect_error(self.inspect_error.clone().unwrap_or_default().into());
        } else {
            win.set_picker_has_selection(false);
            win.set_picker_selected_has_icon(false);
            win.set_picker_inspecting(false);
            win.set_picker_inspect_error(SharedString::default());
        }
    }

    // ---------- Actions ----------

    fn refresh_snapshot(&mut self) {
        self.refresh_snapshot_opts(false);
    }

    fn refresh_snapshot_opts(&mut self, silent: bool) {
        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        let target_peer_id = self.backend.active_remote_peer().map(|p| p.id);
        self.backend.spawn(async move {
            let res = backend.get_snapshot().await;
            let presence = backend.check_saved_peers_presence().await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    if !presence.is_empty() {
                        c.peer_presence = presence;
                    }
                    // Ignore stale responses if the user switched devices while this request was in flight.
                    if c.backend.active_remote_peer().map(|p| p.id) != target_peer_id {
                        return;
                    }
                    match res {
                        Ok(snap) => {
                            c.snapshot = Some(snap);
                            c.sync_all();
                        }
                        Err(e) => {
                            if !silent {
                                c.show_toast(format!("Service error: {e}"));
                            }
                        }
                    }
                });
            });
        });
    }

    fn handle_tab_selected(&mut self, idx: i32) {
        if let Some(win) = self.window() {
            win.set_active_tab(idx);
        }
        // Refresh snapshot when switching to Blocked so recent events stay up to date
        if idx == 1 {
            self.refresh_snapshot();
        }
    }

    fn handle_toggle_theme(&mut self) {
        let next = !self.theme_dark_pref.get();
        self.theme_dark_pref.set(next);
        if let Some(win) = self.window() {
            win.global::<Theme>().set_is_dark(next);
        }
    }

    fn handle_toggle_lock_btn(&mut self) {
        if self.locking || self.hiding_to_tray {
            return;
        }
        if self.token.is_some() {
            self.handle_lock();
        } else {
            self.open_unlock_modal();
        }
    }

    fn handle_lock(&mut self) {
        if self.locking {
            return;
        }
        self.locking = true;
        self.sync_all();

        let token = self.token.clone();
        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = if let Some(t) = token {
                backend.lock(t).await
            } else {
                Ok(())
            };
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    c.locking = false;
                    match res {
                        Ok(()) => {
                            c.token = None;
                            c.pending_open_allow = false;
                            if let Some(w) = c.window() {
                                if w.get_screen() == 3 {
                                    w.set_screen(2);
                                }
                                w.set_pw_open(false);
                            }
                            c.show_toast("Locked");
                        }
                        Err(e) => c.show_toast(e),
                    }
                    c.sync_all();
                });
            });
        });
    }

    fn handle_close_to_tray(&mut self) {
        if self.hiding_to_tray {
            return;
        }
        self.hiding_to_tray = true;
        let token = self.token.take();
        self.pending_open_allow = false;
        let backend = self.backend.clone();

        if let Some(t) = token {
            self.backend.spawn(async move {
                let _ = backend.lock(t).await;
            });
        }

        if let Some(w) = self.window() {
            if let Some(geo) = capture_geometry(&w) {
                *self.last_geometry.borrow_mut() = Some(geo);
            }
            let _ = w.hide();
        }

        let gen_id = self.gen_id;
        let on_drop = self.on_window_dropped.clone();
        let quit_after_drop = self.close_quits_app;
        let backend_quit = self.backend.clone();
        // Defer dropping the MainWindow & controller to the next event loop turn
        // so we are never dropping a component while inside its own callback stack.
        Timer::single_shot(Duration::ZERO, move || {
            clear_active_controller(gen_id);
            (on_drop)();
            if quit_after_drop {
                backend_quit.deactivate_proxy();
                let _ = slint::quit_event_loop();
            }
        });
    }

    fn handle_submit_unlock(&mut self, password: String, confirm: String) {
        let Some(win) = self.window() else { return };
        if win.get_unlock_busy() {
            return;
        }
        let configured = self
            .snapshot
            .as_ref()
            .map(|s| s.password_configured)
            .unwrap_or(true);

        if !configured {
            if password.len() < 4 {
                win.set_unlock_error("Password must be at least 4 characters.".into());
                return;
            }
            if password != confirm {
                win.set_unlock_error("Passwords do not match.".into());
                return;
            }
        }

        win.set_unlock_error(SharedString::default());
        win.set_unlock_busy(true);

        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.unlock(password).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    if let Some(w) = c.window() {
                        w.set_unlock_busy(false);
                    }
                    match res {
                        Ok(tok) => {
                            c.token = Some(tok);
                            let open_allow = c.pending_open_allow;
                            c.close_unlock_modal();
                            c.show_toast("Unlocked · auto-locks when closed");
                            c.refresh_snapshot();
                            if open_allow {
                                c.enter_allow_sheet();
                            } else {
                                c.sync_all();
                            }
                        }
                        Err(e) => {
                            if let Some(w) = c.window() {
                                w.set_unlock_error(e.into());
                            }
                        }
                    }
                });
            });
        });
    }

    fn sync_setup_preflight(&self, choice_is_full: bool) {
        let Some(win) = self.window() else { return };
        let adv = curb_core::install_check::preflight_advisory(
            self.host_env.account_privilege,
            self.host_env.install_scope,
            choice_is_full,
        );
        let sev = match adv.severity {
            curb_core::install_check::CheckSeverity::Pass => 0,
            curb_core::install_check::CheckSeverity::Warn => 1,
            curb_core::install_check::CheckSeverity::Fail => 2,
        };
        win.set_setup_preflight_severity(sev);
        win.set_setup_preflight_title(adv.title.into());
        win.set_setup_preflight_message(adv.message.into());
        win.set_setup_preflight_requires_continue(adv.requires_continue_anyway);
    }

    fn sync_install_health(&self) {
        let Some(win) = self.window() else { return };
        let snap = self.snapshot.as_ref();
        let expected = curb_core::install_check::infer_expected_mode(&self.host_env, snap);
        let report = curb_core::install_check::evaluate_installation(&self.host_env, snap, expected);
        let overall = match report.overall_severity() {
            curb_core::install_check::CheckSeverity::Pass => 0,
            curb_core::install_check::CheckSeverity::Warn => 1,
            curb_core::install_check::CheckSeverity::Fail => 2,
        };
        let items: Vec<HealthCheckItem> = report
            .items
            .into_iter()
            .map(|item| HealthCheckItem {
                label: item.label.into(),
                severity: match item.severity {
                    curb_core::install_check::CheckSeverity::Pass => 0,
                    curb_core::install_check::CheckSeverity::Warn => 1,
                    curb_core::install_check::CheckSeverity::Fail => 2,
                },
                detail: item.detail.into(),
                remediation: item.remediation.unwrap_or_default().into(),
            })
            .collect();
        win.set_health_overall(overall);
        win.set_health_mode_label(report.expected_mode.display_label().into());
        win.set_health_items(ModelRc::new(VecModel::from(items)));
    }

    fn handle_refresh_install_health(&mut self) {
        self.host_env = crate::elevate::inspect_host_environment();
        self.sync_install_health();
        self.show_toast("Installation health updated");
    }

    fn handle_setup_full(&mut self) {
        let Some(win) = self.window() else { return };
        if win.get_setup_busy() {
            return;
        }
        win.set_setup_error(SharedString::default());
        win.set_setup_busy(true);

        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.setup_full_protection().await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    if let Some(w) = c.window() {
                        w.set_setup_busy(false);
                    }
                    match res {
                        Ok(snap) => {
                            c.host_env = crate::elevate::inspect_host_environment();
                            let needs_admin = !(snap.has_any_admin || snap.password_configured);
                            c.snapshot = Some(snap);
                            if needs_admin {
                                c.admin_onboarding_done = false;
                                if let Some(w) = c.window() {
                                    w.set_setup_error(SharedString::default());
                                    w.set_setup_password(SharedString::default());
                                    w.set_setup_confirm(SharedString::default());
                                    w.set_setup_invite_code(SharedString::default());
                                    w.set_setup_admin_remote(true);
                                }
                                c.sync_all();
                            } else {
                                c.sync_all();
                                c.show_toast("Full Protection active");
                            }
                        }
                        Err(e) => {
                            if let Some(w) = c.window() {
                                w.set_setup_error(e.into());
                            }
                        }
                    }
                });
            });
        });
    }

    fn handle_setup_create_remote_invite(&mut self) {
        let Some(win) = self.window() else { return };
        if win.get_setup_busy() {
            return;
        }
        win.set_setup_error(SharedString::default());
        win.set_setup_busy(true);

        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.create_friend_invite(None).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    if let Some(w) = c.window() {
                        w.set_setup_busy(false);
                        match res {
                            Ok(code) => {
                                w.set_setup_invite_code(code.into());
                            }
                            Err(e) => {
                                w.set_setup_error(e.into());
                            }
                        }
                    }
                });
            });
        });
    }

    fn handle_setup_local_admin(&mut self, password: String, confirm: String) {
        let Some(win) = self.window() else { return };
        if win.get_setup_busy() {
            return;
        }
        if password.len() < 4 {
            win.set_setup_error("Choose a password with at least 4 characters.".into());
            return;
        }
        if password != confirm {
            win.set_setup_error("Passwords do not match.".into());
            return;
        }
        win.set_setup_error(SharedString::default());
        win.set_setup_busy(true);

        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.unlock(password).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    if let Some(w) = c.window() {
                        w.set_setup_busy(false);
                    }
                    match res {
                        Ok(tok) => {
                            c.token = Some(tok);
                            c.admin_onboarding_done = true;
                            if let Some(w) = c.window() {
                                w.set_setup_password(SharedString::default());
                                w.set_setup_confirm(SharedString::default());
                                w.set_screen(2);
                            }
                            c.show_toast("Local admin password set");
                            c.refresh_snapshot();
                        }
                        Err(e) => {
                            if let Some(w) = c.window() {
                                w.set_setup_error(e.into());
                            }
                        }
                    }
                });
            });
        });
    }

    fn handle_setup_finish_admin(&mut self) {
        self.admin_onboarding_done = true;
        if let Some(w) = self.window() {
            w.set_setup_error(SharedString::default());
            w.set_screen(2);
        }
        self.sync_all();
    }

    fn handle_setup_standard(&mut self, password: String, confirm: String) {
        let Some(win) = self.window() else { return };
        if win.get_setup_busy() {
            return;
        }
        if password.len() < 4 {
            win.set_setup_error("Choose a password with at least 4 characters.".into());
            return;
        }
        if password != confirm {
            win.set_setup_error("Passwords do not match.".into());
            return;
        }

        win.set_setup_error(SharedString::default());
        win.set_setup_busy(true);

        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.setup_standard_mode(password).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    if let Some(w) = c.window() {
                        w.set_setup_busy(false);
                    }
                    match res {
                        Ok((tok, snap)) => {
                            c.host_env = crate::elevate::inspect_host_environment();
                            c.token = Some(tok);
                            c.snapshot = Some(snap);
                            c.sync_all();
                            c.show_toast("Standard Mode active");
                        }
                        Err(e) => {
                            if let Some(w) = c.window() {
                                w.set_setup_error(e.into());
                            }
                        }
                    }
                });
            });
        });
    }

    fn toggle_expand(&mut self, id: &str) {
        if self.expanded_id.as_deref() == Some(id) {
            self.expanded_id = None;
        } else {
            self.expanded_id = Some(id.to_string());
        }
        self.sync_all();
    }

    fn toggle_adv(&mut self, id: &str) {
        if self.adv_open.contains(id) {
            self.adv_open.remove(id);
        } else {
            self.adv_open.insert(id.to_string());
        }
        self.sync_all();
    }

    fn mutate_steam<F: FnOnce(&mut SteamPresetConfig)>(&mut self, f: F) {
        let Some(tok) = self.require_token() else {
            return;
        };
        if self.busy_steam {
            return;
        }
        let Some(mut steam) = self.snapshot.as_ref().map(|s| s.config.presets.steam.clone()) else {
            return;
        };
        f(&mut steam);
        self.update_steam_preset(tok, steam, None);
    }

    fn update_steam_preset(
        &mut self,
        tok: String,
        steam: SteamPresetConfig,
        success_toast: Option<&'static str>,
    ) {
        self.busy_steam = true;
        self.sync_all();

        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.update_steam_preset(tok, steam).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    c.busy_steam = false;
                    c.allowing_blocked = None;
                    match res {
                        Ok(snap) => {
                            c.snapshot = Some(snap);
                            if let Some(msg) = success_toast {
                                if let Some(w) = c.window() {
                                    w.set_active_tab(0);
                                }
                                c.show_toast(msg);
                            }
                        }
                        Err(e) => c.show_toast(e),
                    }
                    c.sync_all();
                });
            });
        });
    }

    fn mutate_rule<F: FnOnce(&mut Rule)>(&mut self, id_str: &str, f: F) {
        let Some(tok) = self.require_token() else {
            return;
        };
        let Ok(id) = Uuid::parse_str(id_str) else {
            return;
        };
        if self.busy_rules.contains(&id) || self.deleting_rule == Some(id) {
            return;
        }
        let Some(mut rule) = self
            .snapshot
            .as_ref()
            .and_then(|s| s.config.rules.iter().find(|r| r.id == id))
            .cloned()
        else {
            return;
        };
        f(&mut rule);
        self.upsert_rule(tok, rule, false);
    }

    fn upsert_rule(&mut self, tok: String, rule: Rule, close_sheet_on_ok: bool) {
        let id = rule.id;
        let name = rule.name.clone();
        self.busy_rules.insert(id);
        if close_sheet_on_ok {
            self.saving_rule = true;
        }
        self.sync_all();

        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.upsert_rule(tok, rule).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    c.busy_rules.remove(&id);
                    c.saving_rule = false;
                    match res {
                        Ok(snap) => {
                            c.snapshot = Some(snap);
                            if close_sheet_on_ok {
                                if let Some(w) = c.window() {
                                    w.set_screen(2);
                                    w.set_active_tab(0);
                                }
                            }
                            c.show_toast(format!("Saved {name}"));
                        }
                        Err(e) => c.show_toast(e),
                    }
                    c.sync_all();
                });
            });
        });
    }

    fn add_local_rule(&mut self, rule: Rule, close_sheet_on_ok: bool) {
        let id = rule.id;
        let name = rule.name.clone();
        self.busy_rules.insert(id);
        if close_sheet_on_ok {
            self.saving_rule = true;
        }
        self.sync_all();

        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.add_local_rule(rule).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    c.busy_rules.remove(&id);
                    c.saving_rule = false;
                    match res {
                        Ok(snap) => {
                            c.snapshot = Some(snap);
                            if close_sheet_on_ok {
                                if let Some(w) = c.window() {
                                    w.set_screen(2);
                                    w.set_active_tab(0);
                                }
                            }
                            c.show_toast(format!("Added {name} (off until an admin turns it on)"));
                        }
                        Err(e) => c.show_toast(e),
                    }
                    c.sync_all();
                });
            });
        });
    }

    fn handle_delete_rule(&mut self, id_str: &str) {
        let Some(tok) = self.require_token() else {
            return;
        };
        let Ok(id) = Uuid::parse_str(id_str) else {
            return;
        };
        if self.deleting_rule.is_some() || self.busy_rules.contains(&id) {
            return;
        }
        self.deleting_rule = Some(id);
        self.sync_all();

        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.delete_rule(tok, id).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    c.deleting_rule = None;
                    match res {
                        Ok(snap) => {
                            c.snapshot = Some(snap);
                            c.show_toast("Removed rule");
                        }
                        Err(e) => c.show_toast(e),
                    }
                    c.sync_all();
                });
            });
        });
    }

    fn handle_reapprove_rule(&mut self, id_str: &str) {
        let Some(tok) = self.require_token() else {
            return;
        };
        let Ok(id) = Uuid::parse_str(id_str) else {
            return;
        };
        if self.busy_rules.contains(&id) {
            return;
        }
        self.busy_rules.insert(id);
        self.sync_all();

        let gen_id = self.gen_id;
        let target_peer_id = self.backend.active_remote_peer().map(|p| p.id);
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.reapprove_rule(tok, id).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    c.busy_rules.remove(&id);
                    if c.backend.active_remote_peer().map(|p| p.id) != target_peer_id {
                        c.sync_all();
                        return;
                    }
                    match res {
                        Ok(snap) => {
                            c.snapshot = Some(snap);
                            c.show_toast("Re-approved updated app");
                        }
                        Err(e) => c.show_toast(e),
                    }
                    c.sync_all();
                });
            });
        });
    }

    fn open_add_domain_prompt(&mut self, id_str: &str) {
        if self.require_token().is_none() {
            return;
        }
        let Ok(id) = Uuid::parse_str(id_str) else {
            return;
        };
        let Some(win) = self.window() else { return };
        self.prompt_purpose = PromptPurpose::AddDomain(id);
        win.set_prompt_title("Add Allowed Website".into());
        win.set_prompt_description(
            "Allow this app to connect to a specific domain or wildcard pattern.".into(),
        );
        win.set_prompt_placeholder("*.example.com".into());
        win.set_prompt_submit_label("Add".into());
        win.set_prompt_busy_label("Saving…".into());
        win.set_prompt_mono(true);
        win.set_prompt_value(SharedString::default());
        win.set_prompt_error(SharedString::default());
        win.set_prompt_busy(false);
        win.set_prompt_open(true);
        win.invoke_focus_prompt();
    }

    fn handle_remove_domain(&mut self, id_str: &str, idx: i32) {
        if idx < 0 {
            return;
        }
        let idx = idx as usize;
        self.mutate_rule(id_str, |r| {
            let mut list = r.network.dns_whitelist.clone().unwrap_or_default();
            if idx < list.len() {
                list.remove(idx);
            }
            r.network.dns_whitelist = if list.is_empty() { None } else { Some(list) };
        });
    }

    fn handle_allow_blocked(&mut self, id_str: &str) {
        if self.backend.active_remote_peer().is_some() {
            self.show_toast("Remote admins cannot view or add blocked apps");
            return;
        }
        if self.allowing_blocked.is_some() {
            return;
        }
        let Ok(id) = Uuid::parse_str(id_str) else {
            return;
        };
        let Some((ev, steam)) = self.snapshot.as_ref().and_then(|s| {
            let ev = s.blocked_events.iter().find(|e| e.id == id)?.clone();
            Some((ev, s.config.presets.steam.clone()))
        }) else {
            return;
        };

        if ev.is_steam_community {
            let Some(tok) = self.require_token() else {
                return;
            };
            self.allowing_blocked = Some(ev.id);
            let mut next_steam = steam;
            next_steam.enabled = true;
            next_steam.community_and_workshop = true;
            self.update_steam_preset(tok, next_steam, Some("Enabled Steam Community"));
            return;
        }

        if !ev.path.is_empty() {
            self.allowing_blocked = Some(ev.id);
            self.sync_all();
            let path = ev.path;
            let gen_id = self.gen_id;
            let backend = self.backend.clone();
            self.backend.spawn(async move {
                let res = backend.inspect_executable(path).await;
                let _ = slint::invoke_from_event_loop(move || {
                    with_controller(gen_id, |c| {
                        c.allowing_blocked = None;
                        c.sync_all();
                        match res {
                            Ok(identity) => {
                                let pre = identity_to_running_app(identity);
                                c.enter_allow_sheet_with(Some(pre));
                            }
                            Err(e) => {
                                c.show_toast(format!("Could not read file: {e}"));
                                c.enter_allow_sheet_with(None);
                            }
                        }
                    });
                });
            });
            return;
        }

        self.open_allow_sheet();
    }

    // ---------- Settings Actions ----------

    fn handle_set_mode(&mut self, mode_idx: i32) {
        let Some(tok) = self.require_token() else {
            return;
        };
        if self.pending_mode.is_some() {
            return;
        }
        let (mode, toast_msg) = match mode_idx {
            0 => (EnforcementMode::Enforcing, "Protection on"),
            1 => (
                EnforcementMode::PausedUntil {
                    until: Utc::now() + ChronoDuration::minutes(15),
                },
                "Paused for 15 minutes",
            ),
            _ => (EnforcementMode::Disabled, "Protection off"),
        };

        self.pending_mode = Some(mode_idx);
        self.sync_all();

        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.set_mode(tok, mode).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    c.pending_mode = None;
                    match res {
                        Ok(snap) => {
                            c.snapshot = Some(snap);
                            c.show_toast(toast_msg);
                        }
                        Err(e) => c.show_toast(e),
                    }
                    c.sync_all();
                });
            });
        });
    }

    fn mutate_baseline<F: FnOnce(&mut BaselinePolicy)>(&mut self, f: F) {
        let Some(tok) = self.require_token() else {
            return;
        };
        if self.busy_baseline {
            return;
        }
        let Some(mut baseline) = self.snapshot.as_ref().map(|s| s.config.baseline.clone()) else {
            return;
        };
        f(&mut baseline);
        self.busy_baseline = true;
        self.sync_all();

        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.update_baseline(tok, baseline).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    c.busy_baseline = false;
                    match res {
                        Ok(snap) => c.snapshot = Some(snap),
                        Err(e) => c.show_toast(e),
                    }
                    c.sync_all();
                });
            });
        });
    }

    fn handle_upgrade_to_full(&mut self) {
        let Some(win) = self.window() else { return };
        if win.get_upgrading() {
            return;
        }
        let was_full = self
            .snapshot
            .as_ref()
            .is_some_and(|s| s.protection_tier == ProtectionTier::FullService);
        win.set_upgrading(true);

        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.setup_full_protection().await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    if let Some(w) = c.window() {
                        w.set_upgrading(false);
                    }
                    match res {
                        Ok(snap) => {
                            c.host_env = crate::elevate::inspect_host_environment();
                            let needs_admin = !(snap.has_any_admin || snap.password_configured);
                            c.snapshot = Some(snap);
                            c.sync_all();
                            c.show_toast(if was_full {
                                "Background service updated"
                            } else if needs_admin {
                                "Upgraded · add a friend admin in Settings"
                            } else {
                                "Upgraded to Full Protection"
                            });
                            if needs_admin {
                                if let Some(w) = c.window() {
                                    w.set_active_tab(2);
                                }
                            }
                        }
                        Err(e) => c.show_toast(e),
                    }
                });
            });
        });
    }

    fn handle_uninstall_service(&mut self) {
        if self.require_token().is_none() {
            return;
        }
        let Some(win) = self.window() else { return };
        if win.get_uninstalling() {
            return;
        }
        win.set_uninstalling(true);

        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.uninstall_full_protection().await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    if let Some(w) = c.window() {
                        w.set_uninstalling(false);
                    }
                    match res {
                        Ok(()) => {
                            c.token = None;
                            c.refresh_snapshot();
                            c.show_toast("System service removed");
                        }
                        Err(e) => c.show_toast(e),
                    }
                });
            });
        });
    }

    fn handle_check_for_updates(&mut self) {
        let Some(win) = self.window() else { return };
        if win.get_update_checking() || win.get_update_applying() {
            return;
        }
        win.set_update_checking(true);
        win.set_update_status_text("Checking GitHub releases…".into());

        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.check_for_update().await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    let Some(w) = c.window() else { return };
                    w.set_update_checking(false);
                    match res {
                        Ok(info) => {
                            w.set_update_available(info.update_available);
                            w.set_update_latest_version(info.latest_version.clone().into());
                            if info.update_available {
                                w.set_update_status_text(
                                    format!(
                                        "New tagged release available: {} (v{})",
                                        info.tag_name, info.latest_version
                                    )
                                    .into(),
                                );
                            } else {
                                w.set_update_status_text(
                                    format!("Up to date (v{}).", info.current_version).into(),
                                );
                            }
                        }
                        Err(e) => {
                            w.set_update_available(false);
                            w.set_update_status_text(format!("Update check failed: {e}").into());
                        }
                    }
                });
            });
        });
    }

    fn handle_apply_update(&mut self) {
        let Some(win) = self.window() else { return };
        if win.get_update_applying() || win.get_update_checking() {
            return;
        }
        win.set_update_applying(true);
        win.set_update_status_text("Downloading and verifying release…".into());

        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.apply_update().await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    let Some(w) = c.window() else { return };
                    w.set_update_applying(false);
                    match res {
                        Ok(new_version) => {
                            w.set_update_available(false);
                            w.set_update_restart_required(true);
                            w.set_update_status_text(
                                format!(
                                    "Updated to v{new_version}. Restart Curb to launch the new version."
                                )
                                .into(),
                            );
                            c.show_toast(format!("Updated Curb to v{new_version}"));
                        }
                        Err(e) => {
                            w.set_update_status_text(format!("Update failed: {e}").into());
                            c.show_toast(e);
                        }
                    }
                });
            });
        });
    }

    fn handle_restart_after_update(&mut self) {
        if let Ok(exe) = std::env::current_exe() {
            if std::process::Command::new(&exe).spawn().is_ok() {
                std::process::exit(0);
            }
        }
        self.show_toast("Please close and reopen Curb to finish updating.");
    }

    fn handle_toggle_pw_form(&mut self) {
        if self.require_token().is_none() {
            return;
        }
        let Some(win) = self.window() else { return };
        let next = !win.get_pw_open();
        win.set_pw_error(SharedString::default());
        win.set_pw_current(SharedString::default());
        win.set_pw_new(SharedString::default());
        win.set_pw_confirm(SharedString::default());
        win.set_pw_show(false);
        win.set_pw_open(next);
    }

    fn handle_change_password(&mut self, current: String, next: String, confirm: String) {
        let Some(tok) = self.require_token() else {
            return;
        };
        let Some(win) = self.window() else { return };
        if win.get_pw_busy() {
            return;
        }
        let configured = self
            .snapshot
            .as_ref()
            .map(|s| s.password_configured)
            .unwrap_or(true);

        if configured && current.is_empty() {
            win.set_pw_error("Enter your current Curb password.".into());
            return;
        }
        if next.len() < 4 {
            win.set_pw_error("New password must be at least 4 characters.".into());
            return;
        }
        if next != confirm {
            win.set_pw_error("New passwords do not match.".into());
            return;
        }

        win.set_pw_error(SharedString::default());
        win.set_pw_busy(true);

        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.change_password(tok, current, next).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    if let Some(w) = c.window() {
                        w.set_pw_busy(false);
                        match res {
                            Ok(()) => {
                                w.set_pw_current(SharedString::default());
                                w.set_pw_new(SharedString::default());
                                w.set_pw_confirm(SharedString::default());
                                w.set_pw_show(false);
                                w.set_pw_open(false);
                                c.refresh_snapshot();
                                c.show_toast("Curb password updated");
                            }
                            Err(e) => w.set_pw_error(e.into()),
                        }
                    }
                });
            });
        });
    }

    // ---------- Allow App Picker Actions ----------

    fn open_allow_sheet(&mut self) {
        if self.backend.active_remote_peer().is_some() {
            self.show_toast("Remote admins cannot add apps — have the user add them locally");
            return;
        }
        self.enter_allow_sheet();
    }

    fn enter_allow_sheet(&mut self) {
        self.enter_allow_sheet_with(None);
    }

    fn enter_allow_sheet_with(&mut self, preselected: Option<RunningAppInfo>) {
        self.search.clear();
        self.selected_key = preselected.as_ref().map(|p| p.key.clone());
        self.browsed = preselected;
        self.inspect_error = None;
        self.inspecting_path = None;
        self.saving_rule = false;

        if let Some(win) = self.window() {
            win.set_picker_tab(0);
            win.set_picker_search(SharedString::default());
            win.set_picker_adv_open(false);
            win.set_picker_allow_tcp(true);
            win.set_picker_allow_udp(true);
            win.set_picker_sub_policy(1);
            win.set_picker_force_hash(false);
            win.set_picker_dns_text(SharedString::default());
            win.set_screen(3);
        }
        self.sync_picker();
        self.refresh_picker_sources();
    }

    fn close_allow_sheet(&mut self) {
        if let Some(win) = self.window() {
            win.set_screen(2);
        }
    }

    fn refresh_picker_sources(&mut self) {
        self.refresh_running_apps();
        self.refresh_steam_games();
    }

    fn refresh_running_apps(&mut self) {
        self.running_req_id += 1;
        let req_id = self.running_req_id;
        self.loading_running = true;
        self.sync_picker();

        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.list_running_apps().await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    if c.running_req_id != req_id {
                        return;
                    }
                    c.loading_running = false;
                    match res {
                        Ok(apps) => c.running_apps = apps,
                        Err(e) => c.show_toast(format!("Could not list running apps: {e}")),
                    }
                    c.sync_picker();
                });
            });
        });
    }

    fn refresh_steam_games(&mut self) {
        self.steam_req_id += 1;
        let req_id = self.steam_req_id;
        self.loading_steam = true;
        self.sync_picker();

        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.list_steam_games().await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    if c.steam_req_id != req_id {
                        return;
                    }
                    c.loading_steam = false;
                    match res {
                        Ok(games) => c.steam_games = games,
                        Err(e) => c.show_toast(format!("Could not scan Steam games: {e}")),
                    }
                    c.sync_picker();
                });
            });
        });
    }

    fn select_picker_entry(&mut self, key: String) {
        self.selected_key = Some(key);
        self.inspect_error = None;
        if let Some(sel) = self.selected_summary() {
            if sel.sha256.is_empty() {
                self.ensure_verified(sel.path);
            } else {
                self.inspect_req_id += 1;
                self.inspecting_path = None;
                self.sync_picker();
            }
        } else {
            self.sync_picker();
        }
    }

    fn retry_inspect_selected(&mut self) {
        if let Some(sel) = self.selected_summary() {
            let norm = sel.path.to_ascii_lowercase();
            self.inspected_by_path.remove(&norm);
            self.ensure_verified(sel.path);
        }
    }

    fn ensure_verified(&mut self, path: String) {
        let norm = path.to_ascii_lowercase();
        if self.inspected_by_path.contains_key(&norm) {
            self.inspect_error = None;
            self.sync_picker();
            return;
        }
        self.inspect_req_id += 1;
        let req_id = self.inspect_req_id;
        self.inspecting_path = Some(norm.clone());
        self.inspect_error = None;
        self.sync_picker();

        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.inspect_executable(path).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    if c.inspect_req_id == req_id {
                        c.inspecting_path = None;
                    }
                    match res {
                        Ok(id) => {
                            let info = identity_to_running_app(id);
                            c.inspected_by_path.insert(norm, info);
                        }
                        Err(e) => {
                            if c.inspect_req_id == req_id {
                                c.inspect_error = Some("Could not verify executable on disk.".into());
                            }
                            c.show_toast(format!("Could not read file: {e}"));
                        }
                    }
                    c.sync_picker();
                });
            });
        });
    }

    fn open_browse_prompt(&mut self) {
        let Some(win) = self.window() else { return };
        if win.get_picker_browsing() || self.saving_rule {
            return;
        }
        self.prompt_purpose = PromptPurpose::BrowseExe;
        win.set_prompt_title("Add Executable by Path".into());
        let (prompt_desc, prompt_placeholder) = crate::elevate::exe_path_prompt();
        win.set_prompt_description(prompt_desc.into());
        win.set_prompt_placeholder(prompt_placeholder.into());
        win.set_prompt_submit_label("Inspect File".into());
        win.set_prompt_busy_label("Inspecting…".into());
        win.set_prompt_mono(true);
        win.set_prompt_value(SharedString::default());
        win.set_prompt_error(SharedString::default());
        win.set_prompt_busy(false);
        win.set_prompt_open(true);
        win.invoke_focus_prompt();
    }

    fn handle_submit_prompt(&mut self, raw: String) {
        let Some(win) = self.window() else { return };
        if win.get_prompt_busy() {
            return;
        }
        let purpose = self.prompt_purpose.clone();
        match purpose {
            PromptPurpose::None => {}
            PromptPurpose::AddDomain(rule_id) => {
                let cleaned = raw.trim().to_string();
                if cleaned.is_empty() {
                    win.set_prompt_error("Please enter a website pattern.".into());
                    return;
                }
                self.close_prompt_modal();
                self.mutate_rule(&rule_id.to_string(), |r| {
                    let mut list = r.network.dns_whitelist.clone().unwrap_or_default();
                    list.push(cleaned);
                    r.network.dns_whitelist = Some(list);
                });
            }
            PromptPurpose::BrowseExe => {
                let cleaned = raw.trim().trim_matches('"').trim().to_string();
                if cleaned.is_empty() {
                    win.set_prompt_error("Please enter the full path to an executable.".into());
                    return;
                }
                win.set_prompt_error(SharedString::default());
                win.set_prompt_busy(true);
                win.set_picker_browsing(true);

                let gen_id = self.gen_id;
                let backend = self.backend.clone();
                self.backend.spawn(async move {
                    let res = backend.inspect_executable(cleaned).await;
                    let _ = slint::invoke_from_event_loop(move || {
                        with_controller(gen_id, |c| {
                            if let Some(w) = c.window() {
                                w.set_prompt_busy(false);
                                w.set_picker_browsing(false);
                            }
                            match res {
                                Ok(id) => {
                                    let info = identity_to_running_app(id);
                                    c.selected_key = Some(info.key.clone());
                                    c.browsed = Some(info);
                                    c.inspect_error = None;
                                    c.close_prompt_modal();
                                    c.sync_picker();
                                }
                                Err(_) => {
                                    if let Some(w) = c.window() {
                                        w.set_prompt_error(
                                            "Could not read that executable. Check the path and try again.".into(),
                                        );
                                    }
                                }
                            }
                        });
                    });
                });
            }
            PromptPurpose::RenameDevice => {
                let cleaned = raw.trim().to_string();
                if cleaned.is_empty() {
                    win.set_prompt_error("Please enter a device name.".into());
                    return;
                }
                win.set_prompt_error(SharedString::default());
                win.set_prompt_busy(true);
                let token = self.token.clone();
                let gen_id = self.gen_id;
                let backend = self.backend.clone();
                self.backend.spawn(async move {
                    let res = backend.rename_active_device(token, cleaned).await;
                    let _ = slint::invoke_from_event_loop(move || {
                        with_controller(gen_id, |c| {
                            if let Some(w) = c.window() {
                                w.set_prompt_busy(false);
                            }
                            match res {
                                Ok(name) => {
                                    c.close_prompt_modal();
                                    c.show_toast(format!("Renamed device to {name}"));
                                    c.refresh_snapshot();
                                }
                                Err(e) => {
                                    if let Some(w) = c.window() {
                                        w.set_prompt_error(e.into());
                                    }
                                }
                            }
                        });
                    });
                });
            }
            PromptPurpose::ConnectInviteUri => {
                let uri = raw.trim().to_string();
                if let Err(e) = curb_core::sync::ParsedInviteInput::parse(&uri) {
                    win.set_prompt_error(e.to_string().into());
                    return;
                }
                self.open_prompt_modal(
                    PromptPurpose::ConnectInviteName { uri },
                    "Your Name",
                    "Shown in your friend's Curb admin list.",
                    "e.g. Alex",
                    "Next",
                    "Next…",
                    false,
                    "",
                );
            }
            PromptPurpose::ConnectInviteName { uri } => {
                let name = raw.trim().to_string();
                if name.is_empty() {
                    win.set_prompt_error("Please enter your name.".into());
                    return;
                }
                self.open_prompt_modal(
                    PromptPurpose::ConnectInvitePassword { uri, name },
                    "Set Your Admin Password",
                    "Choose a password you'll use to unlock your friend's Curb settings.",
                    "At least 4 characters",
                    "Connect",
                    "Connecting…",
                    false,
                    "",
                );
            }
            PromptPurpose::ConnectInvitePassword { uri, name } => {
                let password = raw.trim().to_string();
                if password.len() < 4 {
                    win.set_prompt_error("Password must be at least 4 characters.".into());
                    return;
                }
                win.set_prompt_error(SharedString::default());
                win.set_prompt_busy(true);
                let gen_id = self.gen_id;
                let backend = self.backend.clone();
                self.backend.spawn(async move {
                    let res = backend.connect_with_invite(uri, name, password).await;
                    let _ = slint::invoke_from_event_loop(move || {
                        with_controller(gen_id, |c| {
                            if let Some(w) = c.window() {
                                w.set_prompt_busy(false);
                            }
                            match res {
                                Ok((peer, pending_offline)) => {
                                    c.token = None;
                                    c.close_prompt_modal();
                                    if pending_offline {
                                        c.show_toast(format!(
                                            "Invite claimed · activates when {} comes online",
                                            peer.name
                                        ));
                                    } else {
                                        c.show_toast(format!("Connected to {}", peer.name));
                                    }
                                    c.refresh_snapshot();
                                }
                                Err(e) => {
                                    if let Some(w) = c.window() {
                                        w.set_prompt_error(e.into());
                                    }
                                }
                            }
                        });
                    });
                });
            }
            PromptPurpose::ShowInviteUri => {
                self.close_prompt_modal();
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn open_prompt_modal(
        &mut self,
        purpose: PromptPurpose,
        title: &str,
        description: &str,
        placeholder: &str,
        submit_label: &str,
        busy_label: &str,
        mono: bool,
        initial_value: &str,
    ) {
        let Some(win) = self.window() else { return };
        self.prompt_purpose = purpose;
        win.set_prompt_title(title.into());
        win.set_prompt_description(description.into());
        win.set_prompt_placeholder(placeholder.into());
        win.set_prompt_submit_label(submit_label.into());
        win.set_prompt_busy_label(busy_label.into());
        win.set_prompt_mono(mono);
        win.set_prompt_value(initial_value.into());
        win.set_prompt_error(SharedString::default());
        win.set_prompt_busy(false);
        win.set_prompt_open(true);
        win.invoke_focus_prompt();
    }

    fn handle_select_device(&mut self, id: &str) {
        if id == "local" {
            self.backend.set_active_remote_peer(None);
        } else if let Ok(uuid) = Uuid::parse_str(id) {
            self.backend.set_active_remote_peer(Some(uuid));
        }
        // Each device has its own independent lock session and relay configuration.
        self.token = None;
        if let Some(win) = self.window() {
            win.set_relay_url(SharedString::default());
            if self.backend.active_remote_peer().is_some() {
                if win.get_active_tab() == 1 {
                    win.set_active_tab(0);
                }
                if win.get_screen() == 3 {
                    win.set_screen(2);
                }
            }
        }
        self.refresh_snapshot();
    }

    fn handle_disconnect_remote_device(&mut self) {
        let Some(removed) = self.backend.disconnect_active_remote_peer() else {
            return;
        };
        self.token = None;
        if let Some(win) = self.window() {
            win.set_relay_url(SharedString::default());
            win.set_active_tab(0);
        }
        self.show_toast(format!("Disconnected from {}", removed.name));
        self.refresh_snapshot();
    }

    fn handle_connect_friend_clicked(&mut self) {
        self.open_prompt_modal(
            PromptPurpose::ConnectInviteUri,
            "Connect to a Friend",
            "Enter the one-time invite code or curb:// link from your friend's Curb app.",
            "K7M4-QP9X-2N8V-R5JT",
            "Next",
            "Next…",
            true,
            "",
        );
    }

    fn handle_rename_device_clicked(&mut self) {
        let is_remote = self.backend.active_remote_peer().is_some();
        if !is_remote && self.token.is_none() {
            self.open_unlock_modal();
            return;
        }
        let current = self
            .window()
            .map(|w| w.get_active_device_name().to_string())
            .unwrap_or_else(|| "This PC".into());
        self.open_prompt_modal(
            PromptPurpose::RenameDevice,
            "Rename Device",
            if is_remote {
                "Choose a friendly name for your friend's device."
            } else {
                "Choose a name shown on synced devices and in friends' Curb apps."
            },
            "e.g. Jordan's PC",
            "Save",
            "Saving…",
            false,
            &current,
        );
    }

    fn handle_add_friend_admin_clicked(&mut self) {
        let has_any_admin = self
            .snapshot
            .as_ref()
            .map(|s| s.has_any_admin || s.password_configured)
            .unwrap_or(true);
        let tok = if has_any_admin {
            let Some(t) = self.require_token() else {
                return;
            };
            Some(t)
        } else {
            self.token.clone()
        };
        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.create_friend_invite(tok).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| match res {
                    Ok(uri) => {
                        c.open_prompt_modal(
                            PromptPurpose::ShowInviteUri,
                            "One-Time Friend Invite",
                            "Send this one-time code to your friend (valid 24 hours, works even if this PC goes offline). They'll set their own password.",
                            "",
                            "Done",
                            "Done",
                            true,
                            &uri,
                        );
                    }
                    Err(e) => c.show_toast(e),
                });
            });
        });
    }

    fn handle_remove_local_password(&mut self) {
        let Some(tok) = self.require_token() else {
            return;
        };
        let Some(win) = self.window() else { return };
        if win.get_pw_busy() {
            return;
        }
        win.set_pw_error(SharedString::default());
        win.set_pw_busy(true);

        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.remove_local_password(tok).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    if let Some(w) = c.window() {
                        w.set_pw_busy(false);
                    }
                    match res {
                        Ok(snap) => {
                            if let Some(w) = c.window() {
                                w.set_pw_open(false);
                                w.set_pw_current(SharedString::default());
                                w.set_pw_new(SharedString::default());
                                w.set_pw_confirm(SharedString::default());
                                w.set_pw_error(SharedString::default());
                            }
                            c.snapshot = Some(snap);
                            c.sync_all();
                            c.show_toast("Local password removed · managed by friend admins");
                        }
                        Err(e) => {
                            if let Some(w) = c.window() {
                                w.set_pw_error(e.into());
                            }
                        }
                    }
                });
            });
        });
    }

    fn handle_remove_friend_admin(&mut self, id: &str) {
        let Some(tok) = self.require_token() else {
            return;
        };
        let Ok(admin_id) = Uuid::parse_str(id) else {
            return;
        };
        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.remove_admin(tok, admin_id).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| match res {
                    Ok(_) => {
                        c.show_toast("Removed friend admin");
                        c.refresh_snapshot();
                    }
                    Err(e) => c.show_toast(e),
                });
            });
        });
    }

    fn handle_save_relay_config(&mut self, relay_url: String, encrypted_backup: bool) {
        let Some(tok) = self.require_token() else {
            return;
        };
        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend
                .set_relay_config(tok, relay_url, encrypted_backup)
                .await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| match res {
                    Ok(_) => {
                        c.show_toast("Saved sync settings");
                        c.refresh_snapshot();
                    }
                    Err(e) => c.show_toast(e),
                });
            });
        });
    }

    fn handle_retry_relay_connection(&mut self) {
        let gen_id = self.gen_id;
        let backend = self.backend.clone();
        self.backend.spawn(async move {
            let res = backend.retry_relay_connection().await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| match res {
                    Ok(_) => {
                        c.show_toast("Retrying relay connection…");
                        c.refresh_snapshot();
                    }
                    Err(e) => c.show_toast(e),
                });
            });
        });
    }

    fn handle_confirm_allow(&mut self) {
        if self.backend.active_remote_peer().is_some() {
            self.show_toast("Remote admins cannot add apps — have the user add them locally");
            return;
        }
        let Some(win) = self.window() else { return };
        let Some(sel) = self.selected_summary() else {
            return;
        };
        if sel.sha256.is_empty() || self.saving_rule || self.inspecting_path.is_some() {
            return;
        }

        let allow_tcp = win.get_picker_allow_tcp();
        let allow_udp = win.get_picker_allow_udp();
        let sub_policy = int_to_subprocess(win.get_picker_sub_policy());
        let force_hash = win.get_picker_force_hash();
        let dns_raw = win.get_picker_dns_text().to_string();
        let dns_list: Vec<String> = dns_raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let use_signed = sel.signed && !force_hash && sel.signer.is_some();

        let matcher = if sel.is_steam {
            if let (Some(app_id), Some(install_dir)) = (sel.app_id, sel.install_dir) {
                ExecutableMatcher::SteamGame {
                    app_id,
                    install_dir,
                    verification: if use_signed {
                        VerificationMethod::Signature {
                            subject_cn: sel.signer.clone().unwrap(),
                            issuer_cn: None,
                            product_name: None,
                            original_filename: Some(sel.exe.clone()),
                        }
                    } else {
                        VerificationMethod::Hash {
                            sha256: sel.sha256.clone(),
                            filename_hint: sel.exe.clone(),
                        }
                    },
                }
            } else {
                ExecutableMatcher::Hash {
                    sha256: sel.sha256.clone(),
                    filename_hint: sel.exe.clone(),
                }
            }
        } else if use_signed {
            ExecutableMatcher::Signature {
                subject_cn: sel.signer.clone().unwrap(),
                issuer_cn: None,
                product_name: None,
                original_filename: Some(sel.exe.clone()),
            }
        } else {
            ExecutableMatcher::Hash {
                sha256: sel.sha256.clone(),
                filename_hint: sel.exe.clone(),
            }
        };

        let is_unlocked = self.token.is_some();
        let rule = Rule {
            id: Uuid::new_v4(),
            name: sel.name,
            enabled: is_unlocked,
            matcher,
            network: NetworkPolicy {
                allow_tcp,
                allow_udp,
                dns_whitelist: if dns_list.is_empty() {
                    None
                } else {
                    Some(dns_list)
                },
            },
            subprocesses: sub_policy,
            exe_hint: sel.exe,
            exe_path: Some(sel.path),
            playtime_limit: None,
            created_at: Utc::now(),
        };

        if let Some(tok) = self.token.clone() {
            self.upsert_rule(tok, rule, true);
        } else {
            self.add_local_rule(rule, true);
        }
    }

    fn handle_toggle_global_playtime_limits(&mut self) {
        let Some(tok) = self.require_token() else {
            return;
        };
        let next_enabled = self
            .snapshot
            .as_ref()
            .map(|s| !s.config.playtime_limits_enabled)
            .unwrap_or(true);
        let backend = self.backend.clone();
        let gen_id = self.gen_id;
        self.backend.spawn(async move {
            let res = backend
                .set_playtime_limits_enabled(tok, next_enabled)
                .await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| match res {
                    Ok(snap) => {
                        c.snapshot = Some(snap);
                        c.sync_all();
                    }
                    Err(e) => c.show_toast(&e),
                });
            });
        });
    }

    fn handle_connect_xbox_live(&mut self) {
        let Some(tok) = self.require_token() else {
            return;
        };
        let mut accounts = self
            .snapshot
            .as_ref()
            .map(|s| s.config.presence_accounts.clone())
            .unwrap_or_default();
        if let Some(win) = self.window() {
            win.set_xbox_busy(true);
        }
        let backend = self.backend.clone();
        let gen_id = self.gen_id;
        self.backend.spawn(async move {
            let auth_res = curb_games::auth::connect_xbox_live().await;
            let save_res = match auth_res {
                Ok(xbox) => {
                    let label = xbox
                        .gamertag
                        .clone()
                        .unwrap_or_else(|| "Xbox Live".to_string());
                    accounts.xbox_xuid = Some(xbox.xuid);
                    accounts.xbox_gamertag = xbox.gamertag;
                    accounts.xbox_refresh_token = Some(xbox.refresh_token);
                    accounts.xbox_xsts_token = Some(xbox.xsts_header);
                    accounts.xbox_xsts_expires_at = xbox.xsts_expires_at;
                    backend
                        .set_presence_accounts(tok, accounts)
                        .await
                        .map(|snap| (snap, label))
                }
                Err(e) => Err(e),
            };
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    if let Some(win) = c.window() {
                        win.set_xbox_busy(false);
                    }
                    match save_res {
                        Ok((snap, label)) => {
                            c.snapshot = Some(snap);
                            c.sync_all();
                            c.show_toast(&format!("Connected Xbox Live as {label}"));
                        }
                        Err(e) => c.show_toast(&e),
                    }
                });
            });
        });
    }

    fn handle_disconnect_xbox_live(&mut self) {
        let Some(tok) = self.require_token() else {
            return;
        };
        let mut accounts = self
            .snapshot
            .as_ref()
            .map(|s| s.config.presence_accounts.clone())
            .unwrap_or_default();
        accounts.xbox_xuid = None;
        accounts.xbox_gamertag = None;
        accounts.xbox_refresh_token = None;
        accounts.xbox_xsts_token = None;
        accounts.xbox_xsts_expires_at = None;
        let backend = self.backend.clone();
        let gen_id = self.gen_id;
        self.backend.spawn(async move {
            let res = backend.set_presence_accounts(tok, accounts).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| match res {
                    Ok(snap) => {
                        c.snapshot = Some(snap);
                        c.sync_all();
                        c.show_toast("Disconnected Xbox Live");
                    }
                    Err(e) => c.show_toast(&e),
                });
            });
        });
    }

    fn handle_connect_steam(&mut self) {
        let Some(tok) = self.require_token() else {
            return;
        };
        let mut accounts = self
            .snapshot
            .as_ref()
            .map(|s| s.config.presence_accounts.clone())
            .unwrap_or_default();
        if let Some(win) = self.window() {
            win.set_steam_busy(true);
        }
        let backend = self.backend.clone();
        let gen_id = self.gen_id;
        self.backend.spawn(async move {
            let auth_res = curb_games::auth::connect_steam().await;
            let save_res = match auth_res {
                Ok(steam) => {
                    let label = steam
                        .display_name
                        .clone()
                        .unwrap_or_else(|| "Steam".to_string());
                    accounts.steam_id64 = Some(steam.steam_id64);
                    accounts.steam_display_name = steam.display_name;
                    backend
                        .set_presence_accounts(tok, accounts)
                        .await
                        .map(|snap| (snap, label))
                }
                Err(e) => Err(e),
            };
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    if let Some(win) = c.window() {
                        win.set_steam_busy(false);
                    }
                    match save_res {
                        Ok((snap, label)) => {
                            c.snapshot = Some(snap);
                            c.sync_all();
                            c.show_toast(&format!("Connected Steam as {label}"));
                        }
                        Err(e) => c.show_toast(&e),
                    }
                });
            });
        });
    }

    fn handle_disconnect_steam(&mut self) {
        let Some(tok) = self.require_token() else {
            return;
        };
        let mut accounts = self
            .snapshot
            .as_ref()
            .map(|s| s.config.presence_accounts.clone())
            .unwrap_or_default();
        accounts.steam_id64 = None;
        accounts.steam_display_name = None;
        let backend = self.backend.clone();
        let gen_id = self.gen_id;
        self.backend.spawn(async move {
            let res = backend.set_presence_accounts(tok, accounts).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| match res {
                    Ok(snap) => {
                        c.snapshot = Some(snap);
                        c.sync_all();
                        c.show_toast("Disconnected Steam");
                    }
                    Err(e) => c.show_toast(&e),
                });
            });
        });
    }

    fn handle_connect_discord(&mut self, user_id: String) {
        let Some(tok) = self.require_token() else {
            return;
        };
        let mut accounts = self
            .snapshot
            .as_ref()
            .map(|s| s.config.presence_accounts.clone())
            .unwrap_or_default();
        let base_url = accounts.discord_lanyard_base_url.clone();
        if let Some(win) = self.window() {
            win.set_discord_busy(true);
        }
        let backend = self.backend.clone();
        let gen_id = self.gen_id;
        self.backend.spawn(async move {
            let auth_res =
                curb_games::auth::connect_discord_lanyard(&user_id, base_url.as_deref()).await;
            let save_res = match auth_res {
                Ok(discord) => {
                    let label = discord
                        .display_name
                        .clone()
                        .unwrap_or_else(|| discord.user_id.clone());
                    accounts.discord_user_id = Some(discord.user_id);
                    accounts.discord_username = discord.display_name;
                    backend
                        .set_presence_accounts(tok, accounts)
                        .await
                        .map(|snap| (snap, label))
                }
                Err(e) => Err(e),
            };
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| {
                    if let Some(win) = c.window() {
                        win.set_discord_busy(false);
                    }
                    match save_res {
                        Ok((snap, label)) => {
                            c.snapshot = Some(snap);
                            c.sync_all();
                            c.show_toast(&format!("Connected Discord as {label}"));
                        }
                        Err(e) => c.show_toast(&e),
                    }
                });
            });
        });
    }

    fn handle_disconnect_discord(&mut self) {
        let Some(tok) = self.require_token() else {
            return;
        };
        let mut accounts = self
            .snapshot
            .as_ref()
            .map(|s| s.config.presence_accounts.clone())
            .unwrap_or_default();
        accounts.discord_user_id = None;
        accounts.discord_username = None;
        let backend = self.backend.clone();
        let gen_id = self.gen_id;
        self.backend.spawn(async move {
            let res = backend.set_presence_accounts(tok, accounts).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| match res {
                    Ok(snap) => {
                        c.snapshot = Some(snap);
                        c.sync_all();
                        c.show_toast("Disconnected Discord");
                    }
                    Err(e) => c.show_toast(&e),
                });
            });
        });
    }

    fn handle_reset_all_playtime_limits(&mut self) {
        let Some(tok) = self.require_token() else {
            return;
        };
        let backend = self.backend.clone();
        let gen_id = self.gen_id;
        self.backend.spawn(async move {
            let res = backend.reset_all_playtime_limits(tok).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| match res {
                    Ok(snap) => {
                        c.snapshot = Some(snap);
                        c.sync_all();
                    }
                    Err(e) => c.show_toast(&e),
                });
            });
        });
    }

    fn handle_reset_rule_playtime(&mut self, id_str: &str) {
        let Some(tok) = self.require_token() else {
            return;
        };
        let Ok(rule_id) = Uuid::parse_str(id_str) else {
            return;
        };
        let backend = self.backend.clone();
        let gen_id = self.gen_id;
        self.backend.spawn(async move {
            let res = backend.reset_playtime_limit(tok, rule_id).await;
            let _ = slint::invoke_from_event_loop(move || {
                with_controller(gen_id, |c| match res {
                    Ok(snap) => {
                        c.snapshot = Some(snap);
                        c.sync_all();
                    }
                    Err(e) => c.show_toast(&e),
                });
            });
        });
    }
}

fn format_playtime_secs(secs: u64) -> String {
    let mins = (secs + 59) / 60;
    if mins == 0 {
        return "0m".into();
    }
    let h = mins / 60;
    let m = mins % 60;
    if h > 0 && m > 0 {
        format!("{h}h {m}m")
    } else if h > 0 {
        format!("{h}h")
    } else {
        format!("{m}m")
    }
}

fn format_hours_compact(hours: f32) -> String {
    if (hours.fract()).abs() < 0.01 {
        format!("{}", hours.round() as u32)
    } else {
        format!("{hours:.1}")
    }
}

fn format_custom_policy_summary(policy: &curb_core::playtime::CustomBudgetPolicy) -> String {
    let mut parts = Vec::new();
    for cap in &policy.caps {
        let dur = format_playtime_secs((cap.minutes as u64) * 60);
        let win = match cap.window {
            curb_core::playtime::CapWindow::Daily => "day".to_string(),
            curb_core::playtime::CapWindow::Weekly => "week".to_string(),
            curb_core::playtime::CapWindow::RollingHours { hours } => format!("{hours}h"),
        };
        parts.push(format!("≤ {dur} / {win}"));
    }
    if !policy.exempt_weekdays.is_empty() {
        let names: Vec<&str> = policy
            .exempt_weekdays
            .iter()
            .filter_map(|&d| match d {
                0 => Some("Sun"),
                1 => Some("Mon"),
                2 => Some("Tue"),
                3 => Some("Wed"),
                4 => Some("Thu"),
                5 => Some("Fri"),
                6 => Some("Sat"),
                _ => None,
            })
            .collect();
        parts.push(format!("Exempt: {}", names.join(", ")));
    }
    parts.join(" AND ")
}

fn identity_to_running_app(id: BinaryIdentity) -> RunningAppInfo {
    let fallback_name = id
        .filename
        .strip_suffix(".exe")
        .or_else(|| id.filename.strip_suffix(".EXE"))
        .unwrap_or(&id.filename)
        .to_string();
    let signed = id.signature.as_ref().map(|s| s.trusted).unwrap_or(false);
    let signer = id.signature.map(|s| s.subject_cn);
    RunningAppInfo {
        key: format!("browse-{}", id.path.to_ascii_lowercase()),
        name: id.product_name.unwrap_or(fallback_name),
        exe: id.filename,
        path: id.path,
        process_count: 1,
        background: false,
        tried_connect: false,
        tried_host: None,
        signed,
        signer,
        sha256: id.sha256,
    }
}

fn format_offline_since(last_seen: Option<chrono::DateTime<Utc>>) -> String {
    let Some(ts) = last_seen else {
        return "Offline".into();
    };
    let secs = (Utc::now() - ts).num_seconds().max(0);
    if secs < 60 {
        "Offline · just now".into()
    } else if secs < 3600 {
        format!("Offline · {}m ago", secs / 60)
    } else if secs < 86_400 {
        format!("Offline · {}h ago", secs / 3600)
    } else {
        format!("Offline · {}d ago", secs / 86_400)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initials_and_avatar_colors_match_expected() {
        assert_eq!(initials_for("Obsidian"), "OB");
        assert_eq!(initials_for("Deep Rock Galactic"), "DR");
        assert_eq!(initials_for("  Prism Launcher "), "PL");
        let _ = avatar_color_for("Obsidian");
    }

    #[test]
    fn steam_summary_formats_toggles() {
        let off = SteamPresetConfig {
            enabled: false,
            store_and_library: true,
            community_and_workshop: true,
            friends_and_voice: true,
        };
        assert_eq!(steam_summary(&off), "Blocked");

        let on = SteamPresetConfig {
            enabled: true,
            store_and_library: true,
            community_and_workshop: false,
            friends_and_voice: true,
        };
        assert_eq!(steam_summary(&on), "Downloads · Store · Friends");
    }

    #[test]
    fn subprocess_policy_roundtrip() {
        for p in [
            SubprocessPolicy::Disabled,
            SubprocessPolicy::SameSignerOrDir,
            SubprocessPolicy::AnyExceptRestricted,
        ] {
            assert_eq!(int_to_subprocess(subprocess_to_int(p)), p);
        }
    }
}
