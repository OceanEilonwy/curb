use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use curb_core::presets::PresetHost;
use curb_core::steam::discover_steam_games_with;
use curb_games::process::find_matching_pids;
use curb_games::profiler::{ProfileSession, ProfileState};
use curb_games::{DetectorRegistry, PresenceConfig, PresencePoller, PresenceSnapshot};
use curb_preset_steam::SteamPresetPlugin;

pub struct ProfileArgs {
    pub game: String,
    pub no_launch: bool,
    pub output: Option<PathBuf>,
    pub pre_guard_secs: f64,
    pub post_guard_secs: f64,
}

fn parse_profile_state(input: &str) -> Option<ProfileState> {
    match input.trim().to_ascii_lowercase().as_str() {
        "menu" | "m" | "idle" => Some(ProfileState::Idle),
        "lobby" | "l" => Some(ProfileState::Lobby),
        "searching" | "search" => Some(ProfileState::Searching),
        "playing" | "p" | "match" => Some(ProfileState::Playing),
        "post" | "postgame" | "post_game" => Some(ProfileState::PostGame),
        _ => None,
    }
}

pub fn run_profile(args: ProfileArgs, host: &dyn PresetHost) {
    let registry = DetectorRegistry::default();
    let Some((app_id, resolved_name)) = registry.resolve_app_id(&args.game) else {
        eprintln!(
            "Could not resolve game '{}'. Pass a Steam AppID (e.g. 976730, 4178190) or alias ('halo', 'astro').",
            args.game
        );
        std::process::exit(1);
    };

    let steam_root = SteamPresetPlugin::find_steam_root(host);
    let discovered = steam_root
        .as_deref()
        .and_then(|r| {
            discover_steam_games_with(
                r,
                |p| host.is_executable(p),
                |p| host.peek_binary(p),
            )
            .ok()
        })
        .and_then(|games| games.into_iter().find(|g| g.app_id == app_id));

    let game_name = discovered
        .as_ref()
        .map(|g| g.name.clone())
        .unwrap_or(resolved_name);
    let install_dir = discovered.as_ref().map(|g| g.install_dir.clone());

    let mut exe_hints_owned: Vec<String> = Vec::new();
    if let Some(info) = registry.info(app_id) {
        for &h in info.exe_hints {
            exe_hints_owned.push(h.to_string());
        }
    }
    if let Some(disc) = &discovered {
        if !exe_hints_owned
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&disc.exe_name))
        {
            exe_hints_owned.push(disc.exe_name.clone());
        }
    }

    let presence_cfg = PresenceConfig::from_env_and_steam(steam_root.as_deref());

    println!("============================================================");
    println!(" Curb Presence Profiler (Steam / Discord / Xbox Live)");
    println!("============================================================");
    println!(" Game         : {game_name} (AppID {app_id})");
    println!(
        " Steam ID64   : {}",
        presence_cfg
            .steam_id64
            .map(|id| id.to_string())
            .unwrap_or_else(|| "(not found — set CURB_STEAM_ID64)".into())
    );
    println!(
        " Steam Key    : {}",
        if presence_cfg.steam_api_key.is_some() {
            "configured (CURB_STEAM_API_KEY)"
        } else {
            "not set (using public Steam miniprofile Rich Presence)"
        }
    );
    println!(
        " Discord ID   : {}",
        presence_cfg
            .discord_user_id
            .as_deref()
            .unwrap_or("(not set — set CURB_DISCORD_USER_ID)")
    );
    println!(
        " Xbox Live    : {}",
        if presence_cfg.xbox_xuid.is_some()
            && (presence_cfg.xbox_xsts_token.is_some() || presence_cfg.xbox_api_key.is_some())
        {
            "configured"
        } else {
            "(not set — set CURB_XBOX_XUID + CURB_XBOX_API_KEY or CURB_XBOX_XSTS_TOKEN)"
        }
    );
    println!("------------------------------------------------------------");

    if !args.no_launch {
        println!("Launching via Steam (steam://rungameid/{app_id})...");
        if let Err(e) = launch_steam_game(app_id) {
            eprintln!("Warning: could not auto-launch Steam game: {e}");
            println!("Please launch {game_name} manually — profiling is already recording.");
        }
    } else {
        println!("Skipping auto-launch (--no-launch).");
    }

    println!();
    println!("Assuming initial state: [LOBBY]");
    println!("As you play, alt-tab back here and type the current state:");
    println!("  lobby    (or l)  - Menus / matchmaking / pre-game or post-game lobby");
    println!("  playing  (or p)  - Actively in a live match");
    println!("  status   (or s)  - Print live Steam / Discord / Xbox Live presence right now");
    println!("  note <text>      - Attach a timestamped note");
    println!("  done     (or q)  - Finish, evaluate match-aware eligibility, and save JSON");
    println!();

    let mut session = ProfileSession::new(
        app_id,
        game_name.clone(),
        args.pre_guard_secs,
        args.post_guard_secs,
    );
    session.record_transition(0.0, ProfileState::Lobby, None);

    let session_arc = Arc::new(Mutex::new(session));
    let latest_snap: Arc<Mutex<Option<PresenceSnapshot>>> = Arc::new(Mutex::new(None));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let started_at = Instant::now();

    let bg_session = session_arc.clone();
    let bg_latest = latest_snap.clone();
    let bg_stop = stop_flag.clone();
    let bg_install_dir = install_dir.clone();
    let bg_hints = exe_hints_owned.clone();
    let bg_cfg = presence_cfg.clone();

    let sampler_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build tokio runtime for presence profiler");
        let mut poller = PresencePoller::new();
        let hint_refs: Vec<&str> = bg_hints.iter().map(|s| s.as_str()).collect();
        let mut announced_found = false;

        while !bg_stop.load(Ordering::Relaxed) {
            let pids = find_matching_pids(bg_install_dir.as_deref(), &hint_refs);
            if !announced_found && !pids.is_empty() {
                announced_found = true;
                println!("\n[detected game process: PID(s) {:?}]", pids);
                print!("curb-profile [lobby]> ");
                let _ = io::stdout().flush();
            }
            let snap = rt.block_on(poller.poll(app_id, pids, &bg_cfg));
            let elapsed = started_at.elapsed().as_secs_f64();
            {
                let mut latest = bg_latest.lock().unwrap();
                *latest = Some(snap.clone());
            }
            {
                let mut sess = bg_session.lock().unwrap();
                sess.add_sample(elapsed, snap);
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    });

    let mut current_state = ProfileState::Lobby;
    let stdin = io::stdin();
    let mut lines = stdin.lock().lines();

    loop {
        print!("curb-profile [{}]> ", current_state.as_str());
        let _ = io::stdout().flush();

        let Some(Ok(line)) = lines.next() else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();

        if matches!(lower.as_str(), "done" | "quit" | "q" | "exit") {
            break;
        }

        if matches!(lower.as_str(), "status" | "s") {
            let elapsed = started_at.elapsed().as_secs_f64();
            let snap_opt = latest_snap.lock().unwrap().clone();
            match snap_opt {
                Some(snap) => {
                    println!(
                        "  t={elapsed:.1}s | state={} | pids={:?}",
                        current_state.as_str(),
                        snap.pids
                    );
                    println!(
                        "    Steam RP     : {:?}",
                        snap.steam.as_ref().and_then(|s| s.rich_presence.as_deref())
                    );
                    println!(
                        "    Steam Lobby  : {:?}",
                        snap.steam.as_ref().and_then(|s| s.lobby_steam_id.as_deref())
                    );
                    println!(
                        "    Steam Server : {:?}",
                        snap.steam.as_ref().and_then(|s| s.game_server_ip.as_deref())
                    );
                    println!(
                        "    Discord      : {:?} / {:?} (party={:?}, size={:?}/{:?})",
                        snap.discord.as_ref().and_then(|d| d.details.as_deref()),
                        snap.discord.as_ref().and_then(|d| d.state.as_deref()),
                        snap.discord.as_ref().and_then(|d| d.party_id.as_deref()),
                        snap.discord.as_ref().and_then(|d| d.party_size),
                        snap.discord.as_ref().and_then(|d| d.party_max)
                    );
                    println!(
                        "    Xbox Live    : {:?}",
                        snap.xbox_live
                            .as_ref()
                            .and_then(|x| x.rich_presence.as_deref())
                    );
                }
                None => println!("  No presence sample collected yet..."),
            }
            continue;
        }

        if let Some(note_text) = trimmed
            .strip_prefix("note ")
            .or_else(|| trimmed.strip_prefix("NOTE "))
        {
            let elapsed = started_at.elapsed().as_secs_f64();
            session_arc.lock().unwrap().record_transition(
                elapsed,
                current_state,
                Some(note_text.trim().to_string()),
            );
            println!("  Recorded note at t={elapsed:.1}s.");
            continue;
        }

        if let Some(new_state) = parse_profile_state(trimmed) {
            let elapsed = started_at.elapsed().as_secs_f64();
            current_state = new_state;
            session_arc
                .lock()
                .unwrap()
                .record_transition(elapsed, new_state, None);
            println!(
                "  Marked state -> [{}] at t={elapsed:.1}s.",
                new_state.as_str().to_uppercase(),
            );
            continue;
        }

        println!("  Unknown command '{trimmed}'. Use: lobby | playing | status | note <text> | done");
    }

    stop_flag.store(true, Ordering::Relaxed);
    let _ = sampler_thread.join();

    let mut final_session = session_arc.lock().unwrap().clone();
    let report = final_session.analyze();

    println!();
    println!("============================================================");
    println!(" Presence Profile Summary: {} (AppID {})", game_name, app_id);
    println!("------------------------------------------------------------");
    println!(" Lobby Steam RP      : {:?}", report.lobby.steam_rich_presence);
    println!(" Playing Steam RP    : {:?}", report.playing.steam_rich_presence);
    println!(" Lobby Steam Lobby   : {:?}", report.lobby.steam_lobby_ids);
    println!(" Playing Steam Lobby : {:?}", report.playing.steam_lobby_ids);
    println!(" Lobby Steam Server  : {:?}", report.lobby.steam_game_servers);
    println!(" Playing Steam Server: {:?}", report.playing.steam_game_servers);
    println!(" Lobby Discord       : {:?}", report.lobby.discord_status);
    println!(" Playing Discord     : {:?}", report.playing.discord_status);
    println!(" Lobby Xbox Live     : {:?}", report.lobby.xbox_rich_presence);
    println!(" Playing Xbox Live   : {:?}", report.playing.xbox_rich_presence);
    println!("------------------------------------------------------------");
    println!(" Verdict: {}", report.verdict);
    println!("============================================================");

    let out_path = args.output.unwrap_or_else(|| {
        let ts = Utc::now().format("%Y%m%d-%H%M%S");
        PathBuf::from(format!("curb-profile-{app_id}-{ts}.json"))
    });

    let payload = serde_json::json!({
        "report": report,
        "session": final_session,
    });
    match write_report(&out_path, &payload) {
        Ok(()) => println!("Saved presence profile to: {}", out_path.display()),
        Err(e) => eprintln!("Failed to save profile JSON: {e}"),
    }
}

fn write_report(path: &Path, value: &serde_json::Value) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
    std::fs::write(path, bytes)
}

fn launch_steam_game(app_id: u32) -> io::Result<()> {
    let url = format!("steam://rungameid/{app_id}");
    #[cfg(windows)]
    {
        Command::new("cmd")
            .args(["/C", "start", "", &url])
            .spawn()?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        Command::new("xdg-open").arg(&url).spawn()?;
        Ok(())
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    {
        let _ = url;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "auto-launch not supported on this OS",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_profile_state_aliases_case_insensitively() {
        assert_eq!(parse_profile_state("menu"), Some(ProfileState::Idle));
        assert_eq!(parse_profile_state("M"), Some(ProfileState::Idle));
        assert_eq!(parse_profile_state("idle"), Some(ProfileState::Idle));
        assert_eq!(parse_profile_state("lobby"), Some(ProfileState::Lobby));
        assert_eq!(parse_profile_state("L"), Some(ProfileState::Lobby));
        assert_eq!(parse_profile_state("searching"), Some(ProfileState::Searching));
        assert_eq!(parse_profile_state("search"), Some(ProfileState::Searching));
        assert_eq!(parse_profile_state("playing"), Some(ProfileState::Playing));
        assert_eq!(parse_profile_state("p"), Some(ProfileState::Playing));
        assert_eq!(parse_profile_state("match"), Some(ProfileState::Playing));
        assert_eq!(parse_profile_state("post"), Some(ProfileState::PostGame));
        assert_eq!(parse_profile_state("post_game"), Some(ProfileState::PostGame));
        assert_eq!(parse_profile_state("  PLAYING  "), Some(ProfileState::Playing));
        assert_eq!(parse_profile_state("unknown"), None);
        assert_eq!(parse_profile_state(""), None);
    }
}
