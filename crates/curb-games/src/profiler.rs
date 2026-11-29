use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::PresenceSnapshot;

/// User-labeled state during an interactive `curb-cli profile` presence session.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ProfileState {
    Idle,
    Lobby,
    Searching,
    Playing,
    PostGame,
}

impl ProfileState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Lobby => "lobby",
            Self::Searching => "searching",
            Self::Playing => "playing",
            Self::PostGame => "post_game",
        }
    }
}

/// Timestamped user transition event recorded when pressing a hotkey in `curb-cli profile`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StateTransition {
    pub timestamp_utc: DateTime<Utc>,
    pub elapsed_secs: f64,
    pub state: ProfileState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// One presence sample tagged with the active user-labeled state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProfileSample {
    pub elapsed_secs: f64,
    pub state: ProfileState,
    pub presence: PresenceSnapshot,
}

/// Summary of observed Steam / Discord / Xbox Live presence strings for a state.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatePresenceSummary {
    pub sample_count: usize,
    pub steam_rich_presence: BTreeSet<String>,
    pub steam_game_servers: BTreeSet<String>,
    #[serde(default)]
    pub steam_lobby_ids: BTreeSet<String>,
    pub discord_status: BTreeSet<String>,
    pub xbox_rich_presence: BTreeSet<String>,
}

/// Analysis comparing `Playing` vs `Lobby`/`Idle` presence to determine whether a game
/// can be made confidently match-aware.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PresenceProfileReport {
    pub can_be_match_aware: bool,
    pub steam_distinct: bool,
    pub discord_distinct: bool,
    pub xbox_live_distinct: bool,
    pub lobby: StatePresenceSummary,
    pub playing: StatePresenceSummary,
    pub verdict: String,
}

/// Complete presence profiling session exported to JSON by `curb-cli profile`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSession {
    pub version: u32,
    pub app_id: u32,
    pub game_name: String,
    pub os: String,
    pub started_utc: DateTime<Utc>,
    pub pre_guard_secs: f64,
    pub post_guard_secs: f64,
    pub transitions: Vec<StateTransition>,
    pub samples: Vec<ProfileSample>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<PresenceProfileReport>,
}

impl ProfileSession {
    pub fn new(app_id: u32, game_name: String, pre_guard_secs: f64, post_guard_secs: f64) -> Self {
        Self {
            version: 2,
            app_id,
            game_name,
            os: std::env::consts::OS.to_string(),
            started_utc: Utc::now(),
            pre_guard_secs,
            post_guard_secs,
            transitions: Vec::new(),
            samples: Vec::new(),
            report: None,
        }
    }

    pub fn record_transition(&mut self, elapsed_secs: f64, state: ProfileState, note: Option<String>) {
        self.transitions.push(StateTransition {
            timestamp_utc: Utc::now(),
            elapsed_secs,
            state,
            note,
        });
    }

    pub fn add_sample(&mut self, elapsed_secs: f64, presence: PresenceSnapshot) {
        let state = self
            .transitions
            .last()
            .map(|t| t.state)
            .unwrap_or(ProfileState::Idle);
        self.samples.push(ProfileSample {
            elapsed_secs,
            state,
            presence,
        });
    }

    /// Evaluates whether Steam API, Discord Rich Presence, or Xbox Live exposes distinct,
    /// non-overlapping presence signals between `Playing` and `Lobby`/`Idle`.
    pub fn analyze(&mut self) -> PresenceProfileReport {
        let mut lobby = StatePresenceSummary::default();
        let mut playing = StatePresenceSummary::default();

        for s in &self.samples {
            if self.is_in_guard_band(s.elapsed_secs) {
                continue;
            }
            let target = match s.state {
                ProfileState::Playing => &mut playing,
                ProfileState::Lobby | ProfileState::Idle | ProfileState::PostGame | ProfileState::Searching => {
                    &mut lobby
                }
            };
            record_presence_into(target, &s.presence);
        }

        let steam_distinct = has_distinct_signal(&playing.steam_rich_presence, &lobby.steam_rich_presence)
            || has_distinct_signal(&playing.steam_game_servers, &lobby.steam_game_servers)
            || has_distinct_signal(&playing.steam_lobby_ids, &lobby.steam_lobby_ids);
        let discord_distinct = has_distinct_signal(&playing.discord_status, &lobby.discord_status);
        let xbox_live_distinct = has_distinct_signal(&playing.xbox_rich_presence, &lobby.xbox_rich_presence);

        let can_be_match_aware = steam_distinct || discord_distinct || xbox_live_distinct;
        let verdict = if can_be_match_aware {
            let mut sources = Vec::new();
            if steam_distinct {
                sources.push("Steam API");
            }
            if discord_distinct {
                sources.push("Discord Rich Presence");
            }
            if xbox_live_distinct {
                sources.push("Xbox Live");
            }
            format!(
                "Can be made match-aware via: {}.",
                sources.join(", ")
            )
        } else {
            "Cannot be made match-aware — no distinct Steam API, Discord Rich Presence, or Xbox Live signal observed between Lobby and Playing. This game will use Overtime Debt mode.".into()
        };

        let report = PresenceProfileReport {
            can_be_match_aware,
            steam_distinct,
            discord_distinct,
            xbox_live_distinct,
            lobby,
            playing,
            verdict,
        };
        self.report = Some(report.clone());
        report
    }

    fn is_in_guard_band(&self, elapsed: f64) -> bool {
        for (idx, tr) in self.transitions.iter().enumerate() {
            if idx == 0 && tr.elapsed_secs < 0.5 {
                continue;
            }
            let delta = elapsed - tr.elapsed_secs;
            if delta >= -self.pre_guard_secs && delta <= self.post_guard_secs {
                return true;
            }
        }
        false
    }
}

fn record_presence_into(summary: &mut StatePresenceSummary, snap: &PresenceSnapshot) {
    summary.sample_count += 1;
    if let Some(st) = &snap.steam {
        if let Some(rp) = &st.rich_presence {
            summary.steam_rich_presence.insert(rp.clone());
        }
        if let Some(ip) = &st.game_server_ip {
            summary.steam_game_servers.insert(ip.clone());
        }
        if let Some(lobby) = &st.lobby_steam_id {
            summary.steam_lobby_ids.insert(lobby.clone());
        }
    }
    if let Some(dc) = &snap.discord {
        let combined = match (&dc.details, &dc.state) {
            (Some(d), Some(s)) => Some(format!("{d} — {s}")),
            (Some(d), None) => Some(d.clone()),
            (None, Some(s)) => Some(s.clone()),
            (None, None) => None,
        };
        if let Some(text) = combined {
            summary.discord_status.insert(text);
        }
    }
    if let Some(xb) = &snap.xbox_live {
        if let Some(rp) = &xb.rich_presence {
            summary.xbox_rich_presence.insert(rp.clone());
        }
    }
}

fn has_distinct_signal(playing: &BTreeSet<String>, lobby: &BTreeSet<String>) -> bool {
    !playing.is_empty() && playing.difference(lobby).next().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SteamPresence;

    #[test]
    fn profile_report_requires_distinct_presence_to_be_match_aware() {
        let mut session = ProfileSession::new(976_730, "Halo MCC".into(), 0.0, 0.0);
        session.record_transition(0.0, ProfileState::Lobby, None);
        let mut lobby_snap = PresenceSnapshot::empty(976_730);
        lobby_snap.steam = Some(SteamPresence {
            rich_presence: Some("Main Menu".into()),
            ..Default::default()
        });
        session.add_sample(5.0, lobby_snap);

        session.record_transition(10.0, ProfileState::Playing, None);
        let mut play_snap = PresenceSnapshot::empty(976_730);
        play_snap.steam = Some(SteamPresence {
            rich_presence: Some("Halo 3 - Team Slayer on Guardian".into()),
            ..Default::default()
        });
        session.add_sample(15.0, play_snap);

        let rep = session.analyze();
        assert!(rep.can_be_match_aware);
        assert!(rep.steam_distinct);
    }

    #[test]
    fn profile_report_rejects_game_without_presence_signals() {
        let mut session = ProfileSession::new(4_178_190, "Astro Party EX".into(), 0.0, 0.0);
        session.record_transition(0.0, ProfileState::Lobby, None);
        session.add_sample(5.0, PresenceSnapshot::empty(4_178_190));
        session.record_transition(10.0, ProfileState::Playing, None);
        session.add_sample(15.0, PresenceSnapshot::empty(4_178_190));

        let rep = session.analyze();
        assert!(!rep.can_be_match_aware);
        assert!(rep.verdict.contains("Cannot be made match-aware"));
    }

    #[test]
    fn profile_analysis_respects_guard_bands_and_rejects_overlapping_signals() {
        let mut session = ProfileSession::new(976_730, "Halo MCC".into(), 3.0, 3.0);
        // Sample before any transition defaults to Idle.
        session.add_sample(0.1, PresenceSnapshot::empty(976_730));
        assert_eq!(session.samples[0].state, ProfileState::Idle);

        session.record_transition(0.0, ProfileState::Lobby, None);
        let mut shared = PresenceSnapshot::empty(976_730);
        shared.steam = Some(SteamPresence {
            rich_presence: Some("In Game".into()),
            ..Default::default()
        });
        session.add_sample(5.0, shared.clone());

        // Transition to Playing at t=20s (guard band: 17s..23s).
        session.record_transition(20.0, ProfileState::Playing, None);

        // Distinct Xbox Live presence INSIDE the guard band must be trimmed out!
        let mut guarded = PresenceSnapshot::empty(976_730);
        guarded.xbox_live = Some(crate::XboxLivePresence {
            rich_presence: Some("Halo 3: Team Slayer".into()),
            ..Default::default()
        });
        session.add_sample(21.0, guarded);

        // Outside guard band, only the overlapping Steam string is observed -> not distinct.
        session.add_sample(25.0, shared);

        let rep = session.analyze();
        assert!(!rep.can_be_match_aware);
        assert!(!rep.xbox_live_distinct);
        assert!(!rep.steam_distinct);
    }

    #[test]
    fn profile_analysis_detects_distinct_discord_and_xbox_signals() {
        let mut session = ProfileSession::new(976_730, "Halo MCC".into(), 0.0, 0.0);
        session.record_transition(0.0, ProfileState::Lobby, None);
        let mut lobby = PresenceSnapshot::empty(976_730);
        lobby.discord = Some(crate::DiscordPresence {
            details: Some("Menus".into()),
            ..Default::default()
        });
        session.add_sample(2.0, lobby);

        session.record_transition(10.0, ProfileState::Playing, None);
        let mut play = PresenceSnapshot::empty(976_730);
        play.discord = Some(crate::DiscordPresence {
            details: Some("Halo 3".into()),
            state: Some("In Match".into()),
            ..Default::default()
        });
        play.xbox_live = Some(crate::XboxLivePresence {
            rich_presence: Some("Team Slayer on Guardian".into()),
            ..Default::default()
        });
        session.add_sample(15.0, play);

        let rep = session.analyze();
        assert!(rep.can_be_match_aware);
        assert!(rep.discord_distinct);
        assert!(rep.xbox_live_distinct);
        assert!(!rep.steam_distinct);
        assert!(rep.verdict.contains("Discord Rich Presence"));
        assert!(rep.verdict.contains("Xbox Live"));
    }

    #[test]
    fn profile_analysis_tracks_steam_lobby_ids_and_game_server_ips() {
        let mut session = ProfileSession::new(4_178_190, "Astro Party EX".into(), 0.0, 0.0);
        session.record_transition(0.0, ProfileState::Idle, None);
        let mut menu_snap = PresenceSnapshot::empty(4_178_190);
        menu_snap.steam = Some(SteamPresence {
            app_id: Some(4_178_190),
            game_name: Some("Astro Party EX".into()),
            ..Default::default()
        });
        session.add_sample(2.0, menu_snap);

        session.record_transition(10.0, ProfileState::Playing, None);
        let mut lobby_snap = PresenceSnapshot::empty(4_178_190);
        lobby_snap.steam = Some(SteamPresence {
            app_id: Some(4_178_190),
            game_name: Some("Astro Party EX".into()),
            lobby_steam_id: Some("109775240961234567".into()),
            game_server_ip: Some("203.0.113.42:27015".into()),
            ..Default::default()
        });
        session.add_sample(15.0, lobby_snap);

        let rep = session.analyze();
        assert!(rep.can_be_match_aware);
        assert!(rep.steam_distinct);
        assert!(rep.lobby.steam_lobby_ids.is_empty());
        assert!(rep.playing.steam_lobby_ids.contains("109775240961234567"));
        assert!(rep.playing.steam_game_servers.contains("203.0.113.42:27015"));
    }
}
