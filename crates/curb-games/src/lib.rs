pub mod auth;
pub mod presence;
pub mod process;
pub mod profiler;
pub mod titles;

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

pub use presence::{
    DiscordPresence, PresenceConfig, PresencePoller, PresenceSnapshot, SteamPresence,
    XboxLivePresence,
};

/// High-level multiplayer match state inferred strictly from official presence APIs
/// (Steam API / Rich Presence, Discord Rich Presence, or Xbox Live Presence).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MatchState {
    /// Player is confidently inside an active match.
    InMatch,
    /// Player is confidently in menus, lobby, matchmaking search, or post-game screen.
    LobbyOrMenu,
    /// Presence APIs did not provide a confident signal; Curb falls back to Overtime Debt.
    Unknown,
}

/// Which presence source produced a [`MatchDetection`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PresenceSource {
    SteamRichPresence,
    SteamGameServer,
    DiscordRichPresence,
    XboxLivePresence,
    None,
}

/// Output of a single [`MatchStateDetector::detect`] evaluation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MatchDetection {
    pub state: MatchState,
    pub source: PresenceSource,
    /// Human-readable explanation shown in Advanced diagnostics.
    pub reason: String,
    /// Recommended debounce duration (seconds) before treating `LobbyOrMenu` as match-ended.
    pub end_debounce_secs: u64,
}

/// Static metadata describing a match-aware game plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstClassGameInfo {
    pub app_id: u32,
    pub title: &'static str,
    pub plugin_name: &'static str,
    pub signal_summary: &'static str,
    pub default_max_overtime_minutes: u32,
    pub exe_hints: &'static [&'static str],
}

/// Plugin trait implemented by each match-aware title that exposes confident
/// match state via Steam API, Discord Rich Presence, or Xbox Live Presence.
pub trait MatchStateDetector: Send + Sync {
    fn info(&self) -> FirstClassGameInfo;

    /// Evaluate current match state from Steam / Discord / Xbox Live presence.
    /// Must return [`MatchState::Unknown`] whenever presence is missing or ambiguous.
    fn detect(&mut self, presence: &PresenceSnapshot) -> MatchDetection;

    /// Reset internal state when the game process exits.
    fn reset(&mut self);
}

/// Registry of compiled-in match-aware titles (only titles with verified Steam / Discord / Xbox Live presence).
pub struct DetectorRegistry {
    detectors: HashMap<u32, Box<dyn MatchStateDetector>>,
}

impl Default for DetectorRegistry {
    fn default() -> Self {
        let mut reg = Self {
            detectors: HashMap::new(),
        };
        for detector in titles::builtin_detectors() {
            reg.register(detector);
        }
        reg
    }
}

impl DetectorRegistry {
    pub fn register(&mut self, detector: Box<dyn MatchStateDetector>) {
        let app_id = detector.info().app_id;
        self.detectors.insert(app_id, detector);
    }

    pub fn is_first_class(&self, app_id: u32) -> bool {
        self.detectors.contains_key(&app_id)
    }

    pub fn info(&self, app_id: u32) -> Option<FirstClassGameInfo> {
        self.detectors.get(&app_id).map(|d| d.info())
    }

    pub fn get_mut(&mut self, app_id: u32) -> Option<&mut Box<dyn MatchStateDetector>> {
        self.detectors.get_mut(&app_id)
    }

    pub fn all_info(&self) -> Vec<FirstClassGameInfo> {
        let mut out: Vec<_> = self.detectors.values().map(|d| d.info()).collect();
        out.sort_by_key(|i| i.app_id);
        out
    }

    /// Resolves a CLI game name alias (e.g. `"halo"`, `"mcc"`) or numeric Steam AppID.
    pub fn resolve_app_id(&self, query: &str) -> Option<(u32, String)> {
        let q = query.trim();
        if let Ok(id) = q.parse::<u32>() {
            let name = self
                .info(id)
                .map(|i| i.title.to_string())
                .unwrap_or_else(|| format!("Steam App {id}"));
            return Some((id, name));
        }

        let lower = q.to_ascii_lowercase();
        if lower == "halo" || lower == "mcc" || lower.contains("master chief") {
            return Some((
                titles::halo_mcc::APP_ID_HALO_MCC,
                "Halo: The Master Chief Collection".into(),
            ));
        }

        for info in self.all_info() {
            if info.title.to_ascii_lowercase().contains(&lower) {
                return Some((info.app_id, info.title.to_string()));
            }
        }
        None
    }
}
