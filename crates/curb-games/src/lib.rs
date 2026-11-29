pub mod auth;
pub mod presence;
pub mod process;
pub mod profiler;
pub mod titles;

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

pub use curb_core::playtime::AwarenessLevel;
pub use presence::{
    DiscordPresence, PresenceConfig, PresencePoller, PresenceSnapshot, SteamPresence,
    XboxLivePresence,
};

/// High-level game state inferred strictly from official presence APIs
/// (Steam API / Rich Presence, Discord Rich Presence, or Xbox Live Presence).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GameState {
    /// Player is confidently inside an active match.
    Match,
    /// Player is in a multiplayer lobby, party, or matchmaking room.
    Lobby,
    /// Player is confidently in main menus or idle outside of a match/lobby.
    Menu,
    /// Presence APIs did not provide a confident signal; Curb falls back to Overtime Debt.
    Unknown,
}

/// Which presence source produced a [`MatchDetection`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PresenceSource {
    SteamRichPresence,
    SteamGameServer,
    SteamLobby,
    DiscordRichPresence,
    XboxLivePresence,
    None,
}

/// Output of a single [`MatchStateDetector::detect`] evaluation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MatchDetection {
    pub state: GameState,
    pub source: PresenceSource,
    /// Human-readable explanation shown in Advanced diagnostics.
    pub reason: String,
    /// Recommended debounce duration (seconds) before treating a non-protected state as ended.
    pub end_debounce_secs: u64,
}

/// Static metadata describing a presence-backed game detector plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameDetectorInfo {
    pub app_id: u32,
    pub title: &'static str,
    pub plugin_name: &'static str,
    pub awareness: AwarenessLevel,
    pub signal_summary: &'static str,
    pub default_max_overtime_minutes: u32,
    pub exe_hints: &'static [&'static str],
}

/// Plugin trait implemented by each presence-aware title that exposes confident
/// match or lobby state via Steam API, Discord Rich Presence, or Xbox Live Presence.
pub trait MatchStateDetector: Send + Sync {
    fn info(&self) -> GameDetectorInfo;

    /// Evaluate current game state from Steam / Discord / Xbox Live presence.
    /// Must return [`GameState::Unknown`] whenever presence is missing or ambiguous.
    fn detect(&mut self, presence: &PresenceSnapshot) -> MatchDetection;

    /// Reset internal state when the game process exits.
    fn reset(&mut self);
}

/// Registry of compiled-in presence-aware titles (only titles with verified Steam / Discord / Xbox Live presence).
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

    /// Returns `true` when a presence-backed detector (`MatchAware` or `LobbyAware`) is registered.
    pub fn is_first_class(&self, app_id: u32) -> bool {
        self.detectors
            .get(&app_id)
            .is_some_and(|d| d.info().awareness.is_presence_aware())
    }

    /// Returns the static awareness tier for `app_id`, defaulting to [`AwarenessLevel::ProcessOnly`].
    pub fn awareness(&self, app_id: u32) -> AwarenessLevel {
        self.detectors
            .get(&app_id)
            .map(|d| d.info().awareness)
            .unwrap_or(AwarenessLevel::ProcessOnly)
    }

    pub fn info(&self, app_id: u32) -> Option<GameDetectorInfo> {
        self.detectors.get(&app_id).map(|d| d.info())
    }

    pub fn get_mut(&mut self, app_id: u32) -> Option<&mut Box<dyn MatchStateDetector>> {
        self.detectors.get_mut(&app_id)
    }

    pub fn all_info(&self) -> Vec<GameDetectorInfo> {
        let mut out: Vec<_> = self.detectors.values().map(|d| d.info()).collect();
        out.sort_by_key(|i| i.app_id);
        out
    }

    /// Resolves a CLI game name alias (e.g. `"halo"`, `"mcc"`, `"astro"`) or numeric Steam AppID.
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
        if lower == "astro" || lower == "astro party" || lower.contains("astro party") {
            return Some((
                titles::astro_party::APP_ID_ASTRO_PARTY_EX,
                "Astro Party EX".into(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn game_state_serde_roundtrip() {
        for (state, expected) in [
            (GameState::Match, "\"match\""),
            (GameState::Lobby, "\"lobby\""),
            (GameState::Menu, "\"menu\""),
            (GameState::Unknown, "\"unknown\""),
        ] {
            let json = serde_json::to_string(&state).unwrap();
            assert_eq!(json, expected);
            let parsed: GameState = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, state);
        }
    }

    #[test]
    fn registry_registers_match_aware_and_lobby_aware_detectors_and_resolves_aliases() {
        let reg = DetectorRegistry::default();

        let halo = reg
            .info(titles::halo_mcc::APP_ID_HALO_MCC)
            .expect("Halo MCC detector registered");
        assert_eq!(halo.awareness, AwarenessLevel::MatchAware);
        assert!(reg.is_first_class(titles::halo_mcc::APP_ID_HALO_MCC));
        assert_eq!(
            reg.awareness(titles::halo_mcc::APP_ID_HALO_MCC),
            AwarenessLevel::MatchAware
        );

        let astro = reg
            .info(titles::astro_party::APP_ID_ASTRO_PARTY_EX)
            .expect("Astro Party EX detector registered");
        assert_eq!(astro.awareness, AwarenessLevel::LobbyAware);
        assert!(reg.is_first_class(titles::astro_party::APP_ID_ASTRO_PARTY_EX));
        assert_eq!(
            reg.awareness(titles::astro_party::APP_ID_ASTRO_PARTY_EX),
            AwarenessLevel::LobbyAware
        );

        assert!(!reg.is_first_class(999_999));
        assert_eq!(reg.awareness(999_999), AwarenessLevel::ProcessOnly);

        assert_eq!(
            reg.resolve_app_id("astro"),
            Some((
                titles::astro_party::APP_ID_ASTRO_PARTY_EX,
                "Astro Party EX".into()
            ))
        );
        assert_eq!(
            reg.resolve_app_id("Astro Party"),
            Some((
                titles::astro_party::APP_ID_ASTRO_PARTY_EX,
                "Astro Party EX".into()
            ))
        );
        assert_eq!(
            reg.resolve_app_id("4178190"),
            Some((
                titles::astro_party::APP_ID_ASTRO_PARTY_EX,
                "Astro Party EX".into()
            ))
        );
        assert_eq!(
            reg.resolve_app_id("halo"),
            Some((
                titles::halo_mcc::APP_ID_HALO_MCC,
                "Halo: The Master Chief Collection".into()
            ))
        );
    }
}
