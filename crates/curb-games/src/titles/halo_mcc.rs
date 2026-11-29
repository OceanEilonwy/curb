use crate::{
    AwarenessLevel, GameDetectorInfo, GameState, MatchDetection, MatchStateDetector,
    PresenceSnapshot, PresenceSource,
};

pub const APP_ID_HALO_MCC: u32 = 976_730;

const LOBBY_KEYWORDS: &[&str] = &[
    "in lobby",
    "custom game lobby",
    "pre-game",
    "post-game",
    "carnage report",
    "matchmaking",
    "searching for players",
    "searching for match",
    "finding players",
    "loading",
];

const MENU_KEYWORDS: &[&str] = &[
    "main menu",
    "in menus",
    "in menu",
    "theater",
    "customization",
    "options",
    "idle",
];

const IN_MATCH_KEYWORDS: &[&str] = &[
    "in match",
    "in game",
    "playing ",
    "slayer",
    "capture the flag",
    "ctf",
    "swat",
    "big team",
    "btb",
    "infection",
    "firefight",
    "campaign",
    "forge",
    "grifball",
    "king of the hill",
    "oddball",
    "territories",
    "invasion",
    "action sack",
    "snipers",
    "fiesta",
    "escalation",
    "spartan ops",
    " on ",
];

/// Match-state detector for **Halo: The Master Chief Collection** (Steam AppID `976730`).
///
/// Uses Xbox Live Presence, Discord Rich Presence, and Steam API / Rich Presence.
/// Returns [`GameState::Unknown`] whenever no confident presence signal is available.
#[derive(Debug, Default)]
pub struct HaloMccDetector;

impl HaloMccDetector {
    pub fn new() -> Self {
        Self
    }

    fn classify_text(text: &str) -> Option<GameState> {
        let lower = text.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        if LOBBY_KEYWORDS.iter().any(|k| lower.contains(k)) {
            return Some(GameState::Lobby);
        }
        if MENU_KEYWORDS.iter().any(|k| lower.contains(k)) {
            return Some(GameState::Menu);
        }
        if IN_MATCH_KEYWORDS.iter().any(|k| lower.contains(k)) {
            return Some(GameState::Match);
        }
        None
    }
}

impl MatchStateDetector for HaloMccDetector {
    fn info(&self) -> GameDetectorInfo {
        GameDetectorInfo {
            app_id: APP_ID_HALO_MCC,
            title: "Halo: The Master Chief Collection",
            plugin_name: "Halo MCC (Steam / Discord / Xbox Live)",
            awareness: AwarenessLevel::MatchAware,
            signal_summary: "Xbox Live Presence, Discord Rich Presence, and Steam Rich Presence",
            default_max_overtime_minutes: 30,
            exe_hints: &["MCC-Win64-Shipping.exe", "mcclauncher.exe"],
        }
    }

    fn detect(&mut self, presence: &PresenceSnapshot) -> MatchDetection {
        // 1. Xbox Live Presence (most detailed for Halo MCC).
        if let Some(xbox) = &presence.xbox_live {
            if let Some(rp) = &xbox.rich_presence {
                if let Some(state) = Self::classify_text(rp) {
                    return MatchDetection {
                        state,
                        source: PresenceSource::XboxLivePresence,
                        reason: format!("Xbox Live: \"{rp}\""),
                        end_debounce_secs: 10,
                    };
                }
            }
        }

        // 2. Discord Rich Presence / Discord SDK (details + state + assets + match secret).
        if let Some(discord) = &presence.discord {
            let combined = match (&discord.details, &discord.state) {
                (Some(d), Some(s)) => format!("{d} — {s}"),
                (Some(d), None) => d.clone(),
                (None, Some(s)) => s.clone(),
                (None, None) => match (&discord.assets_large_text, &discord.assets_small_text) {
                    (Some(l), Some(s)) => format!("{l} — {s}"),
                    (Some(l), None) => l.clone(),
                    (None, Some(s)) => s.clone(),
                    (None, None) => String::new(),
                },
            };
            if let Some(state) = Self::classify_text(&combined) {
                return MatchDetection {
                    state,
                    source: PresenceSource::DiscordRichPresence,
                    reason: format!("Discord: \"{combined}\""),
                    end_debounce_secs: 10,
                };
            }
            if discord.has_match_secret {
                return MatchDetection {
                    state: GameState::Match,
                    source: PresenceSource::DiscordRichPresence,
                    reason: "Discord SDK active match".into(),
                    end_debounce_secs: 10,
                };
            }
        }

        // 3. Steam Rich Presence / dedicated game server IP.
        if let Some(steam) = &presence.steam {
            if let Some(rp) = &steam.rich_presence {
                if let Some(state) = Self::classify_text(rp) {
                    return MatchDetection {
                        state,
                        source: PresenceSource::SteamRichPresence,
                        reason: format!("Steam: \"{rp}\""),
                        end_debounce_secs: 10,
                    };
                }
            }
            if let Some(ip) = &steam.game_server_ip {
                if !ip.is_empty() {
                    return MatchDetection {
                        state: GameState::Match,
                        source: PresenceSource::SteamGameServer,
                        reason: format!("Steam server: {ip}"),
                        end_debounce_secs: 10,
                    };
                }
            }
        }

        MatchDetection {
            state: GameState::Unknown,
            source: PresenceSource::None,
            reason: "No confident Steam / Discord / Xbox Live match status".into(),
            end_debounce_secs: 10,
        }
    }

    fn reset(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DiscordPresence, SteamPresence, XboxLivePresence};

    #[test]
    fn info_reports_match_aware_tier() {
        let det = HaloMccDetector::new();
        assert_eq!(det.info().awareness, AwarenessLevel::MatchAware);
        assert_eq!(det.info().app_id, APP_ID_HALO_MCC);
    }

    #[test]
    fn detects_match_lobby_and_menu_from_xbox_live() {
        let mut det = HaloMccDetector::new();

        let mut snap = PresenceSnapshot::empty(APP_ID_HALO_MCC);
        snap.xbox_live = Some(XboxLivePresence {
            title_name: Some("Halo: The Master Chief Collection".into()),
            rich_presence: Some("Halo 3: Team Slayer on Guardian".into()),
            ..Default::default()
        });
        let res = det.detect(&snap);
        assert_eq!(res.state, GameState::Match);
        assert_eq!(res.source, PresenceSource::XboxLivePresence);

        snap.xbox_live.as_mut().unwrap().rich_presence = Some("Custom Game Lobby".into());
        let res = det.detect(&snap);
        assert_eq!(res.state, GameState::Lobby);

        snap.xbox_live.as_mut().unwrap().rich_presence = Some("Main Menu".into());
        let res = det.detect(&snap);
        assert_eq!(res.state, GameState::Menu);
    }

    #[test]
    fn detects_from_discord_and_steam_and_returns_unknown_when_missing() {
        let mut det = HaloMccDetector::new();

        let mut snap = PresenceSnapshot::empty(APP_ID_HALO_MCC);
        assert_eq!(det.detect(&snap).state, GameState::Unknown);

        snap.discord = Some(DiscordPresence {
            details: Some("Halo Reach: Firefight".into()),
            state: Some("In Match".into()),
            ..Default::default()
        });
        assert_eq!(det.detect(&snap).state, GameState::Match);

        snap.discord = None;
        snap.steam = Some(SteamPresence {
            rich_presence: Some("Matchmaking - Searching for Players".into()),
            ..Default::default()
        });
        assert_eq!(det.detect(&snap).state, GameState::Lobby);

        snap.steam = Some(SteamPresence {
            rich_presence: Some("In Menus".into()),
            ..Default::default()
        });
        assert_eq!(det.detect(&snap).state, GameState::Menu);

        snap.steam = Some(SteamPresence {
            game_server_ip: Some("203.0.113.10:27015".into()),
            ..Default::default()
        });
        let res = det.detect(&snap);
        assert_eq!(res.state, GameState::Match);
        assert_eq!(res.source, PresenceSource::SteamGameServer);
    }

    #[test]
    fn prefers_xbox_live_over_steam_and_returns_unknown_for_ambiguous_strings() {
        let mut det = HaloMccDetector::new();

        // When both Xbox Live (Match) and Steam (Menu) are present, Xbox Live wins.
        let mut snap = PresenceSnapshot::empty(APP_ID_HALO_MCC);
        snap.xbox_live = Some(XboxLivePresence {
            rich_presence: Some("Halo 3: Team Slayer on Guardian".into()),
            ..Default::default()
        });
        snap.steam = Some(SteamPresence {
            rich_presence: Some("Main Menu".into()),
            ..Default::default()
        });
        let res = det.detect(&snap);
        assert_eq!(res.state, GameState::Match);
        assert_eq!(res.source, PresenceSource::XboxLivePresence);

        // Unrecognized / generic string should safely return Unknown.
        snap.xbox_live = Some(XboxLivePresence {
            rich_presence: Some("Online".into()),
            ..Default::default()
        });
        snap.steam = None;
        assert_eq!(det.detect(&snap).state, GameState::Unknown);
    }
}
