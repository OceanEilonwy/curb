use crate::{
    AwarenessLevel, DiscordPresence, GameDetectorInfo, GameState, MatchDetection,
    MatchStateDetector, PresenceSnapshot, PresenceSource, SteamPresence,
};

pub const APP_ID_ASTRO_PARTY_EX: u32 = 4_178_190;

/// Lobby-state detector for **Astro Party EX** (Steam AppID `4178190`).
///
/// Uses Steam Web API (`ISteamUser/GetPlayerSummaries` `lobbysteamid` / `gameserverip`)
/// and Discord Rich Presence / Discord SDK via Lanyard (`party.id`, `party.size`, `secrets.join`,
/// `details`/`state`) to detect when the player is in an active multiplayer lobby/session vs
/// back in the main menu.
/// Returns [`GameState::Unknown`] whenever presence is missing or belongs to another game.
#[derive(Debug, Default)]
pub struct AstroPartyDetector;

impl AstroPartyDetector {
    pub fn new() -> Self {
        Self
    }

    fn is_astro_party_presence(steam: &SteamPresence) -> bool {
        match steam.app_id {
            Some(id) => id == APP_ID_ASTRO_PARTY_EX,
            None => steam
                .game_name
                .as_deref()
                .is_some_and(|name| name.to_ascii_lowercase().contains("astro party")),
        }
    }

    fn is_astro_party_discord(discord: &DiscordPresence) -> bool {
        discord
            .name
            .as_deref()
            .is_some_and(|name| name.to_ascii_lowercase().contains("astro party"))
    }
}

impl MatchStateDetector for AstroPartyDetector {
    fn info(&self) -> GameDetectorInfo {
        GameDetectorInfo {
            app_id: APP_ID_ASTRO_PARTY_EX,
            title: "Astro Party EX",
            plugin_name: "Astro Party EX (Steam / Discord)",
            awareness: AwarenessLevel::LobbyAware,
            signal_summary: "Steam Web API lobby/server presence and Discord SDK via Lanyard",
            default_max_overtime_minutes: 30,
            exe_hints: &["AstroPartyEX.exe", "Astro Party EX.exe", "AstroPartyEX"],
        }
    }

    fn detect(&mut self, presence: &PresenceSnapshot) -> MatchDetection {
        let steam_matches = presence
            .steam
            .as_ref()
            .is_some_and(Self::is_astro_party_presence);

        if steam_matches {
            if let Some(steam) = &presence.steam {
                if let Some(lobby_id) = steam
                    .lobby_steam_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return MatchDetection {
                        state: GameState::Lobby,
                        source: PresenceSource::SteamLobby,
                        reason: format!("Steam lobby: {lobby_id}"),
                        end_debounce_secs: 10,
                    };
                }
                if let Some(server_ip) = steam
                    .game_server_ip
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return MatchDetection {
                        state: GameState::Lobby,
                        source: PresenceSource::SteamGameServer,
                        reason: format!("Steam server: {server_ip}"),
                        end_debounce_secs: 10,
                    };
                }
            }
        }

        if let Some(discord) = &presence.discord {
            if Self::is_astro_party_discord(discord) {
                if let Some(party_id) = discord
                    .party_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return MatchDetection {
                        state: GameState::Lobby,
                        source: PresenceSource::DiscordRichPresence,
                        reason: format!("Discord SDK party: {party_id}"),
                        end_debounce_secs: 10,
                    };
                }
                if let Some(size) = discord.party_size {
                    let max_str = discord
                        .party_max
                        .map(|m| format!("/{m}"))
                        .unwrap_or_default();
                    return MatchDetection {
                        state: GameState::Lobby,
                        source: PresenceSource::DiscordRichPresence,
                        reason: format!("Discord SDK party size: {size}{max_str}"),
                        end_debounce_secs: 10,
                    };
                }
                if discord.has_join_secret || discord.has_match_secret {
                    return MatchDetection {
                        state: GameState::Lobby,
                        source: PresenceSource::DiscordRichPresence,
                        reason: "Discord SDK active session secret".into(),
                        end_debounce_secs: 10,
                    };
                }
                let combined = match (&discord.details, &discord.state) {
                    (Some(d), Some(s)) => format!("{d} — {s}"),
                    (Some(d), None) => d.clone(),
                    (None, Some(s)) => s.clone(),
                    (None, None) => String::new(),
                };
                let lower = combined.to_ascii_lowercase();
                if ["lobby", "in match", "playing", "online", "room", "versus", "co-op"]
                    .iter()
                    .any(|k| lower.contains(k))
                {
                    return MatchDetection {
                        state: GameState::Lobby,
                        source: PresenceSource::DiscordRichPresence,
                        reason: format!("Discord: \"{combined}\""),
                        end_debounce_secs: 10,
                    };
                }
                if ["menu", "main menu", "title", "idle"]
                    .iter()
                    .any(|k| lower.contains(k))
                {
                    return MatchDetection {
                        state: GameState::Menu,
                        source: PresenceSource::DiscordRichPresence,
                        reason: format!("Discord: \"{combined}\""),
                        end_debounce_secs: 10,
                    };
                }
            }
        }

        if steam_matches {
            return MatchDetection {
                state: GameState::Menu,
                source: PresenceSource::SteamLobby,
                reason: "Steam: Astro Party EX (in menu)".into(),
                end_debounce_secs: 10,
            };
        }

        if presence
            .discord
            .as_ref()
            .is_some_and(Self::is_astro_party_discord)
        {
            return MatchDetection {
                state: GameState::Menu,
                source: PresenceSource::DiscordRichPresence,
                reason: "Discord: Astro Party EX (in menu)".into(),
                end_debounce_secs: 10,
            };
        }

        MatchDetection {
            state: GameState::Unknown,
            source: PresenceSource::None,
            reason: "No confident Steam or Discord presence for Astro Party EX".into(),
            end_debounce_secs: 10,
        }
    }

    fn reset(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn info_reports_lobby_aware_tier() {
        let det = AstroPartyDetector::new();
        let info = det.info();
        assert_eq!(info.app_id, APP_ID_ASTRO_PARTY_EX);
        assert_eq!(info.awareness, AwarenessLevel::LobbyAware);
    }

    #[test]
    fn detects_lobby_from_lobby_steam_id_and_game_server_ip() {
        let mut det = AstroPartyDetector::new();

        let mut snap = PresenceSnapshot::empty(APP_ID_ASTRO_PARTY_EX);
        snap.steam = Some(SteamPresence {
            app_id: Some(APP_ID_ASTRO_PARTY_EX),
            game_name: Some("Astro Party EX".into()),
            lobby_steam_id: Some("109775240961234567".into()),
            ..Default::default()
        });
        let res = det.detect(&snap);
        assert_eq!(res.state, GameState::Lobby);
        assert_eq!(res.source, PresenceSource::SteamLobby);
        assert!(res.reason.contains("109775240961234567"));

        snap.steam = Some(SteamPresence {
            app_id: Some(APP_ID_ASTRO_PARTY_EX),
            game_server_ip: Some("203.0.113.55:27015".into()),
            ..Default::default()
        });
        let res = det.detect(&snap);
        assert_eq!(res.state, GameState::Lobby);
        assert_eq!(res.source, PresenceSource::SteamGameServer);

        // Also matches when app_id is None and game_name matches Astro Party.
        snap.steam = Some(SteamPresence {
            app_id: None,
            game_name: Some("Astro Party EX".into()),
            lobby_steam_id: Some("109775240969999999".into()),
            ..Default::default()
        });
        assert_eq!(det.detect(&snap).state, GameState::Lobby);
    }

    #[test]
    fn detects_menu_when_confirmed_without_lobby_or_server() {
        let mut det = AstroPartyDetector::new();

        let mut snap = PresenceSnapshot::empty(APP_ID_ASTRO_PARTY_EX);
        snap.steam = Some(SteamPresence {
            app_id: Some(APP_ID_ASTRO_PARTY_EX),
            game_name: Some("Astro Party EX".into()),
            lobby_steam_id: None,
            game_server_ip: None,
            ..Default::default()
        });
        assert_eq!(det.detect(&snap).state, GameState::Menu);

        // Also works via game_name when app_id is None.
        snap.steam = Some(SteamPresence {
            app_id: None,
            game_name: Some("Astro Party EX".into()),
            ..Default::default()
        });
        assert_eq!(det.detect(&snap).state, GameState::Menu);

        // Empty/whitespace lobby_steam_id should be treated as Menu, not Lobby.
        snap.steam = Some(SteamPresence {
            app_id: Some(APP_ID_ASTRO_PARTY_EX),
            lobby_steam_id: Some("   ".into()),
            game_server_ip: Some(String::new()),
            ..Default::default()
        });
        assert_eq!(det.detect(&snap).state, GameState::Menu);
    }

    #[test]
    fn returns_unknown_when_presence_missing_or_different_game() {
        let mut det = AstroPartyDetector::new();

        let mut snap = PresenceSnapshot::empty(APP_ID_ASTRO_PARTY_EX);
        assert_eq!(det.detect(&snap).state, GameState::Unknown);

        // Different Steam AppID must return Unknown even if lobby_steam_id is set.
        snap.steam = Some(SteamPresence {
            app_id: Some(976_730),
            game_name: Some("Halo: The Master Chief Collection".into()),
            lobby_steam_id: Some("109775240961234567".into()),
            ..Default::default()
        });
        assert_eq!(det.detect(&snap).state, GameState::Unknown);

        // Unrelated game_name with app_id None must return Unknown.
        snap.steam = Some(SteamPresence {
            app_id: None,
            game_name: Some("Team Fortress 2".into()),
            lobby_steam_id: Some("109775240961234567".into()),
            ..Default::default()
        });
        assert_eq!(det.detect(&snap).state, GameState::Unknown);
    }

    #[test]
    fn detects_lobby_and_menu_from_discord_sdk_via_lanyard() {
        let mut det = AstroPartyDetector::new();

        let mut snap = PresenceSnapshot::empty(APP_ID_ASTRO_PARTY_EX);
        snap.discord = Some(DiscordPresence {
            name: Some("Astro Party EX".into()),
            party_id: Some("astro-lobby-123".into()),
            party_size: Some(2),
            party_max: Some(4),
            ..Default::default()
        });
        let res = det.detect(&snap);
        assert_eq!(res.state, GameState::Lobby);
        assert_eq!(res.source, PresenceSource::DiscordRichPresence);
        assert!(res.reason.contains("astro-lobby-123"));

        snap.discord = Some(DiscordPresence {
            name: Some("Astro Party EX".into()),
            details: Some("Main Menu".into()),
            ..Default::default()
        });
        let menu_res = det.detect(&snap);
        assert_eq!(menu_res.state, GameState::Menu);
        assert_eq!(menu_res.source, PresenceSource::DiscordRichPresence);
    }
}
