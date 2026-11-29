use std::path::Path;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const STEAM_ID64_BASE: u64 = 76_561_197_960_265_728;
const POLL_CACHE_TTL: Duration = Duration::from_secs(5);

/// Steam API / Rich Presence snapshot for the active player.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SteamPresence {
    pub app_id: Option<u32>,
    pub game_name: Option<String>,
    /// Localized Steam Rich Presence string (e.g. `"Halo 3 - Slayer on Guardian"` or `"Main Menu"`).
    pub rich_presence: Option<String>,
    /// Dedicated game server IP:port from `ISteamUser/GetPlayerSummaries`, when exposed.
    pub game_server_ip: Option<String>,
    /// Active Steam lobby ID from `ISteamUser/GetPlayerSummaries`, when exposed.
    pub lobby_steam_id: Option<String>,
}

/// Discord Rich Presence / Discord SDK activity snapshot for the active player.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscordPresence {
    pub application_id: Option<String>,
    pub name: Option<String>,
    /// Top line in Discord Rich Presence (often map/mode or `"In Menus"`).
    pub details: Option<String>,
    /// Second line in Discord Rich Presence (often `"In Match"`, `"In Lobby"`, `"Matchmaking"`).
    pub state: Option<String>,
    #[serde(default)]
    pub party_id: Option<String>,
    pub party_size: Option<u32>,
    pub party_max: Option<u32>,
    pub start_timestamp: Option<i64>,
    pub end_timestamp: Option<i64>,
    #[serde(default)]
    pub assets_large_text: Option<String>,
    #[serde(default)]
    pub assets_small_text: Option<String>,
    #[serde(default)]
    pub has_join_secret: bool,
    #[serde(default)]
    pub has_match_secret: bool,
}

/// Basic Discord user metadata returned by Lanyard (`data.discord_user`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanyardUser {
    pub id: String,
    pub username: Option<String>,
    pub global_name: Option<String>,
}

impl LanyardUser {
    /// Returns the best human-readable label for UI display.
    pub fn display_name(&self) -> Option<String> {
        self.global_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.username
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .map(ToString::to_string)
    }
}

/// Xbox Live presence snapshot for the active player.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct XboxLivePresence {
    pub title_id: Option<String>,
    pub title_name: Option<String>,
    pub state: Option<String>,
    /// Xbox Live rich presence string (e.g. `"Halo 3: Team Slayer"` or `"In Menus"`).
    pub rich_presence: Option<String>,
}

/// Combined read-only presence snapshot from Steam API, Discord Rich Presence, and Xbox Live.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PresenceSnapshot {
    pub timestamp_utc: DateTime<Utc>,
    pub app_id: u32,
    pub pids: Vec<u32>,
    pub steam: Option<SteamPresence>,
    pub discord: Option<DiscordPresence>,
    pub xbox_live: Option<XboxLivePresence>,
}

impl PresenceSnapshot {
    pub fn empty(app_id: u32) -> Self {
        Self {
            timestamp_utc: Utc::now(),
            app_id,
            pids: Vec::new(),
            steam: None,
            discord: None,
            xbox_live: None,
        }
    }

    pub fn has_any_presence(&self) -> bool {
        self.steam.is_some() || self.discord.is_some() || self.xbox_live.is_some()
    }
}

/// Optional credentials / identifiers used to query Steam API, Discord Rich Presence, and Xbox Live.
///
/// `steam_id64` is auto-discovered from `<steam_root>/config/loginusers.vdf` when omitted.
#[derive(Debug, Clone, Default)]
pub struct PresenceConfig {
    pub steam_id64: Option<u64>,
    pub steam_api_key: Option<String>,
    pub discord_user_id: Option<String>,
    pub xbox_xuid: Option<String>,
    /// OpenXBL API key (`X-Authorization`) for `https://xbl.io/api/v2/presence/<xuid>`.
    pub xbox_api_key: Option<String>,
    /// Direct Xbox Live XSTS token (`XBL3.0 x=<uhs>;<token>`) for `userpresence.xboxlive.com`.
    pub xbox_xsts_token: Option<String>,
    /// Optional base URL overrides (used by E2E tests with local fake Xbox Live / Steam servers).
    pub steam_community_base_url: Option<String>,
    pub steam_api_base_url: Option<String>,
    pub discord_lanyard_base_url: Option<String>,
    pub xbox_presence_base_url: Option<String>,
    pub xbox_openxbl_base_url: Option<String>,
}

impl PresenceConfig {
    /// Loads optional presence settings from environment variables and local Steam files.
    pub fn from_env_and_steam(steam_root: Option<&Path>) -> Self {
        let steam_id64 = std::env::var("CURB_STEAM_ID64")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .or_else(|| steam_root.and_then(discover_local_steam_id64));

        Self {
            steam_id64,
            steam_api_key: non_empty_env("CURB_STEAM_API_KEY"),
            discord_user_id: non_empty_env("CURB_DISCORD_USER_ID"),
            xbox_xuid: non_empty_env("CURB_XBOX_XUID"),
            xbox_api_key: non_empty_env("CURB_XBOX_API_KEY"),
            xbox_xsts_token: non_empty_env("CURB_XBOX_XSTS_TOKEN"),
            steam_community_base_url: non_empty_env("CURB_STEAM_COMMUNITY_BASE_URL"),
            steam_api_base_url: non_empty_env("CURB_STEAM_API_BASE_URL"),
            discord_lanyard_base_url: non_empty_env("CURB_DISCORD_LANYARD_BASE_URL"),
            xbox_presence_base_url: non_empty_env("CURB_XBOX_PRESENCE_BASE_URL"),
            xbox_openxbl_base_url: non_empty_env("CURB_XBOX_OPENXBL_BASE_URL"),
        }
    }
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Parses `<steam_root>/config/loginusers.vdf` to find the most recently logged-in SteamID64.
pub fn discover_local_steam_id64(steam_root: &Path) -> Option<u64> {
    let vdf_path = steam_root.join("config").join("loginusers.vdf");
    let content = std::fs::read_to_string(vdf_path).ok()?;
    parse_loginusers_vdf(&content)
}

pub fn parse_loginusers_vdf(vdf: &str) -> Option<u64> {
    let mut current_id: Option<u64> = None;
    let mut fallback_id: Option<u64> = None;
    let mut depth: i32 = 0;

    for raw_line in vdf.lines() {
        let line = raw_line.trim();
        if line == "{" {
            depth += 1;
            continue;
        }
        if line == "}" {
            depth = (depth - 1).max(0);
            if depth <= 1 {
                current_id = None;
            }
            continue;
        }

        let tokens = extract_quoted_tokens(line);
        if depth == 1 && tokens.len() == 1 {
            if let Ok(id) = tokens[0].parse::<u64>() {
                if id > STEAM_ID64_BASE {
                    current_id = Some(id);
                    if fallback_id.is_none() {
                        fallback_id = Some(id);
                    }
                }
            }
        } else if depth == 2 && tokens.len() == 2 {
            if tokens[0].eq_ignore_ascii_case("MostRecent") && tokens[1] == "1" {
                if let Some(id) = current_id {
                    return Some(id);
                }
            }
        }
    }

    fallback_id
}

fn extract_quoted_tokens(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i + 1;
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
            }
            if i < bytes.len() {
                out.push(&line[start..i]);
            }
        }
        i += 1;
    }
    out
}

/// Parses `https://steamcommunity.com/miniprofile/<account_id>/json`.
pub fn parse_steam_miniprofile_json(json_text: &str) -> Option<SteamPresence> {
    let v: Value = serde_json::from_str(json_text).ok()?;
    let in_game = v.get("in_game")?;
    if !in_game.is_object() {
        return None;
    }

    let game_name = in_game
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let rich_presence = in_game
        .get("rich_presence")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    if game_name.is_none() && rich_presence.is_none() {
        return None;
    }

    Some(SteamPresence {
        app_id: None,
        game_name,
        rich_presence,
        game_server_ip: None,
        lobby_steam_id: None,
    })
}

/// Parses `https://api.steampowered.com/ISteamUser/GetPlayerSummaries/v2/`.
pub fn parse_steam_player_summary_json(json_text: &str) -> Option<SteamPresence> {
    let v: Value = serde_json::from_str(json_text).ok()?;
    let player = v
        .get("response")?
        .get("players")?
        .as_array()?
        .first()?;

    let app_id = player
        .get("gameid")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u32>().ok());
    let game_name = player
        .get("gameextrainfo")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let game_server_ip = player
        .get("gameserverip")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "0.0.0.0:0")
        .map(ToString::to_string);
    let lobby_steam_id = player
        .get("lobbysteamid")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "0")
        .map(ToString::to_string);

    if app_id.is_none()
        && game_name.is_none()
        && game_server_ip.is_none()
        && lobby_steam_id.is_none()
    {
        return None;
    }

    Some(SteamPresence {
        app_id,
        game_name,
        rich_presence: None,
        game_server_ip,
        lobby_steam_id,
    })
}

fn non_empty_str(val: Option<&Value>) -> Option<String> {
    val.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn activity_richness_score(act: &Value) -> u8 {
    let mut score = 0u8;
    if non_empty_str(act.get("details")).is_some() {
        score += 3;
    }
    if non_empty_str(act.get("state")).is_some() {
        score += 3;
    }
    if act.get("party").is_some_and(|p| {
        non_empty_str(p.get("id")).is_some()
            || p.get("size").and_then(Value::as_array).is_some_and(|a| !a.is_empty())
    }) {
        score += 2;
    }
    if act.get("secrets").is_some_and(|s| {
        non_empty_str(s.get("join")).is_some() || non_empty_str(s.get("match")).is_some()
    }) {
        score += 2;
    }
    if non_empty_str(act.get("application_id")).is_some() {
        score += 1;
    }
    score
}

/// Parses Discord user identity from Lanyard (`https://api.lanyard.rest/v1/users/<id>`).
pub fn parse_discord_lanyard_user_json(json_text: &str) -> Result<LanyardUser, String> {
    let v: Value =
        serde_json::from_str(json_text).map_err(|e| format!("Invalid Lanyard JSON: {e}"))?;
    if v.get("success").and_then(Value::as_bool) == Some(false) {
        let msg = non_empty_str(v.get("error").and_then(|e| e.get("message")))
            .unwrap_or_else(|| "Lanyard returned an error for this Discord user ID".into());
        return Err(msg);
    }
    let du = v
        .get("data")
        .and_then(|d| d.get("discord_user"))
        .ok_or_else(|| "Lanyard response missing discord_user".to_string())?;
    let id = non_empty_str(du.get("id"))
        .ok_or_else(|| "Lanyard response missing discord_user.id".to_string())?;
    Ok(LanyardUser {
        id,
        username: non_empty_str(du.get("username")),
        global_name: non_empty_str(du.get("global_name")),
    })
}

/// Parses Discord Rich Presence / Discord SDK activity from Lanyard (`https://api.lanyard.rest/v1/users/<id>`),
/// picking the richest Playing activity (`type == 0`).
pub fn parse_discord_lanyard_json(json_text: &str) -> Option<DiscordPresence> {
    let v: Value = serde_json::from_str(json_text).ok()?;
    if v.get("success").and_then(Value::as_bool) == Some(false) {
        return None;
    }
    let activities = v.get("data")?.get("activities")?.as_array()?;

    // Discord activity type 0 = Playing a game. Prefer the activity with the richest SDK fields.
    let act = activities
        .iter()
        .filter(|a| a.get("type").and_then(Value::as_u64) == Some(0))
        .max_by_key(|a| activity_richness_score(a))?;

    let party = act.get("party");
    let party_id = party.and_then(|p| non_empty_str(p.get("id")));
    let party_arr = party.and_then(|p| p.get("size")).and_then(Value::as_array);
    let party_size = party_arr
        .and_then(|arr| arr.first())
        .and_then(Value::as_u64)
        .map(|n| n as u32);
    let party_max = party_arr
        .and_then(|arr| arr.get(1))
        .and_then(Value::as_u64)
        .map(|n| n as u32);

    let timestamps = act.get("timestamps");
    let start_timestamp = timestamps.and_then(|t| t.get("start")).and_then(Value::as_i64);
    let end_timestamp = timestamps.and_then(|t| t.get("end")).and_then(Value::as_i64);

    let assets = act.get("assets");
    let assets_large_text = assets.and_then(|a| non_empty_str(a.get("large_text")));
    let assets_small_text = assets.and_then(|a| non_empty_str(a.get("small_text")));

    let secrets = act.get("secrets");
    let flags = act.get("flags").and_then(Value::as_u64).unwrap_or(0);
    // Discord activity flag bit 1 (0x02) = JOIN.
    let has_join_secret = secrets.and_then(|s| non_empty_str(s.get("join"))).is_some()
        || (flags & 0x02) != 0;
    let has_match_secret = secrets.and_then(|s| non_empty_str(s.get("match"))).is_some();

    Some(DiscordPresence {
        application_id: non_empty_str(act.get("application_id")),
        name: non_empty_str(act.get("name")),
        details: non_empty_str(act.get("details")),
        state: non_empty_str(act.get("state")),
        party_id,
        party_size,
        party_max,
        start_timestamp,
        end_timestamp,
        assets_large_text,
        assets_small_text,
        has_join_secret,
        has_match_secret,
    })
}

/// Parses Xbox Live presence JSON (supports both direct `userpresence.xboxlive.com`
/// and OpenXBL `/api/v2/presence/<xuid>` response shapes).
pub fn parse_xbox_live_presence_json(json_text: &str) -> Option<XboxLivePresence> {
    let v: Value = serde_json::from_str(json_text).ok()?;
    let root = if let Some(arr) = v.as_array() {
        arr.first()?
    } else {
        &v
    };

    let state = root
        .get("state")
        .and_then(Value::as_str)
        .map(ToString::to_string);

    let devices = root.get("devices").and_then(Value::as_array)?;
    for device in devices {
        let Some(titles) = device.get("titles").and_then(Value::as_array) else {
            continue;
        };
        // Prefer full-screen / active game title with an activity richPresence string.
        for title in titles {
            let placement = title
                .get("placement")
                .and_then(Value::as_str)
                .unwrap_or("");
            let rich = title
                .get("activity")
                .and_then(|a| a.get("richPresence"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);

            if rich.is_some() || placement.eq_ignore_ascii_case("Full") {
                return Some(XboxLivePresence {
                    title_id: title
                        .get("id")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    title_name: title
                        .get("name")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    state,
                    rich_presence: rich,
                });
            }
        }
    }

    None
}

/// Cached async poller for Steam API, Discord Rich Presence, and Xbox Live presence.
pub struct PresencePoller {
    client: reqwest::Client,
    cache_ttl: Duration,
    last_fetch: Option<Instant>,
    cached_steam: Option<SteamPresence>,
    cached_discord: Option<DiscordPresence>,
    cached_xbox: Option<XboxLivePresence>,
}

impl Default for PresencePoller {
    fn default() -> Self {
        Self::new()
    }
}

impl PresencePoller {
    pub fn new() -> Self {
        Self::with_cache_ttl(POLL_CACHE_TTL)
    }

    pub fn with_cache_ttl(cache_ttl: Duration) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .user_agent("Curb/1.0")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            client,
            cache_ttl,
            last_fetch: None,
            cached_steam: None,
            cached_discord: None,
            cached_xbox: None,
        }
    }

    pub fn clear_cache(&mut self) {
        self.last_fetch = None;
        self.cached_steam = None;
        self.cached_discord = None;
        self.cached_xbox = None;
    }

    /// Returns a fresh or recently cached [`PresenceSnapshot`] for `app_id`.
    /// External APIs are queried at most once every `cache_ttl` (5 seconds by default).
    pub async fn poll(
        &mut self,
        app_id: u32,
        pids: Vec<u32>,
        cfg: &PresenceConfig,
    ) -> PresenceSnapshot {
        let should_refresh = self
            .last_fetch
            .is_none_or(|t| t.elapsed() >= self.cache_ttl);

        if should_refresh {
            self.last_fetch = Some(Instant::now());
            self.cached_steam = self.fetch_steam(cfg).await;
            self.cached_discord = self.fetch_discord(cfg).await;
            self.cached_xbox = self.fetch_xbox_live(cfg).await;
        }

        PresenceSnapshot {
            timestamp_utc: Utc::now(),
            app_id,
            pids,
            steam: self.cached_steam.clone(),
            discord: self.cached_discord.clone(),
            xbox_live: self.cached_xbox.clone(),
        }
    }

    async fn fetch_steam(&self, cfg: &PresenceConfig) -> Option<SteamPresence> {
        let steam_id64 = cfg.steam_id64?;
        let mut combined: Option<SteamPresence> = None;

        // 1. Zero-key Steam Community miniprofile JSON (provides localized rich_presence).
        if steam_id64 > STEAM_ID64_BASE {
            let account_id = steam_id64 - STEAM_ID64_BASE;
            let base = cfg
                .steam_community_base_url
                .as_deref()
                .unwrap_or("https://steamcommunity.com")
                .trim_end_matches('/');
            let url = format!("{base}/miniprofile/{account_id}/json");
            if let Ok(resp) = self.client.get(&url).send().await {
                if resp.status().is_success() {
                    if let Ok(text) = resp.text().await {
                        combined = parse_steam_miniprofile_json(&text);
                    }
                }
            }
        }

        // 2. Optional Steam Web API GetPlayerSummaries (provides gameid, gameserverip, lobbysteamid).
        if let Some(api_key) = &cfg.steam_api_key {
            let base = cfg
                .steam_api_base_url
                .as_deref()
                .unwrap_or("https://api.steampowered.com")
                .trim_end_matches('/');
            let url = format!(
                "{base}/ISteamUser/GetPlayerSummaries/v2/?key={api_key}&steamids={steam_id64}"
            );
            if let Ok(resp) = self.client.get(&url).send().await {
                if resp.status().is_success() {
                    if let Ok(text) = resp.text().await {
                        if let Some(summary) = parse_steam_player_summary_json(&text) {
                            combined = match combined {
                                Some(mut base) => {
                                    base.app_id = summary.app_id.or(base.app_id);
                                    base.game_name = base.game_name.or(summary.game_name);
                                    base.game_server_ip = summary.game_server_ip;
                                    base.lobby_steam_id = summary.lobby_steam_id;
                                    Some(base)
                                }
                                None => Some(summary),
                            };
                        }
                    }
                }
            }
        }

        combined
    }

    async fn fetch_discord(&self, cfg: &PresenceConfig) -> Option<DiscordPresence> {
        let user_id = cfg.discord_user_id.as_deref()?;
        let base = cfg
            .discord_lanyard_base_url
            .as_deref()
            .unwrap_or("https://api.lanyard.rest")
            .trim_end_matches('/');
        let url = format!("{base}/v1/users/{user_id}");
        let resp = self.client.get(&url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let text = resp.text().await.ok()?;
        parse_discord_lanyard_json(&text)
    }

    async fn fetch_xbox_live(&self, cfg: &PresenceConfig) -> Option<XboxLivePresence> {
        let xuid = cfg.xbox_xuid.as_deref()?;

        // Prefer direct Xbox Live Presence API if an XSTS token is provided.
        if let Some(xsts) = cfg.xbox_xsts_token.as_deref() {
            let base = cfg
                .xbox_presence_base_url
                .as_deref()
                .unwrap_or("https://userpresence.xboxlive.com")
                .trim_end_matches('/');
            let url = format!(
                "{base}/users/xuid({xuid})/devices/current/titles/current"
            );
            let resp = self
                .client
                .get(&url)
                .header("Authorization", xsts)
                .header("x-xbl-contract-version", "3")
                .send()
                .await
                .ok()?;
            if resp.status().is_success() {
                if let Ok(text) = resp.text().await {
                    if let Some(p) = parse_xbox_live_presence_json(&text) {
                        return Some(p);
                    }
                }
            }
        }

        // Fallback to OpenXBL if an OpenXBL API key is provided.
        if let Some(api_key) = cfg.xbox_api_key.as_deref() {
            let base = cfg
                .xbox_openxbl_base_url
                .as_deref()
                .unwrap_or("https://xbl.io")
                .trim_end_matches('/');
            let url = format!("{base}/api/v2/presence/{xuid}");
            let resp = self
                .client
                .get(&url)
                .header("X-Authorization", api_key)
                .send()
                .await
                .ok()?;
            if resp.status().is_success() {
                if let Ok(text) = resp.text().await {
                    return parse_xbox_live_presence_json(&text);
                }
            }
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_steam_loginusers_vdf_most_recent() {
        let vdf = r#"
"users"
{
    "76561198000000001"
    {
        "AccountName"   "older_user"
        "MostRecent"    "0"
    }
    "76561198012345678"
    {
        "AccountName"   "active_user"
        "MostRecent"    "1"
    }
}
"#;
        assert_eq!(parse_loginusers_vdf(vdf), Some(76561198012345678));
    }

    #[test]
    fn parses_steam_miniprofile_and_summary_json() {
        let mini = r#"{
            "in_game": {
                "name": "Halo: The Master Chief Collection",
                "rich_presence": "Playing Halo 3 - Team Slayer on Guardian"
            }
        }"#;
        let p = parse_steam_miniprofile_json(mini).unwrap();
        assert_eq!(
            p.rich_presence.as_deref(),
            Some("Playing Halo 3 - Team Slayer on Guardian")
        );

        let summary = r#"{
            "response": {
                "players": [{
                    "gameid": "976730",
                    "gameextrainfo": "Halo: The Master Chief Collection",
                    "gameserverip": "203.0.113.10:27015"
                }]
            }
        }"#;
        let s = parse_steam_player_summary_json(summary).unwrap();
        assert_eq!(s.app_id, Some(976730));
        assert_eq!(s.game_server_ip.as_deref(), Some("203.0.113.10:27015"));
    }

    #[test]
    fn parses_discord_lanyard_activity() {
        let json = r#"{
            "success": true,
            "data": {
                "discord_user": {
                    "id": "123456789012345678",
                    "username": "spartan117",
                    "global_name": "Master Chief"
                },
                "activities": [
                    { "type": 4, "name": "Custom Status" },
                    { "type": 0, "name": "Launcher" },
                    {
                        "type": 0,
                        "application_id": "651565400422416384",
                        "name": "Halo: The Master Chief Collection",
                        "details": "Halo 3: Team Slayer",
                        "state": "In Match",
                        "party": { "id": "party-abc-123", "size": [4, 8] },
                        "assets": { "large_text": "Guardian", "small_text": "Ranked" },
                        "secrets": { "join": "join-secret", "match": "match-secret" },
                        "flags": 2,
                        "timestamps": { "start": 1700000000 }
                    }
                ]
            }
        }"#;
        let user = parse_discord_lanyard_user_json(json).unwrap();
        assert_eq!(user.id, "123456789012345678");
        assert_eq!(user.display_name().as_deref(), Some("Master Chief"));

        let d = parse_discord_lanyard_json(json).unwrap();
        assert_eq!(d.details.as_deref(), Some("Halo 3: Team Slayer"));
        assert_eq!(d.state.as_deref(), Some("In Match"));
        assert_eq!(d.party_id.as_deref(), Some("party-abc-123"));
        assert_eq!(d.party_size, Some(4));
        assert_eq!(d.party_max, Some(8));
        assert_eq!(d.assets_large_text.as_deref(), Some("Guardian"));
        assert_eq!(d.assets_small_text.as_deref(), Some("Ranked"));
        assert!(d.has_join_secret);
        assert!(d.has_match_secret);

        let err_json = r#"{"success":false,"error":{"code":"user_not_monitored","message":"User is not being monitored by Lanyard"}}"#;
        assert!(parse_discord_lanyard_json(err_json).is_none());
        assert!(parse_discord_lanyard_user_json(err_json).is_err());
    }

    #[test]
    fn parses_xbox_live_presence() {
        let json = r#"{
            "xuid": "2533274790000000",
            "state": "Online",
            "devices": [{
                "type": "Win32",
                "titles": [{
                    "id": "1144039928",
                    "name": "Halo: The Master Chief Collection",
                    "placement": "Full",
                    "activity": {
                        "richPresence": "Halo 3: Team Slayer on Guardian"
                    }
                }]
            }]
        }"#;
        let x = parse_xbox_live_presence_json(json).unwrap();
        assert_eq!(x.state.as_deref(), Some("Online"));
        assert_eq!(
            x.rich_presence.as_deref(),
            Some("Halo 3: Team Slayer on Guardian")
        );
    }

    #[test]
    fn loginusers_vdf_falls_back_to_first_valid_user_and_ignores_invalid() {
        let vdf = r#"
"users"
{
    "12345"
    {
        "MostRecent" "1"
    }
    "76561198000000042"
    {
        "MostRecent" "0"
    }
}
"#;
        assert_eq!(parse_loginusers_vdf(vdf), Some(76561198000000042));
        assert_eq!(parse_loginusers_vdf(""), None);
    }

    #[test]
    fn discovers_local_steam_id64_from_temp_vdf_file() {
        let dir = std::env::temp_dir().join(format!(
            "curb_steam_vdf_{}",
            std::process::id()
        ));
        let cfg_dir = dir.join("config");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(
            cfg_dir.join("loginusers.vdf"),
            "\"users\"\n{\n\"76561198011112222\"\n{\n\"MostRecent\" \"1\"\n}\n}\n",
        )
        .unwrap();

        assert_eq!(discover_local_steam_id64(&dir), Some(76561198011112222));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(discover_local_steam_id64(&dir), None);
    }

    #[test]
    fn steam_and_discord_parsers_handle_empty_and_zero_sentinels() {
        // Miniprofile with no in_game object returns None.
        assert!(parse_steam_miniprofile_json(r#"{"persona_name":"Player"}"#).is_none());
        assert!(parse_steam_miniprofile_json(r#"{"in_game":{"name":"  ","rich_presence":""}}"#).is_none());

        // Player summary filters out 0.0.0.0:0 and lobby "0".
        let summary = r#"{
            "response": {
                "players": [{
                    "gameid": "976730",
                    "gameserverip": "0.0.0.0:0",
                    "lobbysteamid": "0"
                }]
            }
        }"#;
        let parsed = parse_steam_player_summary_json(summary).unwrap();
        assert_eq!(parsed.app_id, Some(976730));
        assert_eq!(parsed.game_server_ip, None);
        assert_eq!(parsed.lobby_steam_id, None);
        assert!(parse_steam_player_summary_json(r#"{"response":{"players":[]}}"#).is_none());

        // Discord Lanyard ignores non-game activities (type != 0).
        let non_game = r#"{
            "success": true,
            "data": {
                "activities": [
                    { "type": 2, "name": "Spotify", "details": "Song" },
                    { "type": 4, "name": "Custom Status" }
                ]
            }
        }"#;
        assert!(parse_discord_lanyard_json(non_game).is_none());
    }

    #[test]
    fn presence_snapshot_reports_has_any_presence() {
        let mut snap = PresenceSnapshot::empty(976_730);
        assert!(!snap.has_any_presence());
        snap.steam = Some(SteamPresence::default());
        assert!(snap.has_any_presence());
    }
}
