use std::collections::HashMap;
use std::process::Command;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Public Microsoft Entra / Azure Application (client) ID for Curb's PKCE Xbox Live flow.
pub const XBOX_AZURE_CLIENT_ID: &str = "d66424cd-f2ce-4ddb-9c0e-ddebef6edfb6";

const MS_AUTHORIZE_URL: &str = "https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize";
const MS_TOKEN_URL: &str = "https://login.microsoftonline.com/consumers/oauth2/v2.0/token";
const MS_SCOPES: &str = "XboxLive.signin offline_access";
const XBL_USER_AUTH_URL: &str = "https://user.auth.xboxlive.com/user/authenticate";
const XSTS_AUTH_URL: &str = "https://xsts.auth.xboxlive.com/xsts/authorize";
const STEAM_OPENID_URL: &str = "https://steamcommunity.com/openid/login";
const STEAM_ID64_BASE: u64 = 76_561_197_960_265_728;
const AUTH_TIMEOUT: Duration = Duration::from_secs(180);

/// Result of a completed 1-click Xbox Live sign-in or silent token refresh.
#[derive(Debug, Clone)]
pub struct XboxConnectResult {
    pub xuid: String,
    pub gamertag: Option<String>,
    pub refresh_token: String,
    /// Formatted `XBL3.0 x=<uhs>;<token>` authorization header.
    pub xsts_header: String,
    /// ISO-8601 expiry timestamp (`NotAfter`) from Xbox Live XSTS.
    pub xsts_expires_at: Option<String>,
}

/// Result of a completed 1-click Steam OpenID sign-in.
#[derive(Debug, Clone)]
pub struct SteamConnectResult {
    pub steam_id64: u64,
    pub display_name: Option<String>,
}

/// Result of connecting a Discord account via Lanyard (`https://api.lanyard.rest/v1/users/<id>`).
#[derive(Debug, Clone)]
pub struct DiscordConnectResult {
    pub user_id: String,
    pub display_name: Option<String>,
}

/// Runs a 1-click Xbox Live OAuth2 PKCE flow in the user's default browser.
///
/// Opens Microsoft sign-in, receives the callback on `http://localhost:<port>/callback`,
/// exchanges the code for Microsoft → XBL → XSTS tokens, and returns the user's XUID,
/// Gamertag, and auto-refreshable credentials.
pub async fn connect_xbox_live() -> Result<XboxConnectResult, String> {
    let (v4_listener, v6_listener, port) = bind_localhost_callback().await?;
    let redirect_uri = format!("http://localhost:{port}/callback");

    let (code_verifier, code_challenge) = generate_pkce_pair();
    let state = random_hex(16);

    let auth_url = format!(
        "{MS_AUTHORIZE_URL}?client_id={}&response_type=code&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256&prompt=select_account",
        url_encode(XBOX_AZURE_CLIENT_ID),
        url_encode(&redirect_uri),
        url_encode(MS_SCOPES),
        url_encode(&state),
        url_encode(&code_challenge),
    );

    open_system_browser(&auth_url)?;

    let params = wait_for_callback(
        v4_listener,
        v6_listener,
        "Xbox Live",
        "Connected to Xbox Live! You can close this tab and return to Curb.",
    )
    .await?;

    if let Some(err) = params.get("error") {
        let desc = params
            .get("error_description")
            .map(String::as_str)
            .unwrap_or("Sign-in was cancelled or denied.");
        return Err(format!("Microsoft sign-in failed ({err}): {desc}"));
    }

    let returned_state = params.get("state").map(String::as_str).unwrap_or("");
    if returned_state != state {
        return Err("Sign-in state mismatch — please try again.".into());
    }

    let code = params
        .get("code")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Microsoft did not return an authorization code.".to_string())?;

    let client = http_client();
    let form = [
        ("client_id", XBOX_AZURE_CLIENT_ID),
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", redirect_uri.as_str()),
        ("code_verifier", code_verifier.as_str()),
        ("scope", MS_SCOPES),
    ];

    let token_resp: Value = client
        .post(MS_TOKEN_URL)
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("Failed to reach Microsoft token endpoint: {e}"))?
        .json()
        .await
        .map_err(|e| format!("Invalid Microsoft token response: {e}"))?;

    let ms_access_token = token_resp
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            let detail = token_resp
                .get("error_description")
                .and_then(Value::as_str)
                .unwrap_or("missing access_token");
            format!("Microsoft token exchange failed: {detail}")
        })?;

    let refresh_token = token_resp
        .get("refresh_token")
        .and_then(Value::as_str)
        .ok_or_else(|| "Microsoft did not return a refresh_token.".to_string())?
        .to_string();

    exchange_ms_token_for_xbox(&client, ms_access_token, refresh_token).await
}

/// Silently refreshes an expired Xbox Live XSTS token using the stored Microsoft `refresh_token`.
pub async fn refresh_xbox_live_xsts(refresh_token: &str) -> Result<XboxConnectResult, String> {
    let client = http_client();
    let form = [
        ("client_id", XBOX_AZURE_CLIENT_ID),
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("scope", MS_SCOPES),
    ];

    let token_resp: Value = client
        .post(MS_TOKEN_URL)
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("Failed to refresh Microsoft token: {e}"))?
        .json()
        .await
        .map_err(|e| format!("Invalid Microsoft refresh response: {e}"))?;

    let ms_access_token = token_resp
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            let detail = token_resp
                .get("error_description")
                .and_then(Value::as_str)
                .unwrap_or("missing access_token");
            format!("Microsoft token refresh failed: {detail}")
        })?;

    let next_refresh = token_resp
        .get("refresh_token")
        .and_then(Value::as_str)
        .unwrap_or(refresh_token)
        .to_string();

    exchange_ms_token_for_xbox(&client, ms_access_token, next_refresh).await
}

/// Returns `true` if the cached XSTS token is missing, unparseable, or expires within 15 minutes.
pub fn is_xsts_expired_or_expiring(expires_at: Option<&str>) -> bool {
    let Some(raw) = expires_at else {
        return true;
    };
    let Ok(parsed) = DateTime::parse_from_rfc3339(raw) else {
        return true;
    };
    let expiry_utc = parsed.with_timezone(&Utc);
    expiry_utc <= Utc::now() + chrono::Duration::minutes(15)
}

async fn exchange_ms_token_for_xbox(
    client: &reqwest::Client,
    ms_access_token: &str,
    refresh_token: String,
) -> Result<XboxConnectResult, String> {
    // 1. Exchange Microsoft OAuth access_token for Xbox Live User Token.
    let xbl_body = json!({
        "Properties": {
            "AuthMethod": "RPS",
            "SiteName": "user.auth.xboxlive.com",
            "RpsTicket": format!("d={ms_access_token}")
        },
        "RelyingParty": "http://auth.xboxlive.com",
        "TokenType": "JWT"
    });

    let xbl_resp = client
        .post(XBL_USER_AUTH_URL)
        .header("Accept", "application/json")
        .header("x-xbl-contract-version", "1")
        .json(&xbl_body)
        .send()
        .await
        .map_err(|e| format!("Xbox Live user authentication failed: {e}"))?;

    if !xbl_resp.status().is_success() {
        return Err(format!(
            "Xbox Live user authentication returned HTTP {}",
            xbl_resp.status()
        ));
    }
    let xbl_json: Value = xbl_resp
        .json()
        .await
        .map_err(|e| format!("Invalid Xbox Live user token JSON: {e}"))?;

    let xbl_token = xbl_json
        .get("Token")
        .and_then(Value::as_str)
        .ok_or_else(|| "Xbox Live user response missing Token".to_string())?;

    // 2. Exchange Xbox Live User Token for XSTS Token (returns XUID + Gamertag + uhs).
    let xsts_body = json!({
        "Properties": {
            "SandboxId": "RETAIL",
            "UserTokens": [xbl_token]
        },
        "RelyingParty": "http://xboxlive.com",
        "TokenType": "JWT"
    });

    let xsts_resp = client
        .post(XSTS_AUTH_URL)
        .header("Accept", "application/json")
        .header("x-xbl-contract-version", "1")
        .json(&xsts_body)
        .send()
        .await
        .map_err(|e| format!("Xbox Live XSTS authorization failed: {e}"))?;

    if !xsts_resp.status().is_success() {
        let status = xsts_resp.status();
        let body = xsts_resp.text().await.unwrap_or_default();
        if body.contains("2148916233") {
            return Err("This Microsoft account does not have an Xbox Live profile yet.".into());
        }
        return Err(format!("Xbox Live XSTS authorization returned HTTP {status}"));
    }

    let xsts_json: Value = xsts_resp
        .json()
        .await
        .map_err(|e| format!("Invalid Xbox Live XSTS JSON: {e}"))?;

    let xsts_token = xsts_json
        .get("Token")
        .and_then(Value::as_str)
        .ok_or_else(|| "Xbox Live XSTS response missing Token".to_string())?;
    let not_after = xsts_json
        .get("NotAfter")
        .and_then(Value::as_str)
        .map(ToString::to_string);

    let xui = xsts_json
        .get("DisplayClaims")
        .and_then(|c| c.get("xui"))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .ok_or_else(|| "Xbox Live XSTS response missing DisplayClaims.xui".to_string())?;

    let uhs = xui
        .get("uhs")
        .and_then(Value::as_str)
        .ok_or_else(|| "Xbox Live XSTS response missing uhs".to_string())?;
    let xuid = xui
        .get("xid")
        .and_then(Value::as_str)
        .ok_or_else(|| "Xbox Live XSTS response missing XUID (xid)".to_string())?
        .to_string();
    let gamertag = xui
        .get("gtg")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    Ok(XboxConnectResult {
        xuid,
        gamertag,
        refresh_token,
        xsts_header: format!("XBL3.0 x={uhs};{xsts_token}"),
        xsts_expires_at: not_after,
    })
}

/// Runs a 1-click Steam OpenID 2.0 sign-in flow in the user's default browser (no API key needed).
pub async fn connect_steam() -> Result<SteamConnectResult, String> {
    let (v4_listener, v6_listener, port) = bind_localhost_callback().await?;
    let realm = format!("http://localhost:{port}/");
    let return_to = format!("http://localhost:{port}/callback");

    let auth_url = format!(
        "{STEAM_OPENID_URL}?openid.ns={}&openid.mode=checkid_setup&openid.return_to={}&openid.realm={}&openid.identity={}&openid.claimed_id={}",
        url_encode("http://specs.openid.net/auth/2.0"),
        url_encode(&return_to),
        url_encode(&realm),
        url_encode("http://specs.openid.net/auth/2.0/identifier_select"),
        url_encode("http://specs.openid.net/auth/2.0/identifier_select"),
    );

    open_system_browser(&auth_url)?;

    let params = wait_for_callback(
        v4_listener,
        v6_listener,
        "Steam",
        "Connected to Steam! You can close this tab and return to Curb.",
    )
    .await?;

    let mode = params.get("openid.mode").map(String::as_str).unwrap_or("");
    if mode != "id_res" {
        return Err("Steam sign-in was cancelled.".into());
    }

    let claimed_id = params
        .get("openid.claimed_id")
        .ok_or_else(|| "Steam did not return a claimed_id.".to_string())?;
    let steam_id64 = extract_steam_id64_from_claimed_id(claimed_id)
        .ok_or_else(|| "Could not parse SteamID64 from Steam sign-in response.".to_string())?;

    // Verify the OpenID assertion directly with Steam.
    let mut verify_form: Vec<(String, String)> = params
        .iter()
        .filter(|(k, _)| k.starts_with("openid."))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (k, v) in &mut verify_form {
        if k == "openid.mode" {
            *v = "check_authentication".to_string();
        }
    }

    let client = http_client();
    let verify_text = client
        .post(STEAM_OPENID_URL)
        .form(&verify_form)
        .send()
        .await
        .map_err(|e| format!("Failed to verify Steam sign-in: {e}"))?
        .text()
        .await
        .map_err(|e| format!("Failed to read Steam verification response: {e}"))?;

    if !verify_text.contains("is_valid:true") {
        return Err("Steam OpenID verification failed.".into());
    }

    // Best-effort lookup of the user's Steam display name via miniprofile JSON.
    let display_name = fetch_steam_persona_name(&client, steam_id64).await;

    Ok(SteamConnectResult {
        steam_id64,
        display_name,
    })
}

/// Validates a Discord user ID against Lanyard (`https://api.lanyard.rest/v1/users/<id>`)
/// and fetches the user's Discord display name.
pub async fn connect_discord_lanyard(
    raw_user_id: &str,
    base_url: Option<&str>,
) -> Result<DiscordConnectResult, String> {
    let user_id = raw_user_id.trim();
    if user_id.is_empty()
        || user_id.len() < 15
        || user_id.len() > 22
        || !user_id.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(
            "Enter a valid numeric Discord User ID (17–20 digits, found via Discord Developer Mode)."
                .into(),
        );
    }

    let base = base_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("https://api.lanyard.rest")
        .trim_end_matches('/');
    let url = format!("{base}/v1/users/{user_id}");

    let client = http_client();
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("Failed to reach Lanyard ({base}): {e}"))?;

    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("Failed to read Lanyard response: {e}"))?;

    if status == reqwest::StatusCode::NOT_FOUND || body.contains("user_not_monitored") {
        return Err(
            "Discord user is not monitored by Lanyard yet. Join discord.gg/lanyard with your Discord account and try again."
                .into(),
        );
    }
    if !status.is_success() {
        return Err(format!("Lanyard returned HTTP {status}"));
    }

    let user = crate::presence::parse_discord_lanyard_user_json(&body)?;
    Ok(DiscordConnectResult {
        user_id: user.id.clone(),
        display_name: user.display_name(),
    })
}

async fn fetch_steam_persona_name(client: &reqwest::Client, steam_id64: u64) -> Option<String> {
    if steam_id64 <= STEAM_ID64_BASE {
        return None;
    }
    let account_id = steam_id64 - STEAM_ID64_BASE;
    let url = format!("https://steamcommunity.com/miniprofile/{account_id}/json");
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let v: Value = resp.json().await.ok()?;
    v.get("persona_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

pub fn extract_steam_id64_from_claimed_id(claimed_id: &str) -> Option<u64> {
    let trimmed = claimed_id.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("https://steamcommunity.com/openid/id/")
        .or_else(|| trimmed.strip_prefix("http://steamcommunity.com/openid/id/"))?;
    let id = rest.parse::<u64>().ok()?;
    (id > STEAM_ID64_BASE).then_some(id)
}

fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent("Curb/1.0")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

async fn bind_localhost_callback() -> Result<(TcpListener, Option<TcpListener>, u16), String> {
    let v4 = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("Failed to start local sign-in listener: {e}"))?;
    let port = v4
        .local_addr()
        .map_err(|e| format!("Failed to read local listener port: {e}"))?
        .port();
    // Best-effort IPv6 loopback listener on the same port in case the browser resolves localhost -> ::1.
    let v6 = TcpListener::bind(format!("[::1]:{port}")).await.ok();
    Ok((v4, v6, port))
}

async fn wait_for_callback(
    v4: TcpListener,
    v6: Option<TcpListener>,
    provider_name: &str,
    success_message: &str,
) -> Result<HashMap<String, String>, String> {
    let accept_fut = async {
        loop {
            let mut stream = if let Some(ref v6_l) = v6 {
                tokio::select! {
                    res = v4.accept() => res.map_err(|e| e.to_string())?.0,
                    res = v6_l.accept() => res.map_err(|e| e.to_string())?.0,
                }
            } else {
                v4.accept().await.map_err(|e| e.to_string())?.0
            };

            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or("");
            let path = first_line.split_whitespace().nth(1).unwrap_or("/");

            if !path.starts_with("/callback") {
                let not_found = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(not_found.as_bytes()).await;
                let _ = stream.shutdown().await;
                continue;
            }

            let html = format!(
                "<!doctype html><html><head><meta charset=\"utf-8\"><title>Curb — {provider_name}</title>\
                <style>body{{font-family:system-ui,-apple-system,sans-serif;background:#0f1117;color:#eef1f6;\
                display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;}}\
                .card{{background:#181c24;border:1px solid #2b3240;border-radius:14px;padding:32px 36px;\
                max-width:420px;text-align:center;box-shadow:0 12px 32px rgba(0,0,0,.35);}}\
                h1{{font-size:20px;margin:0 0 10px;color:#4ade80;}}p{{margin:0;color:#b8c0d0;line-height:1.5;}}</style>\
                </head><body><div class=\"card\"><h1>All Set!</h1><p>{success_message}</p></div></body></html>"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                html.len(),
                html
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;

            let query = path.split_once('?').map(|(_, q)| q).unwrap_or("");
            return Ok(parse_query_string(query));
        }
    };

    tokio::time::timeout(AUTH_TIMEOUT, accept_fut)
        .await
        .map_err(|_| format!("{provider_name} sign-in timed out after 3 minutes."))?
}

fn generate_pkce_pair() -> (String, String) {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let verifier = URL_SAFE_NO_PAD.encode(bytes);
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(digest);
    (verifier, challenge)
}

fn random_hex(num_bytes: usize) -> String {
    let mut bytes = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{:02X}", b));
            }
        }
    }
    out
}

pub fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn parse_query_string(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(url_decode(k), url_decode(v));
    }
    map
}

fn open_system_browser(url: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn()
            .map_err(|e| format!("Could not open browser: {e}"))?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        Command::new("xdg-open")
            .arg(url)
            .spawn()
            .map_err(|e| format!("Could not open browser: {e}"))?;
        Ok(())
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    {
        let _ = url;
        Err("Opening browser is not supported on this OS".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_challenge_matches_s256_of_verifier() {
        let (verifier, challenge) = generate_pkce_pair();
        assert!(verifier.len() >= 43);
        let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        assert_eq!(challenge, expected);
    }

    #[test]
    fn parses_query_string_and_steam_claimed_id() {
        let q = "openid.mode=id_res&openid.claimed_id=https%3A%2F%2Fsteamcommunity.com%2Fopenid%2Fid%2F76561198012345678&state=abc+123";
        let map = parse_query_string(q);
        assert_eq!(map.get("openid.mode").map(String::as_str), Some("id_res"));
        assert_eq!(map.get("state").map(String::as_str), Some("abc 123"));
        let id = extract_steam_id64_from_claimed_id(map.get("openid.claimed_id").unwrap());
        assert_eq!(id, Some(76561198012345678));
    }

    #[test]
    fn checks_xsts_expiry_window() {
        assert!(is_xsts_expired_or_expiring(None));
        assert!(is_xsts_expired_or_expiring(Some("not-a-timestamp")));
        assert!(is_xsts_expired_or_expiring(Some("2020-01-01T00:00:00Z")));
        let soon = (Utc::now() + chrono::Duration::minutes(10)).to_rfc3339();
        assert!(is_xsts_expired_or_expiring(Some(&soon)));
        let future = (Utc::now() + chrono::Duration::hours(5)).to_rfc3339();
        assert!(!is_xsts_expired_or_expiring(Some(&future)));
    }

    #[test]
    fn url_encode_and_decode_roundtrip_and_handle_edge_cases() {
        let raw = "hello world+a/b?c=1&d=é";
        let encoded = url_encode(raw);
        assert!(!encoded.contains(' '));
        assert!(!encoded.contains('&'));
        assert_eq!(url_decode(&encoded), raw);

        // Plus sign decodes as space; malformed percent escapes are preserved literally.
        assert_eq!(url_decode("a+b%ZZ%2"), "a b%ZZ%2");

        // Query string handles empty segments and valueless keys.
        let map = parse_query_string("&flag&&key=val%201&");
        assert_eq!(map.get("flag").map(String::as_str), Some(""));
        assert_eq!(map.get("key").map(String::as_str), Some("val 1"));
    }

    #[test]
    fn extracts_steam_id64_only_from_valid_openid_claimed_ids() {
        assert_eq!(
            extract_steam_id64_from_claimed_id("http://steamcommunity.com/openid/id/76561198012345678"),
            Some(76561198012345678)
        );
        assert_eq!(
            extract_steam_id64_from_claimed_id("https://steamcommunity.com/openid/id/76561198012345678/"),
            Some(76561198012345678)
        );
        assert_eq!(
            extract_steam_id64_from_claimed_id("https://evil.example/openid/id/76561198012345678"),
            None
        );
        assert_eq!(
            extract_steam_id64_from_claimed_id("https://steamcommunity.com/openid/id/12345"),
            None
        );
        assert_eq!(
            extract_steam_id64_from_claimed_id("https://steamcommunity.com/openid/id/notanumber"),
            None
        );
    }

    #[tokio::test]
    async fn localhost_callback_ignores_favicon_and_parses_callback_query() {
        let (v4, v6, port) = bind_localhost_callback().await.unwrap();
        let server = tokio::spawn(async move {
            wait_for_callback(v4, v6, "TestProvider", "Done!").await
        });

        // First request: /favicon.ico should be ignored with 404.
        {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            s.write_all(b"GET /favicon.ico HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            let mut buf = vec![0u8; 256];
            let n = s.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).contains("404"));
        }

        // Second request: actual OAuth callback.
        {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            s.write_all(
                b"GET /callback?code=auth123&state=xyz%2B1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .await
            .unwrap();
            let mut buf = vec![0u8; 1024];
            let n = s.read(&mut buf).await.unwrap();
            let resp = String::from_utf8_lossy(&buf[..n]);
            assert!(resp.contains("200 OK"));
            assert!(resp.contains("Done!"));
        }

        let params = server.await.unwrap().unwrap();
        assert_eq!(params.get("code").map(String::as_str), Some("auth123"));
        assert_eq!(params.get("state").map(String::as_str), Some("xyz+1"));
    }
}
