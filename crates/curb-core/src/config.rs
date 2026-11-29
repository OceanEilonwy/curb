use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::presets::SteamPresetConfig;
use crate::verify::BinaryIdentity;

pub const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Common web browsers and command shells that are never allowed to silently
/// inherit network access via a parent app's sub-process rule.
pub const RESTRICTED_SUBPROCESS_NAMES: &[&str] = &[
    "msedge.exe",
    "chrome.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "arc.exe",
    "iexplore.exe",
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wt.exe",
    "curl.exe",
    "wget.exe",
    "winget.exe",
    "bitsadmin.exe",
    "certutil.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "python.exe",
    "pythonw.exe",
    "node.exe",
    // Linux / Unix browsers, shells, and transfer/package tools
    "firefox",
    "firefox-bin",
    "firefox-esr",
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "chrome",
    "brave",
    "brave-browser",
    "opera",
    "vivaldi",
    "vivaldi-bin",
    "epiphany",
    "bash",
    "sh",
    "dash",
    "zsh",
    "fish",
    "ksh",
    "csh",
    "tcsh",
    "curl",
    "wget",
    "python",
    "python3",
    "node",
    "perl",
    "ruby",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "ssh",
    "scp",
    "sftp",
    "rsync",
    "apt",
    "apt-get",
    "dpkg",
    "dnf",
    "yum",
    "rpm",
    "pacman",
    "yay",
    "paru",
    "zypper",
    "flatpak",
    "snap",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EnforcementMode {
    Enforcing,
    PausedUntil { until: DateTime<Utc> },
    Disabled,
}

impl Default for EnforcementMode {
    fn default() -> Self {
        Self::Enforcing
    }
}

impl EnforcementMode {
    /// Returns true if traffic should currently be filtered (accounts for expired pauses).
    pub fn is_actively_enforcing(&self, now: DateTime<Utc>) -> bool {
        match self {
            Self::Enforcing => true,
            Self::PausedUntil { until } => now >= *until,
            Self::Disabled => false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BaselinePolicy {
    /// Allow DHCP leases on Wi-Fi / Ethernet adapters.
    pub dhcp: bool,
    /// Allow localhost loopback (127.0.0.1 / ::1) required for local app IPC.
    pub loopback: bool,
    /// Allow NTP time sync (UDP 123) so HTTPS/TLS certificate checks stay valid.
    pub ntp: bool,
    /// Allow Windows NCSI connectivity probes to avoid false "No Internet" flags.
    pub ncsi: bool,
}

impl Default for BaselinePolicy {
    fn default() -> Self {
        Self {
            dhcp: true,
            loopback: true,
            ntp: true,
            ncsi: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum VerificationMethod {
    Signature {
        subject_cn: String,
        #[serde(default)]
        issuer_cn: Option<String>,
        #[serde(default)]
        product_name: Option<String>,
        #[serde(default)]
        original_filename: Option<String>,
    },
    Hash {
        sha256: String,
        filename_hint: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExecutableMatcher {
    SteamGame {
        app_id: u32,
        install_dir: String,
        verification: VerificationMethod,
    },
    Signature {
        subject_cn: String,
        #[serde(default)]
        issuer_cn: Option<String>,
        #[serde(default)]
        product_name: Option<String>,
        #[serde(default)]
        original_filename: Option<String>,
    },
    Hash {
        sha256: String,
        filename_hint: String,
    },
    /// Matches an executable by canonical path (e.g. `"/usr/bin/discord"`) or
    /// relative path suffix (e.g. `"ubuntu12_32/steam"`). Used on Linux where
    /// ELF binaries do not carry Authenticode signatures.
    Path {
        path: String,
        filename_hint: String,
    },
}

impl ExecutableMatcher {
    pub fn is_signed(&self) -> bool {
        matches!(
            self,
            Self::Signature { .. }
                | Self::SteamGame {
                    verification: VerificationMethod::Signature { .. },
                    ..
                }
        )
    }

    /// Returns `true` when this matcher verifies executables by SHA-256 hash.
    pub fn is_hash(&self) -> bool {
        matches!(
            self,
            Self::Hash { .. }
                | Self::SteamGame {
                    verification: VerificationMethod::Hash { .. },
                    ..
                }
        )
    }

    /// Returns `true` when this is a hash-based rule whose on-disk binary at the
    /// same known path (or Steam install directory + filename) has a *different*
    /// SHA-256 hash — indicating the app was updated (or replaced in place).
    pub fn matches_updated_path(&self, exe_path: Option<&str>, binary: &BinaryIdentity) -> bool {
        if !self.is_hash() || binary.path.is_empty() || self.matches(binary) {
            return false;
        }
        let actual_norm = binary.path.replace('\\', "/").to_ascii_lowercase();
        if let Some(expected) = exe_path {
            if !expected.is_empty() {
                let exp_norm = expected.replace('\\', "/").to_ascii_lowercase();
                if actual_norm == exp_norm {
                    return true;
                }
            }
        }
        if let Self::SteamGame {
            install_dir,
            verification: VerificationMethod::Hash { filename_hint, .. },
            ..
        } = self
        {
            let mut dir_norm = install_dir.replace('\\', "/").to_ascii_lowercase();
            if !dir_norm.ends_with('/') {
                dir_norm.push('/');
            }
            if actual_norm.starts_with(&dir_norm)
                && (filename_hint.is_empty()
                    || binary.filename.eq_ignore_ascii_case(filename_hint))
            {
                return true;
            }
        }
        false
    }

    /// Updates the stored SHA-256 digest when an admin re-approves an updated binary.
    pub fn update_hash(&mut self, new_sha256: String) -> bool {
        match self {
            Self::Hash { sha256, .. } => {
                *sha256 = new_sha256;
                true
            }
            Self::SteamGame {
                verification: VerificationMethod::Hash { sha256, .. },
                ..
            } => {
                *sha256 = new_sha256;
                true
            }
            _ => false,
        }
    }

    /// Evaluates whether a verified binary matches this rule.
    pub fn matches(&self, binary: &BinaryIdentity) -> bool {
        match self {
            Self::SteamGame { verification, .. } => match_verification(verification, binary),
            Self::Signature {
                subject_cn,
                issuer_cn,
                product_name,
                original_filename,
            } => match_signature(
                subject_cn,
                issuer_cn.as_deref(),
                product_name.as_deref(),
                original_filename.as_deref(),
                binary,
            ),
            Self::Hash { sha256, .. } => binary.sha256.eq_ignore_ascii_case(sha256),
            Self::Path {
                path,
                filename_hint,
            } => {
                if !filename_hint.is_empty() && !binary.filename.eq_ignore_ascii_case(filename_hint)
                {
                    return false;
                }
                let expected = path.replace('\\', "/");
                let actual = binary.path.replace('\\', "/");
                if expected.starts_with('/') {
                    actual == expected
                } else {
                    actual.ends_with(&format!("/{expected}")) || actual == expected
                }
            }
        }
    }
}

fn match_verification(method: &VerificationMethod, binary: &BinaryIdentity) -> bool {
    match method {
        VerificationMethod::Signature {
            subject_cn,
            issuer_cn,
            product_name,
            original_filename,
        } => match_signature(
            subject_cn,
            issuer_cn.as_deref(),
            product_name.as_deref(),
            original_filename.as_deref(),
            binary,
        ),
        VerificationMethod::Hash { sha256, .. } => binary.sha256.eq_ignore_ascii_case(sha256),
    }
}

fn match_signature(
    subject_cn: &str,
    issuer_cn: Option<&str>,
    product_name: Option<&str>,
    original_filename: Option<&str>,
    binary: &BinaryIdentity,
) -> bool {
    let Some(sig) = &binary.signature else {
        return false;
    };
    if !sig.trusted {
        return false;
    }
    if !sig.subject_cn.eq_ignore_ascii_case(subject_cn) {
        return false;
    }
    if let Some(expected_issuer) = issuer_cn {
        if !sig.issuer_cn.eq_ignore_ascii_case(expected_issuer) {
            return false;
        }
    }
    if let Some(expected_product) = product_name {
        let stem = binary
            .filename
            .strip_suffix(".exe")
            .or_else(|| binary.filename.strip_suffix(".EXE"))
            .unwrap_or(&binary.filename);
        match &binary.product_name {
            Some(actual) if actual.eq_ignore_ascii_case(expected_product) => {}
            Some(_)
                if original_filename.is_some() && stem.eq_ignore_ascii_case(expected_product) => {}
            Some(_) => return false,
            None => {
                if !stem.eq_ignore_ascii_case(expected_product) {
                    return false;
                }
            }
        }
    }
    if let Some(expected_file) = original_filename {
        if let Some(orig) = binary
            .original_filename
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            if orig.eq_ignore_ascii_case(expected_file) {
                // Exact PE OriginalFilename match.
            } else if binary.filename.eq_ignore_ascii_case(expected_file)
                && !is_restricted_subprocess(orig)
            {
                // Allow apphost/.NET/Electron binaries whose internal PE OriginalFilename is
                // e.g. "App.dll", while blocking renamed restricted browsers/shells (e.g.
                // powershell.exe renamed to msedge.exe).
            } else {
                return false;
            }
        } else if !binary.filename.eq_ignore_ascii_case(expected_file) {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkPolicy {
    pub allow_tcp: bool,
    pub allow_udp: bool,
    /// `None` means any destination IP is permitted for this app.
    /// `Some(domains)` restricts outbound traffic exclusively to IPs resolved
    /// via Curb's local DNS proxy for matching domain patterns.
    #[serde(default)]
    pub dns_whitelist: Option<Vec<String>>,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            allow_tcp: true,
            allow_udp: true,
            dns_whitelist: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SubprocessPolicy {
    Disabled,
    /// Allow child processes sharing the same trusted signer or install directory,
    /// while always excluding browsers and command shells.
    #[default]
    SameSignerOrDir,
    /// Allow any child process except browsers and command shells.
    AnyExceptRestricted,
}

impl SubprocessPolicy {
    pub fn allows_child(&self, parent: &BinaryIdentity, child: &BinaryIdentity) -> bool {
        if !parent.filename.eq_ignore_ascii_case(&child.filename)
            && is_restricted_subprocess(&child.filename)
        {
            return false;
        }
        match self {
            Self::Disabled => false,
            Self::AnyExceptRestricted => true,
            Self::SameSignerOrDir => {
                let same_signer = match (&parent.signature, &child.signature) {
                    (Some(ps), Some(cs)) if ps.trusted && cs.trusted => {
                        ps.subject_cn.eq_ignore_ascii_case(&cs.subject_cn)
                    }
                    _ => false,
                };
                if same_signer {
                    return true;
                }
                let parent_dir = parent_directory(&parent.path);
                let child_dir = parent_directory(&child.path);
                match (parent_dir, child_dir) {
                    (Some(p), Some(c)) => c.to_ascii_lowercase().starts_with(&p.to_ascii_lowercase()),
                    _ => false,
                }
            }
        }
    }
}

pub fn is_restricted_subprocess(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    RESTRICTED_SUBPROCESS_NAMES.iter().any(|r| *r == lower)
}

fn parent_directory(path: &str) -> Option<String> {
    let normalized = path.replace('\\', "/");
    let (dir, _) = normalized.rsplit_once('/')?;
    if dir.is_empty() {
        None
    } else {
        Some(format!("{dir}/"))
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Rule {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub matcher: ExecutableMatcher,
    pub network: NetworkPolicy,
    pub subprocesses: SubprocessPolicy,
    pub exe_hint: String,
    /// Full executable path captured when the rule was created, enabling proactive
    /// 0ms WFP filter installation even before the application launches.
    #[serde(default)]
    pub exe_path: Option<String>,
    /// Optional interval-based playtime limit (primarily for Steam games).
    #[serde(default)]
    pub playtime_limit: Option<crate::playtime::PlaytimeLimitConfig>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PresetsConfig {
    pub steam: SteamPresetConfig,
    /// Generic state storage for all additional preset plugins keyed by `PresetPlugin::id()`.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub plugins: std::collections::BTreeMap<String, crate::presets::PresetState>,
}

impl Default for PresetsConfig {
    fn default() -> Self {
        Self {
            steam: SteamPresetConfig::default(),
            plugins: std::collections::BTreeMap::new(),
        }
    }
}

impl PresetsConfig {
    /// Returns the generic [`PresetState`] for `preset_id` (bridging legacy `steam` field).
    pub fn state_for(&self, preset_id: &str) -> Option<crate::presets::PresetState> {
        if preset_id == "steam" {
            Some(self.steam.to_preset_state())
        } else {
            self.plugins.get(preset_id).cloned()
        }
    }

    /// Updates the generic [`PresetState`] for `preset_id` (bridging legacy `steam` field).
    pub fn set_state(&mut self, preset_id: &str, state: crate::presets::PresetState) {
        if preset_id == "steam" {
            self.steam = SteamPresetConfig::from_preset_state(&state);
        } else {
            self.plugins.insert(preset_id.to_string(), state);
        }
    }
}

/// Connected gaming accounts used by Curb for confident match-aware and lobby-aware presence
/// (Steam API / Rich Presence, Discord Rich Presence via Lanyard, and Xbox Live Presence).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PresenceAccountsConfig {
    /// Connected Steam account (`SteamID64`, from 1-click Steam OpenID sign-in).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steam_id64: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steam_display_name: Option<String>,
    /// Optional Steam Web API key (`ISteamUser/GetPlayerSummaries`) for lobby/server presence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steam_api_key: Option<String>,
    /// Connected Xbox Live account (from 1-click Microsoft OAuth2 PKCE sign-in).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xbox_xuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xbox_gamertag: Option<String>,
    /// Long-lived Microsoft OAuth2 refresh token used to silently renew XBL/XSTS tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xbox_refresh_token: Option<String>,
    /// Cached `XBL3.0 x=<uhs>;<token>` authorization header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xbox_xsts_token: Option<String>,
    /// ISO-8601 expiry timestamp (`NotAfter`) for `xbox_xsts_token`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xbox_xsts_expires_at: Option<String>,
    /// Connected Discord user ID (snowflake) queried via Lanyard (`https://api.lanyard.rest/v1/users/<id>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discord_user_id: Option<String>,
    /// Optional cached Discord username / global display name from Lanyard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discord_username: Option<String>,
    /// Optional custom Lanyard base URL (defaults to `https://api.lanyard.rest` when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discord_lanyard_base_url: Option<String>,
}

impl PresenceAccountsConfig {
    /// Returns `true` when an Xbox Live account is connected (XUID plus refresh or XSTS token).
    pub fn is_xbox_connected(&self) -> bool {
        self.xbox_xuid
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            && (self
                .xbox_refresh_token
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
                || self
                    .xbox_xsts_token
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty()))
    }

    /// Returns `true` when a Steam account is explicitly connected via 1-click sign-in.
    pub fn is_steam_connected(&self) -> bool {
        self.steam_id64.is_some()
    }

    /// Returns `true` when a Discord account (Lanyard user ID) is connected.
    pub fn is_discord_connected(&self) -> bool {
        self.discord_user_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    }

    /// Returns `true` when at least one presence account (Xbox Live, Steam, or Discord) is connected.
    pub fn has_any_connected(&self) -> bool {
        self.is_xbox_connected() || self.is_steam_connected() || self.is_discord_connected()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Config {
    pub schema_version: u32,
    pub mode: EnforcementMode,
    pub baseline: BaselinePolicy,
    pub presets: PresetsConfig,
    /// Global master toggle allowing an admin to disable all playtime limits across all games.
    #[serde(default = "default_true")]
    pub playtime_limits_enabled: bool,
    /// Connected Steam / Xbox Live accounts for match-aware presence detection.
    #[serde(default)]
    pub presence_accounts: PresenceAccountsConfig,
    pub rules: Vec<Rule>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            mode: EnforcementMode::Enforcing,
            baseline: BaselinePolicy::default(),
            presets: PresetsConfig::default(),
            playtime_limits_enabled: true,
            presence_accounts: PresenceAccountsConfig::default(),
            rules: Vec::new(),
        }
    }
}

impl Config {
    /// Migrates legacy rules created in v0.2.0–v0.2.2 that stored a UI display
    /// name in `product_name` alongside `original_filename` (causing signed rules
    /// to never match when PE `ProductName` differed or was absent).
    /// Returns `true` if any rule was updated.
    pub fn migrate_legacy_rules(&mut self) -> bool {
        let mut changed = false;
        for rule in &mut self.rules {
            match &mut rule.matcher {
                ExecutableMatcher::Signature {
                    product_name,
                    original_filename,
                    ..
                }
                | ExecutableMatcher::SteamGame {
                    verification:
                        VerificationMethod::Signature {
                            product_name,
                            original_filename,
                            ..
                        },
                    ..
                } => {
                    if original_filename.is_some() && product_name.is_some() {
                        *product_name = None;
                        changed = true;
                    }
                }
                _ => {}
            }
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::SignatureInfo;

    fn sample_signed(name: &str, signer: &str, product: &str, path: &str) -> BinaryIdentity {
        BinaryIdentity {
            path: path.to_string(),
            filename: name.to_string(),
            sha256: "abc123".to_string(),
            signature: Some(SignatureInfo {
                trusted: true,
                subject_cn: signer.to_string(),
                issuer_cn: "DigiCert Trusted G4".to_string(),
            }),
            product_name: Some(product.to_string()),
            original_filename: Some(name.to_string()),
            file_description: Some(product.to_string()),
        }
    }

    #[test]
    fn signature_rule_requires_trusted_chain_and_product_match() {
        let matcher = ExecutableMatcher::Signature {
            subject_cn: "Microsoft Corporation".into(),
            issuer_cn: None,
            product_name: Some("Minecraft".into()),
            original_filename: None,
        };

        let minecraft = sample_signed(
            "Minecraft.exe",
            "Microsoft Corporation",
            "Minecraft",
            r"C:\Games\Minecraft\Minecraft.exe",
        );
        let edge = sample_signed(
            "msedge.exe",
            "Microsoft Corporation",
            "Microsoft Edge",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        );

        assert!(matcher.matches(&minecraft));
        assert!(!matcher.matches(&edge));
    }

    #[test]
    fn signature_rule_matches_signed_app_without_pe_product_metadata() {
        let signal = BinaryIdentity {
            path: r"C:\Users\alice\AppData\Local\Programs\signal-desktop\Signal.exe".into(),
            filename: "Signal.exe".into(),
            sha256: "abc123".into(),
            signature: Some(SignatureInfo {
                trusted: true,
                subject_cn: "Signal Messenger, LLC".into(),
                issuer_cn: "DigiCert Trusted G4".into(),
            }),
            product_name: None,
            original_filename: None,
            file_description: None,
        };
        let unrelated_same_signer = BinaryIdentity {
            path: r"C:\Users\alice\AppData\Local\Programs\signal-desktop\Updater.exe".into(),
            filename: "Updater.exe".into(),
            sha256: "def456".into(),
            signature: signal.signature.clone(),
            product_name: None,
            original_filename: None,
            file_description: None,
        };

        // New-style rule (no product_name, matches by trusted signer + filename)
        let new_rule = ExecutableMatcher::Signature {
            subject_cn: "Signal Messenger, LLC".into(),
            issuer_cn: None,
            product_name: None,
            original_filename: Some("Signal.exe".into()),
        };
        assert!(new_rule.matches(&signal));
        assert!(!new_rule.matches(&unrelated_same_signer));

        // Legacy v0.2.2 rule that stored display-name fallback ("Signal") in product_name
        let legacy_rule = ExecutableMatcher::Signature {
            subject_cn: "Signal Messenger, LLC".into(),
            issuer_cn: None,
            product_name: Some("Signal".into()),
            original_filename: Some("Signal.exe".into()),
        };
        assert!(legacy_rule.matches(&signal));
        assert!(!legacy_rule.matches(&unrelated_same_signer));
    }

    #[test]
    fn subprocess_policy_blocks_browsers_and_shells() {
        let game = sample_signed(
            "game.exe",
            "Ghost Ship Games",
            "DRG",
            r"D:\SteamLibrary\common\DRG\game.exe",
        );
        let helper = sample_signed(
            "helper.exe",
            "Ghost Ship Games",
            "DRG Helper",
            r"D:\SteamLibrary\common\DRG\bin\helper.exe",
        );
        let edge = sample_signed(
            "msedge.exe",
            "Microsoft Corporation",
            "Microsoft Edge",
            r"C:\Program Files\Edge\msedge.exe",
        );

        assert!(SubprocessPolicy::SameSignerOrDir.allows_child(&game, &helper));
        assert!(!SubprocessPolicy::SameSignerOrDir.allows_child(&game, &edge));
        assert!(!SubprocessPolicy::AnyExceptRestricted.allows_child(&game, &edge));
    }

    #[test]
    fn paused_mode_re_enforces_after_expiry() {
        let now = Utc::now();
        let future = EnforcementMode::PausedUntil {
            until: now + chrono::Duration::minutes(15),
        };
        let past = EnforcementMode::PausedUntil {
            until: now - chrono::Duration::seconds(1),
        };
        assert!(!future.is_actively_enforcing(now));
        assert!(past.is_actively_enforcing(now));
    }

    #[test]
    fn migrate_legacy_rules_clears_display_name_product_name_when_filename_present() {
        let mut cfg = Config::default();
        cfg.rules = vec![
            Rule {
                id: Uuid::new_v4(),
                name: "Mozilla Firefox".into(),
                enabled: true,
                matcher: ExecutableMatcher::Signature {
                    subject_cn: "Mozilla Corporation".into(),
                    issuer_cn: None,
                    product_name: Some("Mozilla Firefox".into()),
                    original_filename: Some("firefox.exe".into()),
                },
                network: NetworkPolicy::default(),
                subprocesses: SubprocessPolicy::SameSignerOrDir,
                exe_hint: "firefox.exe".into(),
                exe_path: None,
                playtime_limit: None,
                created_at: Utc::now(),
            },
            Rule {
                id: Uuid::new_v4(),
                name: "Minecraft".into(),
                enabled: true,
                matcher: ExecutableMatcher::Signature {
                    subject_cn: "Microsoft Corporation".into(),
                    issuer_cn: None,
                    product_name: Some("Minecraft".into()),
                    original_filename: None,
                },
                network: NetworkPolicy::default(),
                subprocesses: SubprocessPolicy::SameSignerOrDir,
                exe_hint: "Minecraft.exe".into(),
                exe_path: None,
                playtime_limit: None,
                created_at: Utc::now(),
            },
        ];

        // Before migration, a binary whose PE ProductName is "Firefox" failed to match "Mozilla Firefox".
        let firefox = sample_signed(
            "firefox.exe",
            "Mozilla Corporation",
            "Firefox",
            r"C:\Program Files\Mozilla Firefox\firefox.exe",
        );
        assert!(!cfg.rules[0].matcher.matches(&firefox));

        assert!(cfg.migrate_legacy_rules());
        assert!(!cfg.migrate_legacy_rules());

        // After migration, Firefox matches and product-only Minecraft rule is preserved.
        assert!(cfg.rules[0].matcher.matches(&firefox));
        assert!(matches!(
            &cfg.rules[1].matcher,
            ExecutableMatcher::Signature {
                product_name: Some(p),
                original_filename: None,
                ..
            } if p == "Minecraft"
        ));
    }

    #[test]
    fn presence_accounts_config_roundtrips_and_defaults_on_legacy_json() {
        // Older Config JSON without `presence_accounts` must still deserialize cleanly.
        let mut legacy_val = serde_json::to_value(Config::default()).unwrap();
        legacy_val.as_object_mut().unwrap().remove("presence_accounts");
        let parsed: Config = serde_json::from_value(legacy_val).unwrap();
        assert_eq!(parsed.presence_accounts, PresenceAccountsConfig::default());

        // Empty PresenceAccountsConfig omits None fields.
        let empty_json = serde_json::to_string(&PresenceAccountsConfig::default()).unwrap();
        assert_eq!(empty_json, "{}");

        // Populated PresenceAccountsConfig round-trips losslessly (including steam_api_key & discord).
        let populated = PresenceAccountsConfig {
            steam_id64: Some(76561198012345678),
            steam_display_name: Some("Spartan117".into()),
            steam_api_key: Some("ABCDEF0123456789ABCDEF0123456789".into()),
            xbox_xuid: Some("2533274790000001".into()),
            xbox_gamertag: Some("MasterChief".into()),
            xbox_refresh_token: Some("refresh-tok".into()),
            xbox_xsts_token: Some("XBL3.0 x=uhs;tok".into()),
            xbox_xsts_expires_at: Some("2026-12-01T00:00:00Z".into()),
            discord_user_id: Some("123456789012345678".into()),
            discord_username: Some("spartan117".into()),
            discord_lanyard_base_url: Some("https://lanyard.example.com".into()),
        };
        let encoded = serde_json::to_string(&populated).unwrap();
        assert!(encoded.contains("steam_api_key"));
        assert!(encoded.contains("discord_user_id"));
        let decoded: PresenceAccountsConfig = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, populated);
        assert!(decoded.is_discord_connected());
        assert!(decoded.has_any_connected());

        // Discord-only PresenceAccountsConfig satisfies has_any_connected().
        let discord_only = PresenceAccountsConfig {
            discord_user_id: Some("987654321098765432".into()),
            ..Default::default()
        };
        assert!(discord_only.is_discord_connected());
        assert!(discord_only.has_any_connected());

        // Legacy PresenceAccountsConfig JSON without `steam_api_key` or `discord_*` defaults to None.
        let legacy_presence = r#"{"steam_id64":76561198012345678,"steam_display_name":"Spartan117"}"#;
        let decoded_legacy: PresenceAccountsConfig = serde_json::from_str(legacy_presence).unwrap();
        assert_eq!(decoded_legacy.steam_id64, Some(76561198012345678));
        assert_eq!(decoded_legacy.steam_api_key, None);
        assert_eq!(decoded_legacy.discord_user_id, None);
    }
}
