use serde::{Deserialize, Serialize};

use crate::config::EnforcementMode;
use crate::ipc::{ProtectionTier, ServiceSnapshot};

/// Privilege posture of the OS user account running Curb (or the daily desktop user).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AccountPrivilege {
    /// Standard (non-administrator) OS account — ideal for tamper-resistant Full Protection.
    StandardUser,
    /// Account belongs to OS administrators (Windows `Administrators` group / UAC split-token,
    /// or Linux `sudo`/`wheel`/`admin` group). Can elevate and bypass Curb at the OS level.
    OsAdmin,
    /// Process is currently running elevated (Windows elevated token or Linux root `euid == 0`).
    ElevatedAdmin,
    /// Privilege level could not be determined on this host.
    #[default]
    Unknown,
}

impl AccountPrivilege {
    /// Returns `true` if this account can elevate to OS administrator / root privileges.
    pub fn is_admin_capable(self) -> bool {
        matches!(self, Self::OsAdmin | Self::ElevatedAdmin)
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::StandardUser => "Standard user (non-admin)",
            Self::OsAdmin => "OS Administrator account",
            Self::ElevatedAdmin => "Elevated Administrator / root",
            Self::Unknown => "Unknown account privilege",
        }
    }
}

/// Where the Curb binaries appear to be installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum InstallScope {
    /// Machine-wide system location (e.g. `C:\Program Files\Curb` or `/usr/bin`).
    AllUsers,
    /// Per-user location (e.g. `%LOCALAPPDATA%\Curb` or `~/.local/bin`).
    PerUser,
    /// Portable or development build location.
    #[default]
    Portable,
}

impl InstallScope {
    pub fn display_label(self) -> &'static str {
        match self {
            Self::AllUsers => "All Users (machine-wide)",
            Self::PerUser => "Per-User",
            Self::Portable => "Portable / dev build",
        }
    }
}

/// Expected installation profile used to evaluate whether setup meets user expectations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedInstallMode {
    /// Full Protection on a Standard (non-admin) daily account (tamper-resistant).
    FullTamperResistant,
    /// Full Protection on an OS Admin account (self-control / honor-system).
    FullSelfControl,
    /// Standard Mode (per-user voluntary browser proxy, no admin required).
    StandardMode,
}

impl ExpectedInstallMode {
    pub fn display_label(self) -> &'static str {
        match self {
            Self::FullTamperResistant => "Full Protection (Tamper-Resistant)",
            Self::FullSelfControl => "Full Protection (Admin / Self-Control)",
            Self::StandardMode => "Standard Mode (No Admin)",
        }
    }
}

/// Outcome severity of a single pre-flight or post-install verification check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckSeverity {
    Pass,
    Warn,
    Fail,
}

/// One line item in an installation verification report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallCheckItem {
    pub id: String,
    pub label: String,
    pub severity: CheckSeverity,
    pub detail: String,
    pub remediation: Option<String>,
}

/// Snapshot of host-level installation state gathered by OS adaptors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HostEnvironment {
    pub account_privilege: AccountPrivilege,
    pub account_detail: String,
    pub install_scope: InstallScope,
    pub install_location: String,
    pub service_installed: bool,
    pub service_running: bool,
    pub firewall_active: bool,
    pub data_dir_locked: bool,
    pub autostart_configured: bool,
}

/// Complete verification report comparing host state + service snapshot against expectations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallVerificationReport {
    pub expected_mode: ExpectedInstallMode,
    pub items: Vec<InstallCheckItem>,
}

impl InstallVerificationReport {
    pub fn overall_severity(&self) -> CheckSeverity {
        if self.items.iter().any(|i| i.severity == CheckSeverity::Fail) {
            CheckSeverity::Fail
        } else if self.items.iter().any(|i| i.severity == CheckSeverity::Warn) {
            CheckSeverity::Warn
        } else {
            CheckSeverity::Pass
        }
    }

    pub fn has_failures(&self) -> bool {
        self.overall_severity() == CheckSeverity::Fail
    }

    pub fn has_warnings(&self) -> bool {
        self.items.iter().any(|i| i.severity == CheckSeverity::Warn)
    }
}

/// Pre-flight advisory shown in Setup before committing to Full Protection or Standard Mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightAdvisory {
    pub severity: CheckSeverity,
    pub title: String,
    pub message: String,
    /// True when the user should explicitly confirm "Continue anyway" before proceeding.
    pub requires_continue_anyway: bool,
}

/// Builds a pre-flight advisory for the Setup screen given the detected account privilege,
/// installation scope, and whether the user selected Full Protection (`true`) or Standard Mode (`false`).
pub fn preflight_advisory(
    privilege: AccountPrivilege,
    scope: InstallScope,
    choice_is_full: bool,
) -> PreflightAdvisory {
    if !choice_is_full {
        return PreflightAdvisory {
            severity: CheckSeverity::Warn,
            title: "Voluntary per-user mode (not tamper-resistant)".into(),
            message: "Standard Mode only sets a per-user browser proxy—it does not install the system firewall, cannot block raw game sockets, and can be closed or bypassed from this account. Choose Full Protection for system-wide enforcement.".into(),
            requires_continue_anyway: false,
        };
    }

    if privilege.is_admin_capable() {
        let mut msg = "This OS account has administrator privileges, so you could still stop the Curb service, run recovery commands, or uninstall Curb. For tamper-resistant protection, switch to a Standard (non-admin) user account for daily use.".to_string();
        if scope == InstallScope::PerUser {
            msg.push_str(" Note: Curb is currently installed per-user, so a separate Standard user account will not have Curb in its Start Menu or tray—reinstall with \"All Users\" to protect other accounts.");
        }
        return PreflightAdvisory {
            severity: CheckSeverity::Warn,
            title: "You're signed in as an OS Administrator".into(),
            message: msg,
            requires_continue_anyway: true,
        };
    }

    if privilege == AccountPrivilege::StandardUser {
        let mut msg = "An administrator will need to approve one system elevation prompt to install the Curb service. After setup, this Standard account cannot stop or bypass Curb.".to_string();
        if scope == InstallScope::PerUser {
            msg.push_str(" (Tip: Curb is installed in your user folder; the firewall service stays locked in system storage, or reinstall for All Users to lock the app binary too.)");
        }
        return PreflightAdvisory {
            severity: CheckSeverity::Pass,
            title: "Standard user account — ready for Full Protection".into(),
            message: msg,
            requires_continue_anyway: false,
        };
    }

    PreflightAdvisory {
        severity: CheckSeverity::Pass,
        title: "Full Protection".into(),
        message: "Curb will prompt once for administrator approval to install the system firewall service.".into(),
        requires_continue_anyway: false,
    }
}

/// Infers the most likely expected install mode from a service snapshot and host environment.
pub fn infer_expected_mode(
    env: &HostEnvironment,
    snapshot: Option<&ServiceSnapshot>,
) -> ExpectedInstallMode {
    match snapshot.map(|s| s.protection_tier) {
        Some(ProtectionTier::StandardUser) => ExpectedInstallMode::StandardMode,
        Some(ProtectionTier::FullService) => {
            if env.account_privilege.is_admin_capable() {
                ExpectedInstallMode::FullSelfControl
            } else {
                ExpectedInstallMode::FullTamperResistant
            }
        }
        _ => {
            if env.service_installed || env.service_running {
                if env.account_privilege.is_admin_capable() {
                    ExpectedInstallMode::FullSelfControl
                } else {
                    ExpectedInstallMode::FullTamperResistant
                }
            } else {
                ExpectedInstallMode::FullTamperResistant
            }
        }
    }
}

/// Evaluates the host environment and optional live `ServiceSnapshot` against `expected_mode`.
pub fn evaluate_installation(
    env: &HostEnvironment,
    snapshot: Option<&ServiceSnapshot>,
    expected_mode: ExpectedInstallMode,
) -> InstallVerificationReport {
    let mut items = Vec::new();

    // 1. Account privilege posture
    let account_item = match expected_mode {
        ExpectedInstallMode::FullTamperResistant => match env.account_privilege {
            AccountPrivilege::StandardUser => InstallCheckItem {
                id: "account_privilege".into(),
                label: "Daily OS Account".into(),
                severity: CheckSeverity::Pass,
                detail: non_empty_or(
                    &env.account_detail,
                    "Standard (non-admin) user — cannot bypass Curb at the OS level.",
                ),
                remediation: None,
            },
            AccountPrivilege::OsAdmin | AccountPrivilege::ElevatedAdmin => InstallCheckItem {
                id: "account_privilege".into(),
                label: "Daily OS Account".into(),
                severity: CheckSeverity::Warn,
                detail: non_empty_or(
                    &env.account_detail,
                    "Account has OS Administrator privileges — Curb can be stopped or uninstalled by this user.",
                ),
                remediation: Some(
                    "For tamper-resistant protection, use a Standard (non-admin) OS account for daily use and keep the admin password with a trusted friend/partner.".into(),
                ),
            },
            AccountPrivilege::Unknown => InstallCheckItem {
                id: "account_privilege".into(),
                label: "Daily OS Account".into(),
                severity: CheckSeverity::Warn,
                detail: "Could not verify whether this OS account is a Standard user or Administrator.".into(),
                remediation: None,
            },
        },
        ExpectedInstallMode::FullSelfControl => InstallCheckItem {
            id: "account_privilege".into(),
            label: "Daily OS Account".into(),
            severity: if env.account_privilege.is_admin_capable() {
                CheckSeverity::Warn
            } else {
                CheckSeverity::Pass
            },
            detail: if env.account_privilege.is_admin_capable() {
                non_empty_or(
                    &env.account_detail,
                    "OS Administrator account (self-control mode — not tamper-resistant against OS admin actions).",
                )
            } else {
                non_empty_or(
                    &env.account_detail,
                    "Standard (non-admin) user — tamper-resistant.",
                )
            },
            remediation: if env.account_privilege.is_admin_capable() {
                Some("Switch to a Standard (non-admin) OS account if you want tamper-resistant enforcement.".into())
            } else {
                None
            },
        },
        ExpectedInstallMode::StandardMode => InstallCheckItem {
            id: "account_privilege".into(),
            label: "Daily OS Account".into(),
            severity: CheckSeverity::Pass,
            detail: format!(
                "{} (Standard Mode runs per-user with no admin required).",
                env.account_privilege.display_label()
            ),
            remediation: None,
        },
    };
    items.push(account_item);

    // 2. Install scope (All Users vs Per-User)
    if expected_mode != ExpectedInstallMode::StandardMode {
        let (sev, detail, rem) = match env.install_scope {
            InstallScope::AllUsers => (
                CheckSeverity::Pass,
                format!("Installed for All Users ({})", env.install_location),
                None,
            ),
            InstallScope::PerUser => (
                CheckSeverity::Warn,
                format!("Installed per-user ({})", env.install_location),
                Some(
                    "Reinstall Curb using the \"All Users\" option so the app binary is protected in Program Files and available to Standard user accounts.".into(),
                ),
            ),
            InstallScope::Portable => (
                CheckSeverity::Warn,
                format!("Running from portable/dev path ({})", env.install_location),
                None,
            ),
        };
        items.push(InstallCheckItem {
            id: "install_scope".into(),
            label: "Install Scope".into(),
            severity: sev,
            detail,
            remediation: rem,
        });
    }

    // 3. System service status
    if expected_mode == ExpectedInstallMode::StandardMode {
        let active = snapshot
            .map(|s| s.protection_tier == ProtectionTier::StandardUser)
            .unwrap_or(false);
        items.push(InstallCheckItem {
            id: "standard_mode".into(),
            label: "Standard Mode Proxy".into(),
            severity: if active {
                CheckSeverity::Pass
            } else {
                CheckSeverity::Warn
            },
            detail: if active {
                "Per-user browser proxy is active (voluntary; does not block raw game sockets).".into()
            } else {
                "Standard Mode proxy is not currently active.".into()
            },
            remediation: Some("Upgrade to Full Protection in Settings for system-wide firewall enforcement.".into()),
        });
    } else {
        let tier_ok = snapshot
            .map(|s| s.protection_tier == ProtectionTier::FullService)
            .unwrap_or(env.service_running);
        let (sev, detail, rem) = if env.service_running && tier_ok {
            (
                CheckSeverity::Pass,
                "Curb system service is installed and running.".into(),
                None,
            )
        } else if env.service_installed {
            (
                CheckSeverity::Fail,
                "Curb system service is installed but not running.".into(),
                Some("Start the service with `curb-cli enable` (elevated) or re-run Full Protection setup.".into()),
            )
        } else {
            (
                CheckSeverity::Fail,
                "Curb system service is not installed.".into(),
                Some("Run Full Protection setup in Curb or `curb-cli install` as administrator/root.".into()),
            )
        };
        items.push(InstallCheckItem {
            id: "system_service".into(),
            label: "System Service".into(),
            severity: sev,
            detail,
            remediation: rem,
        });

        // 4. Firewall enforcement
        let mode_enforcing = snapshot
            .map(|s| matches!(s.config.mode, EnforcementMode::Enforcing))
            .unwrap_or(true);
        let filters_active = snapshot
            .map(|s| s.active_wfp_filters > 0)
            .unwrap_or(env.firewall_active);
        let fw_ok = env.firewall_active || (env.service_running && filters_active);
        let (sev, detail, rem) = if fw_ok && mode_enforcing {
            (
                CheckSeverity::Pass,
                "Default-deny OS firewall enforcement is active.".into(),
                None,
            )
        } else if !mode_enforcing {
            (
                CheckSeverity::Warn,
                "Curb is currently paused or disabled.".into(),
                Some("Re-enable protection in Curb Settings or run `curb-cli enable`.".into()),
            )
        } else {
            (
                CheckSeverity::Fail,
                "OS firewall rules are not active.".into(),
                Some("Ensure the Curb service is running and has firewall permissions (WFP / nftables).".into()),
            )
        };
        items.push(InstallCheckItem {
            id: "firewall".into(),
            label: "Firewall Enforcement".into(),
            severity: sev,
            detail,
            remediation: rem,
        });

        // 5. Data directory / binary tamper lock
        items.push(InstallCheckItem {
            id: "data_dir_lock".into(),
            label: "Tamper Protection (ACLs)".into(),
            severity: if env.data_dir_locked {
                CheckSeverity::Pass
            } else {
                CheckSeverity::Fail
            },
            detail: if env.data_dir_locked {
                "System data directory permissions prevent modification by standard users.".into()
            } else {
                "System data directory is missing or not locked down against standard-user writes.".into()
            },
            remediation: if env.data_dir_locked {
                None
            } else {
                Some("Re-run `curb-cli install` as administrator/root to restore directory permissions.".into())
            },
        });
    }

    // 6. Admin configured (Remote Friend Admin or Local Curb password)
    if let Some(snap) = snapshot {
        let has_admin = snap.has_any_admin || snap.password_configured;
        items.push(InstallCheckItem {
            id: "admin_configured".into(),
            label: "Curb Admin Configured".into(),
            severity: if has_admin {
                CheckSeverity::Pass
            } else {
                CheckSeverity::Warn
            },
            detail: if has_admin {
                "At least one Curb admin (remote friend or local password) is configured.".into()
            } else {
                "No Curb admin password or remote friend admin is set yet.".into()
            },
            remediation: if has_admin {
                None
            } else {
                Some("Add a Remote Friend Admin or set a Local Curb Password in Settings.".into())
            },
        });
    }

    // 7. Tray autostart
    items.push(InstallCheckItem {
        id: "autostart".into(),
        label: "Login Autostart".into(),
        severity: if env.autostart_configured {
            CheckSeverity::Pass
        } else {
            CheckSeverity::Warn
        },
        detail: if env.autostart_configured {
            "Curb tray app is configured to start on login for this user.".into()
        } else {
            "Curb tray autostart is not registered for this user session.".into()
        },
        remediation: if env.autostart_configured {
            None
        } else {
            Some("Launch Curb once from the daily user account to register login autostart.".into())
        },
    });

    InstallVerificationReport {
        expected_mode,
        items,
    }
}

fn non_empty_or(val: &str, fallback: &str) -> String {
    if val.trim().is_empty() {
        fallback.to_string()
    } else {
        val.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn sample_snapshot(tier: ProtectionTier, has_admin: bool) -> ServiceSnapshot {
        ServiceSnapshot {
            config: Config::default(),
            password_configured: has_admin,
            has_any_admin: has_admin,
            blocked_events: Vec::new(),
            active_wfp_filters: if tier == ProtectionTier::FullService { 12 } else { 0 },
            protection_tier: tier,
            service_version: "0.4.16".into(),
            playtime_statuses: Vec::new(),
            remote_status: Default::default(),
            reapproval_needed_rule_ids: Vec::new(),
        }
    }

    #[test]
    fn preflight_warns_and_requires_continue_anyway_for_admin_full_protection() {
        let adv = preflight_advisory(AccountPrivilege::OsAdmin, InstallScope::AllUsers, true);
        assert_eq!(adv.severity, CheckSeverity::Warn);
        assert!(adv.requires_continue_anyway);
        assert!(adv.title.contains("Administrator"));
    }

    #[test]
    fn preflight_passes_for_standard_user_full_protection() {
        let adv = preflight_advisory(AccountPrivilege::StandardUser, InstallScope::AllUsers, true);
        assert_eq!(adv.severity, CheckSeverity::Pass);
        assert!(!adv.requires_continue_anyway);
    }

    #[test]
    fn preflight_mentions_per_user_scope_when_admin_installs_per_user() {
        let adv = preflight_advisory(AccountPrivilege::OsAdmin, InstallScope::PerUser, true);
        assert!(adv.requires_continue_anyway);
        assert!(adv.message.contains("All Users"));
    }

    #[test]
    fn evaluate_tamper_resistant_all_green_for_standard_user_all_users_install() {
        let env = HostEnvironment {
            account_privilege: AccountPrivilege::StandardUser,
            account_detail: "Standard user".into(),
            install_scope: InstallScope::AllUsers,
            install_location: "/usr/bin/curb-app".into(),
            service_installed: true,
            service_running: true,
            firewall_active: true,
            data_dir_locked: true,
            autostart_configured: true,
        };
        let snap = sample_snapshot(ProtectionTier::FullService, true);
        let report = evaluate_installation(&env, Some(&snap), ExpectedInstallMode::FullTamperResistant);
        assert_eq!(report.overall_severity(), CheckSeverity::Pass);
        assert!(!report.has_failures());
        assert!(!report.has_warnings());
    }

    #[test]
    fn evaluate_warns_when_admin_runs_tamper_resistant_check() {
        let env = HostEnvironment {
            account_privilege: AccountPrivilege::OsAdmin,
            account_detail: "User is in Administrators group".into(),
            install_scope: InstallScope::AllUsers,
            install_location: r"C:\Program Files\Curb\curb-app.exe".into(),
            service_installed: true,
            service_running: true,
            firewall_active: true,
            data_dir_locked: true,
            autostart_configured: true,
        };
        let snap = sample_snapshot(ProtectionTier::FullService, true);
        let report = evaluate_installation(&env, Some(&snap), ExpectedInstallMode::FullTamperResistant);
        assert_eq!(report.overall_severity(), CheckSeverity::Warn);
        assert!(report
            .items
            .iter()
            .any(|i| i.id == "account_privilege" && i.severity == CheckSeverity::Warn));
    }

    #[test]
    fn evaluate_fails_when_service_not_installed_for_full_protection() {
        let env = HostEnvironment {
            account_privilege: AccountPrivilege::StandardUser,
            account_detail: String::new(),
            install_scope: InstallScope::PerUser,
            install_location: r"C:\Users\kid\AppData\Local\Curb\curb-app.exe".into(),
            service_installed: false,
            service_running: false,
            firewall_active: false,
            data_dir_locked: false,
            autostart_configured: false,
        };
        let report = evaluate_installation(&env, None, ExpectedInstallMode::FullTamperResistant);
        assert_eq!(report.overall_severity(), CheckSeverity::Fail);
        assert!(report.has_failures());
    }
}
