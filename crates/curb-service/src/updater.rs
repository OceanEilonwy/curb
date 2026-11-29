use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use curb_core::ipc::UpdateApplyResult;
use curb_core::update::{
    check_for_update, download_and_extract_release, replace_binary, UpdateInfo,
};
use tracing::{info, warn};

static UPDATE_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

struct UpdateGuard;

impl UpdateGuard {
    fn acquire() -> Result<Self, String> {
        if UPDATE_IN_PROGRESS
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err("An update is already in progress.".into());
        }
        Ok(Self)
    }
}

impl Drop for UpdateGuard {
    fn drop(&mut self) {
        UPDATE_IN_PROGRESS.store(false, Ordering::SeqCst);
    }
}

pub async fn handle_check_for_update() -> Result<UpdateInfo, String> {
    check_for_update().await.map_err(|e| e.to_string())
}

pub async fn handle_apply_update(root_data_dir: PathBuf) -> Result<UpdateApplyResult, String> {
    let _guard = UpdateGuard::acquire()?;

    let info = check_for_update().await.map_err(|e| e.to_string())?;
    if !info.update_available {
        return Err(format!(
            "Curb is already up to date (v{}).",
            info.current_version
        ));
    }

    let previous_version = info.current_version.clone();
    let new_version = info.latest_version.clone();
    let staging_dir = root_data_dir.join("update-staging");

    let extracted = download_and_extract_release(&info, &staging_dir)
        .await
        .map_err(|e| e.to_string())?;

    let result = apply_extracted_binaries(&root_data_dir, &extracted, &previous_version, &new_version);

    let _ = std::fs::remove_dir_all(&staging_dir);
    result
}

#[cfg(not(windows))]
fn apply_extracted_binaries(
    _root_data_dir: &Path,
    extracted: &[PathBuf],
    previous_version: &str,
    new_version: &str,
) -> Result<UpdateApplyResult, String> {
    let current_service = std::env::current_exe().unwrap_or_default();
    let system_service_path = Path::new("/usr/libexec/curb/curb-service");
    let is_standard_system_layout =
        current_service == system_service_path || system_service_path.exists();

    let find_extracted = |name: &str| -> Result<&PathBuf, String> {
        extracted
            .iter()
            .find(|p| p.file_name().and_then(|n| n.to_str()) == Some(name))
            .ok_or_else(|| format!("Missing extracted binary: {name}"))
    };

    if is_standard_system_layout {
        replace_binary(find_extracted("curb-service")?, system_service_path)
            .map_err(|e| format!("Failed to update {}: {e}", system_service_path.display()))?;
        replace_binary(find_extracted("curb-cli")?, Path::new("/usr/bin/curb-cli"))
            .map_err(|e| format!("Failed to update /usr/bin/curb-cli: {e}"))?;
        replace_binary(find_extracted("curb-app")?, Path::new("/usr/bin/curb-app"))
            .map_err(|e| format!("Failed to update /usr/bin/curb-app: {e}"))?;
    } else if let Some(dir) = current_service.parent() {
        for name in ["curb-service", "curb-cli", "curb-app"] {
            let dst = dir.join(name);
            replace_binary(find_extracted(name)?, &dst)
                .map_err(|e| format!("Failed to update {}: {e}", dst.display()))?;
        }
    } else {
        return Err("Cannot determine curb-service binary directory.".into());
    }

    info!(
        previous_version,
        new_version, "Updated Curb binaries; scheduling service restart"
    );
    schedule_linux_service_restart();

    Ok(UpdateApplyResult {
        previous_version: previous_version.to_string(),
        new_version: new_version.to_string(),
        service_restart_scheduled: true,
        app_binary_staged_path: None,
    })
}

#[cfg(not(windows))]
fn schedule_linux_service_restart() {
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        if Path::new("/run/systemd/system").is_dir() {
            let status = std::process::Command::new("systemctl")
                .args(["restart", "curb"])
                .status();
            if let Err(e) = status {
                warn!("systemctl restart curb failed: {e}");
            }
        } else if Path::new("/run/runit").exists() {
            let status = std::process::Command::new("sv")
                .args(["restart", "curb"])
                .status();
            if let Err(e) = status {
                warn!("sv restart curb failed: {e}");
            }
        }
    });
}

#[cfg(windows)]
fn apply_extracted_binaries(
    root_data_dir: &Path,
    extracted: &[PathBuf],
    previous_version: &str,
    new_version: &str,
) -> Result<UpdateApplyResult, String> {
    let find_extracted = |name: &str| -> Result<&PathBuf, String> {
        extracted
            .iter()
            .find(|p| p.file_name().and_then(|n| n.to_str()) == Some(name))
            .ok_or_else(|| format!("Missing extracted binary: {name}"))
    };

    let bin_dir = root_data_dir.join("bin");
    std::fs::create_dir_all(&bin_dir)
        .map_err(|e| format!("Failed to create {}: {e}", bin_dir.display()))?;

    for name in ["curb-service.exe", "curb-cli.exe", "curb-app.exe"] {
        let dst = bin_dir.join(name);
        replace_binary(find_extracted(name)?, &dst)
            .map_err(|e| format!("Failed to update {}: {e}", dst.display()))?;
    }

    // If Curb is also installed All-Users (e.g. C:\Program Files\Curb), update those binaries too.
    if let Some(install_dir) = read_hklm_install_location() {
        if install_dir != bin_dir && install_dir.is_dir() {
            for name in ["curb-service.exe", "curb-cli.exe", "curb-app.exe"] {
                let dst = install_dir.join(name);
                if dst.exists() {
                    if let Err(e) = replace_binary(find_extracted(name)?, &dst) {
                        warn!("Could not update {}: {e}", dst.display());
                    }
                }
            }
        }
    }

    let staged_app = bin_dir.join("curb-app.exe").to_string_lossy().to_string();
    info!(
        previous_version,
        new_version, "Updated Curb Windows binaries; scheduling CurbService restart"
    );
    schedule_windows_service_restart();

    Ok(UpdateApplyResult {
        previous_version: previous_version.to_string(),
        new_version: new_version.to_string(),
        service_restart_scheduled: true,
        app_binary_staged_path: Some(staged_app),
    })
}

#[cfg(windows)]
fn read_hklm_install_location() -> Option<PathBuf> {
    let out = std::process::Command::new("reg.exe")
        .args([
            "query",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\Curb",
            "/v",
            "InstallLocation",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if line.contains("InstallLocation") && line.contains("REG_SZ") {
            if let Some(val) = line.split("REG_SZ").nth(1) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some(PathBuf::from(trimmed));
                }
            }
        }
    }
    None
}

#[cfg(windows)]
fn schedule_windows_service_restart() {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = std::process::Command::new("cmd.exe")
        .args([
            "/C",
            "timeout /T 1 /NOBREAK >NUL & net stop CurbService & net start CurbService",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

#[cfg(test)]
mod e2e_tests {
    use curb_core::ipc::{IpcRequest, IpcResponse};

    #[test]
    fn engine_rejects_direct_and_remote_update_requests() {
        let dir = std::env::temp_dir().join(format!(
            "curb_service_update_reject_{}",
            uuid::Uuid::new_v4()
        ));
        let engine = crate::engine::ServiceEngine::new(dir.clone()).unwrap();

        match engine.handle_request(IpcRequest::CheckForUpdate) {
            IpcResponse::Error { message } => {
                assert!(message.contains("local IPC"));
            }
            other => panic!("expected Error, got {other:?}"),
        }

        match engine.handle_remote_request("peer-123", IpcRequest::ApplyUpdate) {
            IpcResponse::Error { .. } => {}
            other => panic!("expected Error for remote ApplyUpdate, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
