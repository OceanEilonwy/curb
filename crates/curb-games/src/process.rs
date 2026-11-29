use std::path::{Path, PathBuf};

use curb_core::user::OsUserKey;

fn matches_game_path(
    exe_path: &str,
    cmdline: &str,
    install_dir: Option<&Path>,
    exe_hints: &[&str],
) -> bool {
    let exe_norm = exe_path.replace('\\', "/").to_ascii_lowercase();
    let cmd_norm = cmdline.replace('\\', "/").to_ascii_lowercase();

    if let Some(dir) = install_dir {
        let dir_norm = dir
            .to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_ascii_lowercase();
        if !dir_norm.is_empty()
            && (exe_norm.starts_with(&format!("{dir_norm}/")) || cmd_norm.contains(&dir_norm))
        {
            return true;
        }
    }

    for hint in exe_hints {
        let h = hint.to_ascii_lowercase();
        if !h.is_empty()
            && (exe_norm.ends_with(&format!("/{h}")) || exe_norm == h || cmd_norm.contains(&h))
        {
            return true;
        }
    }
    false
}

/// Finds all currently running OS process IDs belonging to a game based on its
/// Steam `install_dir` or executable filename hints.
#[cfg(target_os = "linux")]
pub fn find_matching_pids(install_dir: Option<&Path>, exe_hints: &[&str]) -> Vec<u32> {
    let mut pids = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return pids;
    };
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let proc_dir = entry.path();
        let exe_path = std::fs::read_link(proc_dir.join("exe"))
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let cmdline = std::fs::read(proc_dir.join("cmdline"))
            .map(|bytes| {
                bytes
                    .split(|&b| b == 0)
                    .map(|s| String::from_utf8_lossy(s))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();

        if matches_game_path(&exe_path, &cmdline, install_dir, exe_hints) {
            pids.push(pid);
        }
    }
    pids
}

#[cfg(windows)]
pub fn find_matching_pids(install_dir: Option<&Path>, exe_hints: &[&str]) -> Vec<u32> {
    use windows::Win32::Foundation::{CloseHandle, MAX_PATH};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut pids = Vec::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return pids;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                let exe_name = String::from_utf16_lossy(
                    &entry.szExeFile[..entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len())],
                );
                let mut full_path = exe_name.clone();
                if let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                    let mut buf = vec![0u16; MAX_PATH as usize * 2];
                    let mut len = buf.len() as u32;
                    if QueryFullProcessImageNameW(
                        handle,
                        PROCESS_NAME_WIN32,
                        windows::core::PWSTR(buf.as_mut_ptr()),
                        &mut len,
                    )
                    .is_ok()
                    {
                        full_path = String::from_utf16_lossy(&buf[..len as usize]);
                    }
                    let _ = CloseHandle(handle);
                }

                if matches_game_path(&full_path, &exe_name, install_dir, exe_hints) {
                    pids.push(pid);
                }

                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    pids
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn find_matching_pids(_install_dir: Option<&Path>, _exe_hints: &[&str]) -> Vec<u32> {
    Vec::new()
}

/// Returns the owning OS user account (`OsUserKey`) of process `pid`.
#[cfg(target_os = "linux")]
pub fn pid_owner_user(pid: u32) -> Option<OsUserKey> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(format!("/proc/{pid}")).ok()?;
    Some(OsUserKey::linux_uid(meta.uid()))
}

#[cfg(windows)]
pub fn pid_owner_user(pid: u32) -> Option<OsUserKey> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let proc_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut token = HANDLE::default();
        let opened = OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token).is_ok();
        let _ = CloseHandle(proc_handle);
        if !opened {
            return None;
        }

        let mut needed: u32 = 0;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        if needed == 0 {
            let _ = CloseHandle(token);
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )
        .is_ok();
        let _ = CloseHandle(token);
        if !ok {
            return None;
        }

        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_pwstr = PWSTR::null();
        if ConvertSidToStringSidW(tu.User.Sid, &mut sid_pwstr).is_err() || sid_pwstr.is_null() {
            return None;
        }
        let sid_str = sid_pwstr.to_string().ok();
        let _ = LocalFree(Some(HLOCAL(sid_pwstr.0.cast())));
        sid_str.map(|s| OsUserKey::windows_sid(&s))
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn pid_owner_user(_pid: u32) -> Option<OsUserKey> {
    None
}

/// Finds running PIDs matching a game, optionally filtered to a specific OS user.
pub fn find_matching_pids_for_user(
    install_dir: Option<&Path>,
    exe_hints: &[&str],
    owner: Option<&OsUserKey>,
) -> Vec<u32> {
    let pids = find_matching_pids(install_dir, exe_hints);
    match owner {
        Some(target) => pids
            .into_iter()
            .filter(|&pid| pid_owner_user(pid).as_ref() == Some(target))
            .collect(),
        None => pids,
    }
}

/// Resolves a specific Linux user's Steam root directory from `/etc/passwd` so each OS user's
/// local `loginusers.vdf` is discovered independently.
#[cfg(target_os = "linux")]
pub fn steam_root_for_user(owner: &OsUserKey) -> Option<PathBuf> {
    let target_uid = owner.linux_uid_value()?;
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    for line in passwd.lines() {
        let mut parts = line.split(':');
        let _name = parts.next()?;
        let _pw = parts.next()?;
        let uid = parts.next()?.parse::<u32>().ok()?;
        if uid != target_uid {
            continue;
        }
        let _gid = parts.next()?;
        let _gecos = parts.next()?;
        let home = PathBuf::from(parts.next()?);
        for rel in [
            ".local/share/Steam",
            ".steam/steam",
            ".steam/debian-installation",
            ".var/app/com.valvesoftware.Steam/.local/share/Steam",
        ] {
            let candidate = home.join(rel);
            if candidate.join("config").join("loginusers.vdf").exists() || candidate.exists() {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
pub fn steam_root_for_user(_owner: &OsUserKey) -> Option<PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_game_path_by_install_dir_and_exe_hints_case_insensitively() {
        let install = Path::new(r"C:\SteamLibrary\steamapps\common\Halo The Master Chief Collection\");

        // Windows backslash path under install dir.
        assert!(matches_game_path(
            r"C:\SteamLibrary\steamapps\common\Halo The Master Chief Collection\mcc\binaries\win64\MCC-Win64-Shipping.exe",
            "",
            Some(install),
            &[],
        ));

        // Sibling directory with shared prefix must NOT match install_dir.
        assert!(!matches_game_path(
            r"C:\SteamLibrary\steamapps\common\Halo The Master Chief Collection Tools\tool.exe",
            "",
            Some(install),
            &[],
        ));

        // Cmdline containing install_dir (e.g. Proton/Wine wrapper).
        assert!(matches_game_path(
            "/usr/bin/wine64-preloader",
            "Z:\\SteamLibrary\\steamapps\\common\\Halo The Master Chief Collection\\mcclauncher.exe",
            Some(Path::new("/SteamLibrary/steamapps/common/Halo The Master Chief Collection")),
            &[],
        ));

        // Exe hint matching suffix, exact name, or cmdline.
        assert!(matches_game_path(
            "/opt/games/MCC-Win64-Shipping.exe",
            "",
            None,
            &["mcc-win64-shipping.exe"],
        ));
        assert!(matches_game_path(
            "mcc-win64-shipping.exe",
            "",
            None,
            &["MCC-Win64-Shipping.exe"],
        ));
        assert!(matches_game_path(
            "/usr/bin/wine",
            "wine MCC-Win64-Shipping.exe -windowed",
            None,
            &["mcc-win64-shipping.exe"],
        ));

        // Non-matching path and empty hints return false.
        assert!(!matches_game_path("/usr/bin/firefox", "firefox", None, &["", "halo.exe"]));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pid_owner_user_resolves_current_process_uid() {
        let owner = pid_owner_user(std::process::id()).expect("current process should have owner");
        assert!(owner.linux_uid_value().is_some());
    }
}
