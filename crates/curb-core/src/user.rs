use std::fmt;

use serde::{Deserialize, Serialize};

/// Canonical identifier for an OS user account on this machine, used as the
/// tenant key in `curb.db` and for per-user firewall/IPC isolation.
///
/// - Linux: `uid_<numeric_uid>` (e.g. `uid_1000`)
/// - Windows: `sid_<S-1-5-21-...>` (e.g. `sid_S-1-5-21-3623811015-3361044348-30300820-1013`)
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OsUserKey(String);

impl OsUserKey {
    pub fn linux_uid(uid: u32) -> Self {
        Self(format!("uid_{uid}"))
    }

    pub fn windows_sid(sid: &str) -> Self {
        let sanitized: String = sid
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        Self(format!("sid_{sanitized}"))
    }

    /// Parses a persisted tenant key string back into an [`OsUserKey`].
    pub fn parse(name: &str) -> Option<Self> {
        if let Some(rest) = name.strip_prefix("uid_") {
            let uid = rest.parse::<u32>().ok()?;
            return Some(Self::linux_uid(uid));
        }
        if let Some(rest) = name.strip_prefix("sid_") {
            if rest.starts_with("S-")
                && rest.len() >= 5
                && rest
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-')
            {
                return Some(Self(name.to_string()));
            }
        }
        None
    }

    /// Alias for [`Self::parse`], retained for migrating legacy `<data_dir>/users/<key>/` directories.
    pub fn from_dir_name(name: &str) -> Option<Self> {
        Self::parse(name)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn linux_uid_value(&self) -> Option<u32> {
        self.0.strip_prefix("uid_")?.parse::<u32>().ok()
    }

    pub fn windows_sid_str(&self) -> Option<&str> {
        self.0.strip_prefix("sid_")
    }

    /// Returns `true` if this key represents an interactive human user rather than a
    /// low-level OS system account (e.g. Linux `root`/system daemons `uid < 1000`,
    /// or Windows `SYSTEM`/`LOCAL SERVICE`/`NETWORK SERVICE`).
    pub fn is_human_user(&self) -> bool {
        if let Some(uid) = self.linux_uid_value() {
            return uid >= 1000 && uid != 65534;
        }
        if let Some(sid) = self.windows_sid_str() {
            return sid.starts_with("S-1-5-21-");
        }
        false
    }
}

impl fmt::Display for OsUserKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_linux_and_windows_user_keys() {
        let lx = OsUserKey::linux_uid(1000);
        assert_eq!(lx.as_str(), "uid_1000");
        assert_eq!(lx.to_string(), "uid_1000");
        assert_eq!(lx.linux_uid_value(), Some(1000));
        assert_eq!(lx.windows_sid_str(), None);
        assert!(lx.is_human_user());
        assert_eq!(OsUserKey::parse(lx.as_str()), Some(lx.clone()));
        assert_eq!(OsUserKey::from_dir_name(lx.as_str()), Some(lx));

        assert!(!OsUserKey::linux_uid(0).is_human_user());
        assert!(!OsUserKey::linux_uid(999).is_human_user());
        assert!(!OsUserKey::linux_uid(65534).is_human_user());

        let win = OsUserKey::windows_sid("S-1-5-21-123456-7890-1001");
        assert_eq!(win.windows_sid_str(), Some("S-1-5-21-123456-7890-1001"));
        assert_eq!(win.linux_uid_value(), None);
        assert!(win.is_human_user());
        assert_eq!(OsUserKey::parse(win.as_str()), Some(win.clone()));
        assert_eq!(OsUserKey::from_dir_name(win.as_str()), Some(win));

        assert!(!OsUserKey::windows_sid("S-1-5-18").is_human_user());
        assert!(!OsUserKey::windows_sid("S-1-5-19").is_human_user());
        assert!(!OsUserKey::windows_sid("S-1-5-20").is_human_user());
    }

    #[test]
    fn rejects_invalid_and_path_traversal_keys() {
        for bad in [
            "",
            "uid_",
            "uid_abc",
            "uid_-1",
            "sid_",
            "sid_S-1",
            "sid_not-a-sid",
            "sid_S-1-5-21-bad!chars",
            "../uid_1000",
            "uid_1000/extra",
            "other_1000",
        ] {
            assert_eq!(OsUserKey::parse(bad), None, "expected None for {bad:?}");
        }
    }

    #[test]
    fn sanitizes_windows_sid_whitespace_and_disallowed_chars() {
        let win = OsUserKey::windows_sid("  S-1-5-21-100/..\\200  ");
        assert_eq!(win.as_str(), "sid_S-1-5-21-100200");
        assert!(win.is_human_user());
    }
}
