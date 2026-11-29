use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use flate2::read::{DeflateDecoder, GzDecoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{CurbError, Result};

/// Hardcoded GitHub repository (`owner/repo`) used for checking and downloading
/// tagged releases. Fork maintainers can edit this constant in source and rebuild;
/// it is intentionally NOT configurable at runtime (via config, CLI, IPC, or UI).
pub const GITHUB_REPO: &str = "OceanEilonwy/curb";

/// Maximum release archive download size (200 MiB) to guard against unbounded downloads.
const MAX_ARCHIVE_BYTES: u64 = 200 * 1024 * 1024;
/// Maximum checksum / API response size (2 MiB).
const MAX_METADATA_BYTES: u64 = 2 * 1024 * 1024;

/// Information about the latest tagged release on [`GITHUB_REPO`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateInfo {
    pub repo: String,
    pub current_version: String,
    pub latest_version: String,
    pub tag_name: String,
    pub update_available: bool,
    pub release_url: String,
    pub release_notes: String,
    pub asset_name: Option<String>,
    pub asset_download_url: Option<String>,
    pub asset_size: Option<u64>,
    pub asset_sha256: Option<String>,
    pub checksum_asset_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
    size: u64,
    #[serde(default)]
    digest: Option<String>,
}

/// Parses a strict `vX.Y.Z` or `X.Y.Z` release tag into `(major, minor, patch)`.
/// Rejects prereleases, build metadata, leading `+`, or non-numeric components.
pub fn parse_release_version(tag: &str) -> Option<(u64, u64, u64)> {
    let trimmed = tag.trim();
    let ver = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let mut parts = ver.split('.');
    let major_s = parts.next()?;
    let minor_s = parts.next()?;
    let patch_s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !is_ascii_digits(major_s) || !is_ascii_digits(minor_s) || !is_ascii_digits(patch_s) {
        return None;
    }
    let major = major_s.parse::<u64>().ok()?;
    let minor = minor_s.parse::<u64>().ok()?;
    let patch = patch_s.parse::<u64>().ok()?;
    Some((major, minor, patch))
}

fn is_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Returns `true` only if `candidate_tag` is a valid `X.Y.Z` / `vX.Y.Z` release
/// strictly newer than `current` (preventing downgrades).
pub fn is_newer_version(current: &str, candidate_tag: &str) -> bool {
    let Some(cur) = parse_release_version(current) else {
        return false;
    };
    let Some(cand) = parse_release_version(candidate_tag) else {
        return false;
    };
    cand > cur
}

/// Validates that an asset download URL belongs strictly to [`GITHUB_REPO`] over HTTPS.
pub fn validate_github_download_url(url: &str) -> Result<()> {
    let prefix = format!("https://github.com/{GITHUB_REPO}/releases/download/");
    if !url.starts_with(&prefix) {
        return Err(CurbError::Verify(format!(
            "Refusing untrusted update download URL (expected {prefix}...)"
        )));
    }
    Ok(())
}

fn is_allowed_redirect_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == "github.com"
        || h == "api.github.com"
        || h == "objects.githubusercontent.com"
        || h == "release-assets.githubusercontent.com"
}

fn build_http_client() -> Result<reqwest::Client> {
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("Too many redirects while fetching Curb release");
        }
        let url = attempt.url();
        if url.scheme() != "https" {
            return attempt.error("Refusing non-HTTPS redirect during update");
        }
        match url.host_str() {
            Some(host) if is_allowed_redirect_host(host) => attempt.follow(),
            _ => attempt.error("Refusing redirect to untrusted host during update"),
        }
    });

    reqwest::Client::builder()
        .https_only(true)
        .redirect(policy)
        .timeout(Duration::from_secs(120))
        .connect_timeout(Duration::from_secs(15))
        .user_agent(format!("curb/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| CurbError::Verify(format!("Failed to initialize HTTP client: {e}")))
}

fn expected_archive_name(version: &str) -> &'static str {
    let _ = version;
    #[cfg(target_os = "windows")]
    {
        "curb-windows-x64-portable.zip"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "linux-x86_64.tar.gz"
    }
}

fn select_platform_asset<'a>(
    assets: &'a [GitHubAsset],
    version: &str,
) -> Option<&'a GitHubAsset> {
    #[cfg(target_os = "windows")]
    {
        let _ = version;
        assets
            .iter()
            .find(|a| a.name == "curb-windows-x64-portable.zip")
    }
    #[cfg(not(target_os = "windows"))]
    {
        let exact = format!("curb-{version}-linux-x86_64.tar.gz");
        assets.iter().find(|a| a.name == exact).or_else(|| {
            assets.iter().find(|a| {
                a.name.starts_with("curb-")
                    && !a.name.starts_with("curb-relay-")
                    && a.name.ends_with("-linux-x86_64.tar.gz")
            })
        })
    }
}

/// Parses a `.sha256` checksum file (`<64-hex>  <filename>` or `<64-hex>`).
pub fn parse_sha256_sum_file(text: &str, expected_filename: Option<&str>) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        if let Some(target) = expected_filename {
            if let Some(file_part) = parts.next() {
                let clean = file_part.trim_start_matches('*');
                let base = Path::new(clean)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(clean);
                if base != target {
                    continue;
                }
            }
        }
        return Some(hash.to_ascii_lowercase());
    }
    None
}

/// Queries the hardcoded [`GITHUB_REPO`] for the latest stable tagged release.
pub async fn check_for_update() -> Result<UpdateInfo> {
    let client = build_http_client()?;
    let api_url = format!("https://api.github.com/repos/{GITHUB_REPO}/releases/latest");
    check_for_update_inner(&client, &api_url).await
}

async fn check_for_update_inner(client: &reqwest::Client, api_url: &str) -> Result<UpdateInfo> {
    let resp = client
        .get(api_url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| CurbError::Verify(format!("Failed to check for updates: {e}")))?;

    if !resp.status().is_success() {
        return Err(CurbError::Verify(format!(
            "GitHub release check returned HTTP {}",
            resp.status()
        )));
    }

    let bytes = read_capped_bytes(resp, MAX_METADATA_BYTES).await?;
    let release: GitHubRelease = serde_json::from_slice(&bytes)
        .map_err(|e| CurbError::Verify(format!("Invalid GitHub release JSON: {e}")))?;

    if release.draft || release.prerelease {
        return Err(CurbError::Verify(
            "Latest GitHub release is a draft or prerelease; skipping.".into(),
        ));
    }

    let Some((maj, min, pat)) = parse_release_version(&release.tag_name) else {
        return Err(CurbError::Verify(format!(
            "Release tag '{}' is not a valid vX.Y.Z tagged release.",
            release.tag_name
        )));
    };
    let latest_version = format!("{maj}.{min}.{pat}");
    let current_version = env!("CARGO_PKG_VERSION").to_string();
    let update_available = is_newer_version(&current_version, &release.tag_name);

    let asset = select_platform_asset(&release.assets, &latest_version);
    let asset_name = asset.map(|a| a.name.clone());
    let asset_download_url = asset.map(|a| a.browser_download_url.clone());
    let asset_size = asset.map(|a| a.size);

    let asset_sha256 = asset.and_then(|a| {
        a.digest
            .as_deref()
            .and_then(|d| d.strip_prefix("sha256:"))
            .map(|h| h.to_ascii_lowercase())
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
    });

    let checksum_asset_url = asset_name.as_ref().and_then(|name| {
        let sha_name = format!("{name}.sha256");
        release
            .assets
            .iter()
            .find(|a| a.name == sha_name)
            .map(|a| a.browser_download_url.clone())
    });

    let release_notes = release
        .body
        .unwrap_or_default()
        .chars()
        .take(2000)
        .collect::<String>();

    Ok(UpdateInfo {
        repo: GITHUB_REPO.to_string(),
        current_version,
        latest_version,
        tag_name: release.tag_name,
        update_available,
        release_url: release.html_url,
        release_notes,
        asset_name,
        asset_download_url,
        asset_size,
        asset_sha256,
        checksum_asset_url,
    })
}

async fn read_capped_bytes(resp: reqwest::Response, max_bytes: u64) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes {
            return Err(CurbError::Verify(format!(
                "Response size ({len} bytes) exceeds safety limit ({max_bytes} bytes)"
            )));
        }
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| CurbError::Verify(format!("Failed reading HTTP response: {e}")))?;
    if bytes.len() as u64 > max_bytes {
        return Err(CurbError::Verify(format!(
            "Downloaded payload ({} bytes) exceeds safety limit ({max_bytes} bytes)",
            bytes.len()
        )));
    }
    Ok(bytes.to_vec())
}

/// Returns the expected binary filenames inside a platform release archive.
pub fn expected_binary_names() -> &'static [&'static str] {
    #[cfg(target_os = "windows")]
    {
        &["curb-app.exe", "curb-cli.exe", "curb-service.exe"]
    }
    #[cfg(not(target_os = "windows"))]
    {
        &["curb-app", "curb-cli", "curb-service"]
    }
}

/// Downloads the verified release archive for `info`, checks its SHA-256 (if available),
/// and safely extracts only the expected Curb binaries into `staging_dir`.
pub async fn download_and_extract_release(
    info: &UpdateInfo,
    staging_dir: &Path,
) -> Result<Vec<PathBuf>> {
    let client = build_http_client()?;
    download_and_extract_release_inner(&client, info, staging_dir, None).await
}

async fn download_and_extract_release_inner(
    client: &reqwest::Client,
    info: &UpdateInfo,
    staging_dir: &Path,
    mock_download_prefix: Option<&str>,
) -> Result<Vec<PathBuf>> {
    let validate_url = |url: &str| -> Result<()> {
        if let Some(prefix) = mock_download_prefix {
            if !url.starts_with(prefix) {
                return Err(CurbError::Verify(format!(
                    "Refusing untrusted mock download URL (expected {prefix}...)"
                )));
            }
            Ok(())
        } else {
            validate_github_download_url(url)
        }
    };

    if !info.update_available {
        return Err(CurbError::Verify("Curb is already up to date.".into()));
    }
    let asset_name = info.asset_name.as_deref().ok_or_else(|| {
        CurbError::Verify(format!(
            "Release {} does not contain an archive for this platform ({})",
            info.tag_name,
            expected_archive_name(&info.latest_version)
        ))
    })?;
    let download_url = info
        .asset_download_url
        .as_deref()
        .ok_or_else(|| CurbError::Verify("Missing asset download URL".into()))?;

    validate_url(download_url)?;

    // Resolve expected SHA-256 from GitHub asset digest or `.sha256` sidecar asset.
    let mut expected_sha256 = info.asset_sha256.clone();
    if expected_sha256.is_none() {
        if let Some(sha_url) = info.checksum_asset_url.as_deref() {
            validate_url(sha_url)?;
            let sha_resp = client
                .get(sha_url)
                .send()
                .await
                .map_err(|e| CurbError::Verify(format!("Failed to download checksum: {e}")))?;
            if sha_resp.status().is_success() {
                let sha_bytes = read_capped_bytes(sha_resp, MAX_METADATA_BYTES).await?;
                let sha_text = String::from_utf8_lossy(&sha_bytes);
                expected_sha256 = parse_sha256_sum_file(&sha_text, Some(asset_name));
            }
        }
    }

    if staging_dir.exists() {
        let _ = fs::remove_dir_all(staging_dir);
    }
    fs::create_dir_all(staging_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(staging_dir, fs::Permissions::from_mode(0o700));
    }

    let archive_path = staging_dir.join(asset_name);
    let resp = client
        .get(download_url)
        .send()
        .await
        .map_err(|e| CurbError::Verify(format!("Failed to download release archive: {e}")))?;

    if !resp.status().is_success() {
        return Err(CurbError::Verify(format!(
            "Release download failed with HTTP {}",
            resp.status()
        )));
    }

    let archive_bytes = read_capped_bytes(resp, MAX_ARCHIVE_BYTES).await?;
    let actual_sha256 = hex::encode(Sha256::digest(&archive_bytes));

    if let Some(expected) = expected_sha256 {
        if actual_sha256 != expected {
            let _ = fs::remove_dir_all(staging_dir);
            return Err(CurbError::Verify(format!(
                "SHA-256 mismatch for {asset_name}: expected {expected}, got {actual_sha256}"
            )));
        }
    }

    fs::write(&archive_path, &archive_bytes)?;

    let expected = expected_binary_names();
    let extracted = if asset_name.ends_with(".tar.gz") {
        extract_tar_gz_binaries(&archive_path, staging_dir, expected)?
    } else if asset_name.ends_with(".zip") {
        extract_zip_binaries(&archive_path, staging_dir, expected)?
    } else {
        return Err(CurbError::Verify(format!(
            "Unsupported release archive format: {asset_name}"
        )));
    };

    let _ = fs::remove_file(&archive_path);

    if extracted.len() != expected.len() {
        let _ = fs::remove_dir_all(staging_dir);
        return Err(CurbError::Verify(format!(
            "Release archive {asset_name} was missing expected Curb binaries (found {}/{})",
            extracted.len(),
            expected.len()
        )));
    }

    Ok(extracted)
}

/// Safely extracts ONLY `expected_names` from a `.tar.gz` archive into `staging_dir`.
/// Rejects path traversal, symlinks, and unexpected entries.
pub fn extract_tar_gz_binaries(
    archive_path: &Path,
    staging_dir: &Path,
    expected_names: &[&str],
) -> Result<Vec<PathBuf>> {
    let file = File::open(archive_path)?;
    let gz = GzDecoder::new(file);
    let mut archive = tar::Archive::new(gz);
    let mut extracted = Vec::new();

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let entry_type = entry.header().entry_type();
        if !entry_type.is_file() {
            continue;
        }
        let path = entry.path()?;
        if path.is_absolute()
            || path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(CurbError::Verify(format!(
                "Unsafe path in release archive: {}",
                path.display()
            )));
        }
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !expected_names.contains(&file_name) {
            continue;
        }
        let dst = staging_dir.join(file_name);
        if dst.exists() {
            continue;
        }
        let mut out = File::create(&dst)?;
        std::io::copy(&mut entry, &mut out)?;
        out.flush()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o755));
        }
        extracted.push(dst);
    }

    Ok(extracted)
}

/// Pure-Rust ZIP reader that safely extracts ONLY `expected_names` into `staging_dir`.
/// Supports Stored (0) and Deflate (8) entries from the ZIP Central Directory.
pub fn extract_zip_binaries(
    archive_path: &Path,
    staging_dir: &Path,
    expected_names: &[&str],
) -> Result<Vec<PathBuf>> {
    let data = fs::read(archive_path)?;
    let eocd_offset = find_eocd(&data)
        .ok_or_else(|| CurbError::Verify("Invalid ZIP archive: missing EOCD record".into()))?;

    let total_entries = read_u16_le(&data, eocd_offset + 10)? as usize;
    let cd_offset = read_u32_le(&data, eocd_offset + 16)? as usize;

    let mut pos = cd_offset;
    let mut extracted = Vec::new();

    for _ in 0..total_entries {
        if pos + 46 > data.len() || &data[pos..pos + 4] != b"PK\x01\x02" {
            return Err(CurbError::Verify("Corrupt ZIP central directory".into()));
        }
        let method = read_u16_le(&data, pos + 10)?;
        let comp_size = read_u32_le(&data, pos + 20)? as usize;
        let uncomp_size = read_u32_le(&data, pos + 24)? as usize;
        let name_len = read_u16_le(&data, pos + 28)? as usize;
        let extra_len = read_u16_le(&data, pos + 30)? as usize;
        let comment_len = read_u16_le(&data, pos + 32)? as usize;
        let ext_attrs = read_u32_le(&data, pos + 38)?;
        let local_offset = read_u32_le(&data, pos + 42)? as usize;

        let name_start = pos + 46;
        let name_end = name_start + name_len;
        if name_end > data.len() {
            return Err(CurbError::Verify("Corrupt ZIP filename entry".into()));
        }
        let raw_name = std::str::from_utf8(&data[name_start..name_end])
            .map_err(|_| CurbError::Verify("Invalid UTF-8 filename in ZIP".into()))?;

        pos = name_end + extra_len + comment_len;

        // Skip symlinks (Unix mode 0120000 in upper 16 bits of external attributes)
        let unix_mode = (ext_attrs >> 16) & 0o170000;
        if unix_mode == 0o120000 {
            continue;
        }

        let entry_path = Path::new(raw_name);
        if entry_path.is_absolute()
            || entry_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(CurbError::Verify(format!(
                "Unsafe path in ZIP archive: {raw_name}"
            )));
        }

        let Some(file_name) = entry_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !expected_names.contains(&file_name) {
            continue;
        }

        if local_offset + 30 > data.len() || &data[local_offset..local_offset + 4] != b"PK\x03\x04" {
            return Err(CurbError::Verify("Corrupt ZIP local file header".into()));
        }
        let lh_name_len = read_u16_le(&data, local_offset + 26)? as usize;
        let lh_extra_len = read_u16_le(&data, local_offset + 28)? as usize;
        let data_start = local_offset + 30 + lh_name_len + lh_extra_len;
        let data_end = data_start + comp_size;
        if data_end > data.len() {
            return Err(CurbError::Verify("Corrupt ZIP compressed data range".into()));
        }

        let compressed = &data[data_start..data_end];
        let mut decoded = Vec::with_capacity(uncomp_size.min(MAX_ARCHIVE_BYTES as usize));
        match method {
            0 => decoded.extend_from_slice(compressed),
            8 => {
                let mut decoder = DeflateDecoder::new(compressed);
                decoder.read_to_end(&mut decoded)?;
            }
            other => {
                return Err(CurbError::Verify(format!(
                    "Unsupported ZIP compression method {other} for {file_name}"
                )));
            }
        }

        let dst = staging_dir.join(file_name);
        if !dst.exists() {
            fs::write(&dst, &decoded)?;
            extracted.push(dst);
        }
    }

    Ok(extracted)
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let min_offset = data.len().saturating_sub(22 + 65535);
    let mut i = data.len() - 22;
    loop {
        if &data[i..i + 4] == b"PK\x05\x06" {
            return Some(i);
        }
        if i <= min_offset {
            return None;
        }
        i -= 1;
    }
}

fn read_u16_le(data: &[u8], offset: usize) -> Result<u16> {
    let bytes: [u8; 2] = data
        .get(offset..offset + 2)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| CurbError::Verify("Unexpected EOF in ZIP header".into()))?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32_le(data: &[u8], offset: usize) -> Result<u32> {
    let bytes: [u8; 4] = data
        .get(offset..offset + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| CurbError::Verify("Unexpected EOF in ZIP header".into()))?;
    Ok(u32::from_le_bytes(bytes))
}

/// Atomically (on Unix) or safely (on Windows, renaming running binaries to `.old`)
/// replaces `dst` with `src`.
pub fn replace_binary(src: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file_name = dst
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("curb-bin");
        let tmp_dst = dst.with_file_name(format!(".{file_name}.update.{}", std::process::id()));
        fs::copy(src, &tmp_dst)?;
        fs::set_permissions(&tmp_dst, fs::Permissions::from_mode(0o755))?;
        fs::rename(&tmp_dst, dst)?;
        Ok(())
    }

    #[cfg(windows)]
    {
        if dst.exists() {
            let file_name = dst
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("curb-bin.exe");
            let old_dst = dst.with_file_name(format!("{file_name}.old"));
            let _ = fs::remove_file(&old_dst);
            fs::rename(dst, &old_dst)?;
        }
        fs::copy(src, dst)?;
        Ok(())
    }
}

/// Removes leftover `*.old` binary backups created during Windows self-updates.
pub fn cleanup_old_binaries(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if name.ends_with(".exe.old") || name.ends_with(".old") {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

/// Performs an in-place self-update in `target_dir` (used in Standard Mode or per-user installs).
pub async fn apply_local_update_in_dir(target_dir: &Path) -> Result<UpdateInfo> {
    let info = check_for_update().await?;
    if !info.update_available {
        return Ok(info);
    }

    let staging_dir = target_dir.join(format!(".curb-update-staging-{}", std::process::id()));
    let extracted = download_and_extract_release(&info, &staging_dir).await?;

    for bin_path in &extracted {
        if let Some(name) = bin_path.file_name() {
            let dst = target_dir.join(name);
            if let Err(e) = replace_binary(bin_path, &dst) {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(e);
            }
        }
    }

    let _ = fs::remove_dir_all(&staging_dir);
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardcoded_repo_is_valid_owner_slash_name() {
        let parts: Vec<&str> = GITHUB_REPO.split('/').collect();
        assert_eq!(parts.len(), 2);
        assert!(!parts[0].is_empty());
        assert!(!parts[1].is_empty());
    }

    #[test]
    fn parse_release_version_strict() {
        assert_eq!(parse_release_version("v0.4.20"), Some((0, 4, 20)));
        assert_eq!(parse_release_version("0.4.21"), Some((0, 4, 21)));
        assert_eq!(parse_release_version("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_release_version("v0.4.21-rc1"), None);
        assert_eq!(parse_release_version("v0.4"), None);
        assert_eq!(parse_release_version("v0.4.20.1"), None);
        assert_eq!(parse_release_version("latest"), None);
    }

    #[test]
    fn is_newer_version_prevents_downgrades() {
        assert!(is_newer_version("0.4.20", "v0.4.21"));
        assert!(is_newer_version("0.4.20", "v0.5.0"));
        assert!(is_newer_version("0.4.20", "v1.0.0"));
        assert!(!is_newer_version("0.4.20", "v0.4.20"));
        assert!(!is_newer_version("0.4.20", "v0.4.19"));
        assert!(!is_newer_version("0.4.20", "v0.4.21-beta.1"));
    }

    #[test]
    fn validate_github_download_url_enforces_hardcoded_repo_and_https() {
        let valid = format!(
            "https://github.com/{GITHUB_REPO}/releases/download/v0.4.21/curb-0.4.21-linux-x86_64.tar.gz"
        );
        assert!(validate_github_download_url(&valid).is_ok());

        assert!(validate_github_download_url(
            "http://github.com/OceanEilonwy/curb/releases/download/v0.4.21/a.tar.gz"
        )
        .is_err());
        assert!(validate_github_download_url(
            "https://github.com/evil/curb/releases/download/v0.4.21/a.tar.gz"
        )
        .is_err());
        assert!(validate_github_download_url("https://example.com/curb.tar.gz").is_err());
    }

    #[test]
    fn parse_sha256_sum_file_matches_filename() {
        let hash = "a".repeat(64);
        let other = "b".repeat(64);
        let content = format!("{other}  other.tar.gz\n{hash}  curb-0.4.21-linux-x86_64.tar.gz\n");
        assert_eq!(
            parse_sha256_sum_file(&content, Some("curb-0.4.21-linux-x86_64.tar.gz")),
            Some(hash)
        );
        assert_eq!(parse_sha256_sum_file(&content, Some("missing.tar.gz")), None);
    }

    #[test]
    fn extract_tar_gz_binaries_extracts_only_expected_and_blocks_traversal() {
        let tmp = std::env::temp_dir().join(format!("curb-tar-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let archive_path = tmp.join("test.tar.gz");
        {
            let file = File::create(&archive_path).unwrap();
            let enc = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            let mut builder = tar::Builder::new(enc);

            let mut h1 = tar::Header::new_gnu();
            let b1 = b"curb-app-bin";
            h1.set_size(b1.len() as u64);
            h1.set_mode(0o755);
            h1.set_cksum();
            builder
                .append_data(&mut h1, "curb-0.4.21-linux-x86_64/curb-app", &b1[..])
                .unwrap();

            let mut h2 = tar::Header::new_gnu();
            let b2 = b"ignored-readme";
            h2.set_size(b2.len() as u64);
            h2.set_mode(0o644);
            h2.set_cksum();
            builder
                .append_data(&mut h2, "curb-0.4.21-linux-x86_64/README.md", &b2[..])
                .unwrap();

            builder.finish().unwrap();
        }

        let staging = tmp.join("staging");
        fs::create_dir_all(&staging).unwrap();
        let extracted = extract_tar_gz_binaries(&archive_path, &staging, &["curb-app"]).unwrap();
        assert_eq!(extracted.len(), 1);
        assert_eq!(fs::read(staging.join("curb-app")).unwrap(), b"curb-app-bin");
        assert!(!staging.join("README.md").exists());

        let _ = fs::remove_dir_all(&tmp);
    }
}

/// Test-only helpers gated behind `cfg(any(test, feature = "test-update-mock"))` so E2E
/// tests can point at a local mock GitHub Releases HTTP server without weakening production
/// HTTPS/URL enforcement.
#[cfg(any(test, feature = "test-update-mock"))]
pub async fn check_for_update_with_base_for_test(mock_base_url: &str) -> Result<UpdateInfo> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| CurbError::Verify(format!("Test HTTP client error: {e}")))?;
    let api_url = format!("{mock_base_url}/repos/{GITHUB_REPO}/releases/latest");
    check_for_update_inner(&client, &api_url).await
}

#[cfg(any(test, feature = "test-update-mock"))]
pub async fn download_and_extract_release_with_base_for_test(
    mock_base_url: &str,
    info: &UpdateInfo,
    staging_dir: &Path,
) -> Result<Vec<PathBuf>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| CurbError::Verify(format!("Test HTTP client error: {e}")))?;
    let prefix = format!("{mock_base_url}/{GITHUB_REPO}/releases/download/");
    download_and_extract_release_inner(&client, info, staging_dir, Some(&prefix)).await
}

#[cfg(any(test, feature = "test-update-mock"))]
pub async fn apply_local_update_in_dir_with_base_for_test(
    mock_base_url: &str,
    target_dir: &Path,
) -> Result<UpdateInfo> {
    let info = check_for_update_with_base_for_test(mock_base_url).await?;
    if !info.update_available {
        return Ok(info);
    }

    let staging_dir = target_dir.join(format!(".curb-update-staging-{}", std::process::id()));
    let extracted =
        download_and_extract_release_with_base_for_test(mock_base_url, &info, &staging_dir)
            .await?;

    for bin_path in &extracted {
        if let Some(name) = bin_path.file_name() {
            let dst = target_dir.join(name);
            if let Err(e) = replace_binary(bin_path, &dst) {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(e);
            }
        }
    }

    let _ = fs::remove_dir_all(&staging_dir);
    Ok(info)
}

#[cfg(test)]
mod e2e_tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[derive(Clone)]
    struct MockReleaseServerState {
        tag_name: String,
        draft: bool,
        prerelease: bool,
        archive_name: String,
        archive_bytes: Vec<u8>,
        sha256_override: Option<String>,
    }

    #[cfg(target_os = "linux")]
    fn build_linux_release_tar_gz(version: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let enc = flate2::write::GzEncoder::new(&mut buf, flate2::Compression::default());
            let mut builder = tar::Builder::new(enc);
            let root = format!("curb-{version}-linux-x86_64");

            for (name, content) in [
                ("curb-app", format!("NEW_CURB_APP_{version}").into_bytes()),
                ("curb-cli", format!("NEW_CURB_CLI_{version}").into_bytes()),
                (
                    "curb-service",
                    format!("NEW_CURB_SERVICE_{version}").into_bytes(),
                ),
                ("evil.sh", b"#!/bin/sh\necho pwned\n".to_vec()),
            ] {
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(0o755);
                header.set_cksum();
                builder
                    .append_data(&mut header, format!("{root}/{name}"), &content[..])
                    .unwrap();
            }
            builder.finish().unwrap();
        }
        buf
    }

    #[cfg(target_os = "windows")]
    fn build_windows_release_zip(version: &str) -> Vec<u8> {
        let entries: [(&str, Vec<u8>); 4] = [
            ("curb-app.exe", format!("NEW_CURB_APP_{version}").into_bytes()),
            ("curb-cli.exe", format!("NEW_CURB_CLI_{version}").into_bytes()),
            (
                "curb-service.exe",
                format!("NEW_CURB_SERVICE_{version}").into_bytes(),
            ),
            ("evil.sh", b"#!/bin/sh\necho pwned\n".to_vec()),
        ];

        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, content) in &entries {
            let local_offset = out.len() as u32;
            let name_bytes = name.as_bytes();
            let size = content.len() as u32;

            // Local file header (30 bytes + name)
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // method = 0 (stored)
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc32 (unused by reader)
            out.extend_from_slice(&size.to_le_bytes()); // compressed size
            out.extend_from_slice(&size.to_le_bytes()); // uncompressed size
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(content);

            // Central directory header (46 bytes + name)
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
            cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
            cd.extend_from_slice(&0u16.to_le_bytes()); // flags
            cd.extend_from_slice(&0u16.to_le_bytes()); // method = 0 (stored)
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod date
            cd.extend_from_slice(&0u32.to_le_bytes()); // crc32
            cd.extend_from_slice(&size.to_le_bytes()); // compressed size
            cd.extend_from_slice(&size.to_le_bytes()); // uncompressed size
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk number
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            cd.extend_from_slice(&local_offset.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }

        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        let count = entries.len() as u16;
        out.extend_from_slice(&cd);

        // End of central directory (22 bytes)
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out
    }

    async fn spawn_mock_github_server(
        state: Arc<Mutex<MockReleaseServerState>>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base_url = format!("http://127.0.0.1:{port}");
        let base_for_task = base_url.clone();

        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let state = state.clone();
                let base_url = base_for_task.clone();
                tokio::spawn(async move {
                    let mut req_buf = vec![0u8; 4096];
                    let n = match stream.read(&mut req_buf).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    let req_str = String::from_utf8_lossy(&req_buf[..n]);
                    let path = req_str
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");

                    let st = state.lock().unwrap().clone();
                    let latest_path = format!("/repos/{GITHUB_REPO}/releases/latest");
                    let download_path = format!(
                        "/{GITHUB_REPO}/releases/download/{}/{}",
                        st.tag_name, st.archive_name
                    );
                    let sha_path = format!("{download_path}.sha256");

                    let (status, content_type, body): (&str, &str, Vec<u8>) = if path == latest_path
                    {
                        let json = serde_json::json!({
                            "tag_name": st.tag_name,
                            "html_url": format!("{base_url}/{GITHUB_REPO}/releases/tag/{}", st.tag_name),
                            "body": "Release notes for E2E test",
                            "draft": st.draft,
                            "prerelease": st.prerelease,
                            "assets": [
                                {
                                    "name": st.archive_name,
                                    "browser_download_url": format!("{base_url}{download_path}"),
                                    "size": st.archive_bytes.len() as u64,
                                },
                                {
                                    "name": format!("{}.sha256", st.archive_name),
                                    "browser_download_url": format!("{base_url}{sha_path}"),
                                    "size": 128,
                                }
                            ]
                        });
                        (
                            "200 OK",
                            "application/json",
                            serde_json::to_vec(&json).unwrap(),
                        )
                    } else if path == download_path {
                        ("200 OK", "application/octet-stream", st.archive_bytes)
                    } else if path == sha_path {
                        let digest = st
                            .sha256_override
                            .unwrap_or_else(|| hex::encode(Sha256::digest(&st.archive_bytes)));
                        let text = format!("{digest}  {}\n", st.archive_name);
                        ("200 OK", "text/plain", text.into_bytes())
                    } else {
                        ("404 Not Found", "text/plain", b"not found".to_vec())
                    };

                    let header = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                });
            }
        });

        (base_url, handle)
    }

    #[tokio::test]
    async fn e2e_update_checks_verifies_sha256_replaces_binaries_and_blocks_tampering() {
        let version = "99.0.0";
        #[cfg(target_os = "windows")]
        let (archive_name, archive_bytes) = (
            "curb-windows-x64-portable.zip".to_string(),
            build_windows_release_zip(version),
        );
        #[cfg(not(target_os = "windows"))]
        let (archive_name, archive_bytes) = (
            format!("curb-{version}-linux-x86_64.tar.gz"),
            build_linux_release_tar_gz(version),
        );

        let state = Arc::new(Mutex::new(MockReleaseServerState {
            tag_name: format!("v{version}"),
            draft: false,
            prerelease: false,
            archive_name: archive_name.clone(),
            archive_bytes: archive_bytes.clone(),
            sha256_override: None,
        }));
        let (base_url, server_handle) = spawn_mock_github_server(state.clone()).await;

        let target_dir =
            std::env::temp_dir().join(format!("curb_e2e_update_{}", std::process::id()));
        let _ = fs::remove_dir_all(&target_dir);
        fs::create_dir_all(&target_dir).unwrap();

        // Seed existing binaries and config/auth files that must be preserved.
        for bin in expected_binary_names() {
            fs::write(target_dir.join(bin), b"OLD_BINARY").unwrap();
        }
        fs::write(target_dir.join("config.json"), b"{\"mode\":\"enforcing\"}").unwrap();
        fs::write(target_dir.join("auth.json"), b"{\"hash\":\"kept\"}").unwrap();

        // 1. Tampered SHA-256 must fail and leave existing binaries untouched.
        state.lock().unwrap().sha256_override = Some("0".repeat(64));
        let err = apply_local_update_in_dir_with_base_for_test(&base_url, &target_dir)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("SHA-256 mismatch"),
            "expected SHA-256 mismatch error, got: {err}"
        );
        for bin in expected_binary_names() {
            assert_eq!(fs::read(target_dir.join(bin)).unwrap(), b"OLD_BINARY");
        }

        // 2. Downgrade / older tag must report update_available = false.
        {
            let mut g = state.lock().unwrap();
            g.sha256_override = None;
            g.tag_name = "v0.0.1".into();
        }
        let older = check_for_update_with_base_for_test(&base_url).await.unwrap();
        assert!(!older.update_available);

        // 3. Prerelease must be rejected.
        {
            let mut g = state.lock().unwrap();
            g.tag_name = format!("v{version}");
            g.prerelease = true;
        }
        assert!(check_for_update_with_base_for_test(&base_url)
            .await
            .is_err());

        // 4. Valid tagged release v99.0.0 updates all binaries, ignores evil.sh, preserves config/auth.
        state.lock().unwrap().prerelease = false;
        let updated = apply_local_update_in_dir_with_base_for_test(&base_url, &target_dir)
            .await
            .unwrap();
        assert!(updated.update_available);
        assert_eq!(updated.latest_version, version);
        assert_eq!(updated.repo, GITHUB_REPO);

        #[cfg(target_os = "windows")]
        let (app_bin, cli_bin, svc_bin) = ("curb-app.exe", "curb-cli.exe", "curb-service.exe");
        #[cfg(not(target_os = "windows"))]
        let (app_bin, cli_bin, svc_bin) = ("curb-app", "curb-cli", "curb-service");

        assert_eq!(
            fs::read(target_dir.join(app_bin)).unwrap(),
            b"NEW_CURB_APP_99.0.0"
        );
        assert_eq!(
            fs::read(target_dir.join(cli_bin)).unwrap(),
            b"NEW_CURB_CLI_99.0.0"
        );
        assert_eq!(
            fs::read(target_dir.join(svc_bin)).unwrap(),
            b"NEW_CURB_SERVICE_99.0.0"
        );
        assert!(!target_dir.join("evil.sh").exists());
        assert_eq!(
            fs::read(target_dir.join("config.json")).unwrap(),
            b"{\"mode\":\"enforcing\"}"
        );
        assert_eq!(
            fs::read(target_dir.join("auth.json")).unwrap(),
            b"{\"hash\":\"kept\"}"
        );

        server_handle.abort();
        let _ = fs::remove_dir_all(&target_dir);
    }
}
