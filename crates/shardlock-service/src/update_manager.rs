use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde::Deserialize;
use shardlock_core::models::{UpdateCheckResult, UpdateMode};
use shardlock_core::{
    APP_VERSION, GITHUB_RELEASES_API_URL, GITHUB_RELEASES_LIST_API_URL, GITHUB_REPO_URL,
    UPDATER_DIR,
};
use tracing::{info, warn};

use crate::enforcement::ServiceRuntimeState;

#[derive(Debug, Clone, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    html_url: String,
    body: Option<String>,
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
}

fn parse_semver_triplet(raw: &str) -> (u64, u64, u64) {
    let cleaned = raw
        .trim()
        .trim_start_matches('v')
        .split('-')
        .next()
        .unwrap_or("0.0.0");
    let mut parts = cleaned.split('.').map(|s| s.parse::<u64>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    parse_semver_triplet(candidate) > parse_semver_triplet(current)
}

fn pick_installer_url(assets: &[GitHubAsset]) -> Option<String> {
    assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("ShardLock-Setup.exe"))
        .or_else(|| {
            assets
                .iter()
                .find(|a| a.name.to_ascii_lowercase().ends_with(".exe"))
        })
        .map(|a| a.browser_download_url.clone())
}

fn release_to_result(release: GitHubRelease) -> UpdateCheckResult {
    let latest_clean = release.tag_name.trim_start_matches('v').to_string();
    let update_available = is_newer_version(APP_VERSION, &latest_clean);
    let download_url = pick_installer_url(&release.assets);

    UpdateCheckResult {
        current_version: APP_VERSION.to_string(),
        latest_version: latest_clean,
        update_available,
        release_url: release.html_url,
        download_url,
        release_notes: release.body,
        published_at: release.published_at,
    }
}

pub async fn fetch_latest_release() -> Result<UpdateCheckResult, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    let resp = client
        .get(GITHUB_RELEASES_API_URL)
        .header("User-Agent", format!("ShardLock/{APP_VERSION}"))
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("Could not reach GitHub Releases: {e}"))?;

    let mut fallback_without_asset: Option<GitHubRelease> = None;

    if resp.status().is_success() {
        let release: GitHubRelease = resp
            .json()
            .await
            .map_err(|e| format!("Invalid GitHub API response: {e}"))?;
        if pick_installer_url(&release.assets).is_some() {
            return Ok(release_to_result(release));
        }
        fallback_without_asset = Some(release);
    } else if resp.status() != reqwest::StatusCode::NOT_FOUND {
        return Err(format!("GitHub API returned status {}", resp.status()));
    }

    let list_resp = client
        .get(GITHUB_RELEASES_LIST_API_URL)
        .header("User-Agent", format!("ShardLock/{APP_VERSION}"))
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("Could not query GitHub releases list: {e}"))?;

    if list_resp.status().is_success() {
        let releases: Vec<GitHubRelease> = list_resp
            .json()
            .await
            .map_err(|e| format!("Invalid GitHub releases list response: {e}"))?;
        let non_draft: Vec<GitHubRelease> =
            releases.into_iter().filter(|r| !r.draft).collect();

        if let Some(best) = non_draft
            .iter()
            .find(|r| !r.prerelease && pick_installer_url(&r.assets).is_some())
            .or_else(|| {
                non_draft
                    .iter()
                    .find(|r| pick_installer_url(&r.assets).is_some())
            })
            .cloned()
        {
            return Ok(release_to_result(best));
        }

        if let Some(existing) = fallback_without_asset.or_else(|| non_draft.into_iter().next()) {
            return Ok(release_to_result(existing));
        }
    } else if let Some(existing) = fallback_without_asset {
        return Ok(release_to_result(existing));
    } else if list_resp.status() != reqwest::StatusCode::NOT_FOUND {
        return Err(format!("GitHub API returned status {}", list_resp.status()));
    }

    Ok(UpdateCheckResult {
        current_version: APP_VERSION.to_string(),
        latest_version: APP_VERSION.to_string(),
        update_available: false,
        release_url: format!("{GITHUB_REPO_URL}/releases"),
        download_url: None,
        release_notes: Some("No published releases were found on GitHub yet.".to_string()),
        published_at: None,
    })
}

pub fn find_updater_exe() -> Option<PathBuf> {
    let mut candidates = vec![Path::new(UPDATER_DIR).join("shardlock-updater.exe")];
    if let Ok(cur) = std::env::current_exe() {
        if let Some(dir) = cur.parent() {
            candidates.push(dir.join("shardlock-updater.exe"));
            candidates.push(dir.join("..").join("debug").join("shardlock-updater.exe"));
            candidates.push(dir.join("..").join("release").join("shardlock-updater.exe"));
        }
    }
    candidates.into_iter().find(|p| p.exists())
}

pub fn launch_updater(silent: bool) -> Result<(), String> {
    let Some(exe) = find_updater_exe() else {
        return Err("shardlock-updater.exe was not found on this system.".to_string());
    };

    let mut cmd = Command::new(&exe);
    if silent {
        cmd.arg("--silent");
    } else {
        cmd.arg("--update");
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    cmd.spawn()
        .map_err(|e| format!("Failed to start shardlock-updater.exe: {e}"))?;
    info!(path = %exe.display(), silent, "Launched ShardLock Updater");
    Ok(())
}

pub async fn run_update_monitor(state: ServiceRuntimeState) {
    let mut auto_triggered_version: Option<String> = None;

    // Brief initial delay so startup stays fast.
    tokio::time::sleep(Duration::from_secs(5)).await;

    loop {
        match fetch_latest_release().await {
            Ok(info) => {
                let version = info.latest_version.clone();
                let available = info.update_available;
                {
                    let mut guard = state.latest_update.write().await;
                    *guard = Some(info);
                }

                if available {
                    let mode = state.db.get_update_mode().unwrap_or(UpdateMode::Ask);
                    if mode == UpdateMode::Auto
                        && auto_triggered_version.as_deref() != Some(version.as_str())
                    {
                        info!(version = %version, "Auto-update mode enabled; launching silent updater");
                        if launch_updater(true).is_ok() {
                            auto_triggered_version = Some(version);
                        }
                    }
                }
            }
            Err(e) => {
                warn!(error = %e, "Background update check failed");
            }
        }

        tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
    }
}
