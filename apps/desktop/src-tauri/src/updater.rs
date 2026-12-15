use serde::Deserialize;
use shardlock_core::models::UpdateCheckResult;
use shardlock_core::{
    APP_VERSION, GITHUB_RELEASES_API_URL, GITHUB_RELEASES_LIST_API_URL, GITHUB_REPO_URL,
};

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

pub async fn check_latest_github_release() -> Result<UpdateCheckResult, String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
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

#[cfg(test)]
mod tests {
    use super::is_newer_version;

    #[test]
    fn semver_comparison_works() {
        assert!(is_newer_version("0.1.0", "0.1.1"));
        assert!(is_newer_version("0.1.0", "v0.2.0"));
        assert!(is_newer_version("0.9.9", "1.0.0"));
        assert!(!is_newer_version("0.1.0", "0.1.0"));
        assert!(!is_newer_version("0.2.0", "0.1.9"));
    }
}
