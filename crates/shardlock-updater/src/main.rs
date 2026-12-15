#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;
use shardlock_core::models::UpdateCheckResult;
use shardlock_core::{
    APP_VERSION, GITHUB_RELEASES_API_URL, GITHUB_RELEASES_LIST_API_URL, GITHUB_REPO_URL,
    INSTALL_DIR, UPDATER_DIR,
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

async fn fetch_latest_release() -> Result<UpdateCheckResult, String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| format!("Failed to initialize HTTP client: {e}"))?;

    let resp = client
        .get(GITHUB_RELEASES_API_URL)
        .header("User-Agent", format!("ShardLock-Updater/{APP_VERSION}"))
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

    // Fallback to /releases list when /releases/latest returns 404 or lacks an .exe asset yet.
    let list_resp = client
        .get(GITHUB_RELEASES_LIST_API_URL)
        .header("User-Agent", format!("ShardLock-Updater/{APP_VERSION}"))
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

async fn download_installer(url: &str, dest: &Path) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(180))
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    let resp = client
        .get(url)
        .header("User-Agent", format!("ShardLock-Updater/{APP_VERSION}"))
        .send()
        .await
        .map_err(|e| format!("Download failed: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("Installer download returned {}", resp.status()));
    }

    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("Failed to read installer bytes: {e}"))?;

    if bytes.len() <= 100_000 || !bytes.starts_with(b"MZ") {
        return Err("Downloaded file is not a valid Windows installer executable.".to_string());
    }

    std::fs::write(dest, &bytes)
        .map_err(|e| format!("Failed to save installer to {}: {e}", dest.display()))?;
    Ok(())
}

fn find_installed_client() -> Option<PathBuf> {
    let install_dir = Path::new(INSTALL_DIR);
    ["shardlock-desktop.exe", "ShardLock.exe"]
        .iter()
        .map(|n| install_dir.join(n))
        .find(|p| p.exists())
}

fn stop_shardlock_processes() {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        for proc_name in [
            "shardlock-desktop.exe",
            "ShardLock.exe",
            "shardlock-service.exe",
            "shardlock-watchdog.exe",
        ] {
            let _ = Command::new("taskkill")
                .args(["/F", "/IM", proc_name])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        }
        std::thread::sleep(std::time::Duration::from_millis(700));
    }
}

#[cfg(windows)]
fn show_info_box(title: &str, text: &str) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONINFORMATION, MB_OK};

    let w_title: Vec<u16> = OsStr::new(title).encode_wide().chain(std::iter::once(0)).collect();
    let w_text: Vec<u16> = OsStr::new(text).encode_wide().chain(std::iter::once(0)).collect();
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            w_text.as_ptr(),
            w_title.as_ptr(),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

#[cfg(windows)]
fn show_error_box(title: &str, text: &str) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

    let w_title: Vec<u16> = OsStr::new(title).encode_wide().chain(std::iter::once(0)).collect();
    let w_text: Vec<u16> = OsStr::new(text).encode_wide().chain(std::iter::once(0)).collect();
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            w_text.as_ptr(),
            w_title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

#[cfg(windows)]
fn ask_yes_no(title: &str, text: &str) -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, IDYES, MB_ICONQUESTION, MB_YESNO,
    };

    let w_title: Vec<u16> = OsStr::new(title).encode_wide().chain(std::iter::once(0)).collect();
    let w_text: Vec<u16> = OsStr::new(text).encode_wide().chain(std::iter::once(0)).collect();
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            w_text.as_ptr(),
            w_title.as_ptr(),
            MB_YESNO | MB_ICONQUESTION,
        ) == IDYES
    }
}

#[cfg(not(windows))]
fn show_info_box(_title: &str, _text: &str) {}
#[cfg(not(windows))]
fn show_error_box(_title: &str, _text: &str) {}
#[cfg(not(windows))]
fn ask_yes_no(_title: &str, _text: &str) -> bool {
    false
}

#[cfg(windows)]
fn reexec_from_temp_if_installed(args: &[String]) -> bool {
    if args.iter().any(|a| a == "--check" || a == "--runner") {
        return false;
    }
    let Ok(cur) = std::env::current_exe() else {
        return false;
    };
    let cur_lower = cur.to_string_lossy().to_ascii_lowercase();
    let updater_dir_lower = UPDATER_DIR.to_ascii_lowercase();
    let install_dir_lower = INSTALL_DIR.to_ascii_lowercase();

    if !cur_lower.contains("program files")
        && !cur_lower.starts_with(&updater_dir_lower)
        && !cur_lower.starts_with(&install_dir_lower)
    {
        return false;
    }

    let runner_path =
        std::env::temp_dir().join(format!("shardlock-updater-runner-{}.exe", std::process::id()));
    if std::fs::copy(&cur, &runner_path).is_err() {
        return false;
    }

    let mut cmd = Command::new(&runner_path);
    for arg in args.iter().skip(1) {
        cmd.arg(arg);
    }
    cmd.arg("--runner");

    cmd.spawn().is_ok()
}

#[cfg(not(windows))]
fn reexec_from_temp_if_installed(_args: &[String]) -> bool {
    false
}

#[cfg(windows)]
fn run_installer_elevated(installer_path: &Path, silent_install: bool) -> Result<(), String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let verb: Vec<u16> = OsStr::new("runas").encode_wide().chain(std::iter::once(0)).collect();
    let file: Vec<u16> = installer_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let params_str = if silent_install { "/S" } else { "" };
    let params: Vec<u16> = OsStr::new(params_str)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = if params_str.is_empty() {
        std::ptr::null()
    } else {
        params.as_ptr()
    };
    sei.nShow = SW_SHOWNORMAL;

    let ok = unsafe { ShellExecuteExW(&mut sei) };
    // Keep wide buffers alive until ShellExecuteExW returns.
    drop((verb, file, params));

    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err == ERROR_CANCELLED {
            return Err("Installation was cancelled at the Windows administrator prompt.".to_string());
        }
        return Err(format!(
            "Failed to launch installer with administrator privileges (Win32 error {err})."
        ));
    }

    if !sei.hProcess.is_null() {
        unsafe {
            WaitForSingleObject(sei.hProcess, INFINITE);
        }
        let mut exit_code: u32 = 1;
        let got_code = unsafe { GetExitCodeProcess(sei.hProcess, &mut exit_code) };
        unsafe {
            CloseHandle(sei.hProcess);
        }
        if got_code == 0 || exit_code != 0 {
            return Err(format!("Installer exited with code {exit_code}."));
        }
    }

    Ok(())
}

fn run_installer_and_relaunch(installer_path: &Path, silent_install: bool) -> Result<(), String> {
    stop_shardlock_processes();

    #[cfg(windows)]
    run_installer_elevated(installer_path, silent_install)?;

    #[cfg(not(windows))]
    {
        let mut cmd = Command::new(installer_path);
        if silent_install {
            cmd.arg("/S");
        }

        let status = cmd
            .status()
            .map_err(|e| format!("Failed to run installer {}: {e}", installer_path.display()))?;

        if !status.success() {
            return Err(format!("Installer exited with status {status}"));
        }
    }

    let _ = std::fs::remove_file(installer_path);
    std::thread::sleep(std::time::Duration::from_millis(400));

    if let Some(client_exe) = find_installed_client() {
        let _ = Command::new(client_exe).spawn();
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if reexec_from_temp_if_installed(&args) {
        return;
    }

    let check_only = args.iter().any(|a| a == "--check");
    let silent = args.iter().any(|a| a == "--silent");
    let direct_update = args.iter().any(|a| a == "--update");

    if check_only {
        match fetch_latest_release().await {
            Ok(info) => {
                if let Ok(json) = serde_json::to_string(&info) {
                    println!("{json}");
                }
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        return;
    }

    let release = match fetch_latest_release().await {
        Ok(r) => r,
        Err(e) => {
            if !silent {
                show_error_box("ShardLock Updater", &e);
            }
            std::process::exit(1);
        }
    };

    let Some(download_url) = release.download_url.clone() else {
        if !silent {
            let msg = if release.published_at.is_none()
                && release.latest_version == release.current_version
            {
                "No published ShardLock release is available on GitHub yet.\n\nIf a new release was just triggered, please wait a few minutes for the build to finish and try again.".to_string()
            } else {
                format!(
                    "Release v{} was found on GitHub, but ShardLock-Setup.exe is not available yet (the build may still be uploading).\n\nPlease try again in a few minutes.",
                    release.latest_version
                )
            };
            show_info_box("ShardLock Updater", &msg);
        }
        return;
    };

    let installed = find_installed_client().is_some();

    if silent {
        if !release.update_available {
            return;
        }
        let dest = std::env::temp_dir().join("ShardLock-Setup-latest.exe");
        if download_installer(&download_url, &dest).await.is_ok() {
            let _ = run_installer_and_relaunch(&dest, true);
        }
        return;
    }

    if !direct_update {
        let prompt = if !installed {
            format!(
                "Install the latest version of ShardLock (v{})?",
                release.latest_version
            )
        } else if release.update_available {
            format!(
                "ShardLock v{} is available (current: v{}).\n\nDownload and install the update now?",
                release.latest_version, release.current_version
            )
        } else {
            format!(
                "ShardLock v{} is already up to date.\n\nWould you like to reinstall it?",
                release.latest_version
            )
        };

        if !ask_yes_no("ShardLock Updater", &prompt) {
            return;
        }
    }

    let dest = std::env::temp_dir().join("ShardLock-Setup-latest.exe");
    if let Err(e) = download_installer(&download_url, &dest).await {
        show_error_box("ShardLock Updater", &e);
        std::process::exit(1);
    }

    // When updating an existing installation (or invoked with --update), run silent upgrade + relaunch;
    // when reinstalling fresh from Start Menu, show the interactive installer UI.
    let use_silent_setup = installed || direct_update;
    if let Err(e) = run_installer_and_relaunch(&dest, use_silent_setup) {
        show_error_box("ShardLock Updater", &e);
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::{is_newer_version, pick_installer_url, GitHubAsset};

    #[test]
    fn updater_semver_works() {
        assert!(is_newer_version("0.1.0", "0.1.1"));
        assert!(is_newer_version("0.1.0", "v0.2.0"));
        assert!(!is_newer_version("0.1.0", "0.1.0"));
        assert!(!is_newer_version("0.2.0", "0.1.9"));
    }

    #[test]
    fn pick_installer_prefers_shardlock_setup_case_insensitively() {
        let assets = vec![
            GitHubAsset {
                name: "SHA256SUMS.txt".to_string(),
                browser_download_url: "https://example.com/SHA256SUMS.txt".to_string(),
            },
            GitHubAsset {
                name: "OtherTool.EXE".to_string(),
                browser_download_url: "https://example.com/OtherTool.EXE".to_string(),
            },
            GitHubAsset {
                name: "shardlock-setup.exe".to_string(),
                browser_download_url: "https://example.com/shardlock-setup.exe".to_string(),
            },
        ];
        assert_eq!(
            pick_installer_url(&assets).as_deref(),
            Some("https://example.com/shardlock-setup.exe")
        );

        let fallback_assets = vec![
            GitHubAsset {
                name: "SHA256SUMS.txt".to_string(),
                browser_download_url: "https://example.com/SHA256SUMS.txt".to_string(),
            },
            GitHubAsset {
                name: "ShardLock_0.1.1_x64-setup.EXE".to_string(),
                browser_download_url: "https://example.com/ShardLock_0.1.1_x64-setup.EXE"
                    .to_string(),
            },
        ];
        assert_eq!(
            pick_installer_url(&fallback_assets).as_deref(),
            Some("https://example.com/ShardLock_0.1.1_x64-setup.EXE")
        );

        let txt_only = vec![GitHubAsset {
            name: "SHA256SUMS.txt".to_string(),
            browser_download_url: "https://example.com/SHA256SUMS.txt".to_string(),
        }];
        assert_eq!(pick_installer_url(&txt_only), None);
    }
}
