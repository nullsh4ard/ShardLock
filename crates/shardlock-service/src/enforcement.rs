use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Timelike;
use tokio::sync::RwLock;
use tracing::{info, warn};

use shardlock_core::db::Database;
use shardlock_core::models::{
    ActiveWindowSnapshot, AppRule, DomainRule, SecurityStatus, UpdateCheckResult,
};
use shardlock_core::time_integrity::MonotonicClock;

use crate::activity::{sample_activity, SharedSessionFlags};
use crate::fingerprint::{match_app_rule, FingerprintCache};

const HOSTS_BEGIN_MARKER: &str = "# BEGIN SHARDLOCK";
const HOSTS_END_MARKER: &str = "# END SHARDLOCK";

const PROTECTED_BINARIES: &[&str] = &[
    "shardlock.exe",
    "shardlock-desktop.exe",
    "shardlock-service.exe",
    "shardlock-watchdog.exe",
];

const BROWSER_PROCESSES: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
];

#[derive(Clone)]
pub struct ServiceRuntimeState {
    pub db: Database,
    pub active_window: Arc<RwLock<ActiveWindowSnapshot>>,
    pub security: Arc<RwLock<SecurityStatus>>,
    pub is_locked: Arc<RwLock<bool>>,
    pub lock_reason: Arc<RwLock<Option<String>>>,
    pub manual_lock: Arc<RwLock<bool>>,
    pub bedtime_override_until: Arc<RwLock<Option<Instant>>>,
    pub latest_update: Arc<RwLock<Option<UpdateCheckResult>>>,
    pub active_dashboard_url: Arc<RwLock<String>>,
    pub device_identity: crate::discovery::LocalDeviceIdentity,
    pub peers: crate::discovery::PeerRegistry,
    pub remote: Arc<crate::remote_relay::RemoteRuntimeState>,
    pub pin_limiter: Arc<tokio::sync::Mutex<shardlock_core::auth::PinRateLimiter>>,
    pub session_flags: SharedSessionFlags,
}

fn parse_hhmm_minutes(raw: &str) -> Option<u32> {
    let mut parts = raw.trim().split(':');
    let h: u32 = parts.next()?.parse().ok()?;
    let m: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || h >= 24 || m >= 60 {
        return None;
    }
    Some(h * 60 + m)
}

/// Evaluates whether `now_minutes` (minutes since midnight, `0..1440`) falls inside
/// the configured bedtime window, supporting both overnight (e.g. `21:30`–`07:00`)
/// and same-day (e.g. `13:00`–`15:00`) ranges.
pub fn is_within_bedtime(start: Option<&str>, end: Option<&str>, now_minutes: u32) -> bool {
    let (Some(s_raw), Some(e_raw)) = (start, end) else {
        return false;
    };
    let (Some(s), Some(e)) = (parse_hhmm_minutes(s_raw), parse_hhmm_minutes(e_raw)) else {
        return false;
    };
    if s == e {
        return false;
    }
    if s < e {
        now_minutes >= s && now_minutes < e
    } else {
        now_minutes >= s || now_minutes < e
    }
}

/// Launches and manages the visible fullscreen lock screen on the user's active desktop
/// (without using `SwitchDesktop`, avoiding black-screen desktop traps).
#[derive(Default)]
pub struct LockScreenLauncher {
    lockscreen_pid: Option<u32>,
}

impl LockScreenLauncher {
    pub fn new() -> Self {
        Self {
            lockscreen_pid: None,
        }
    }

    pub fn engage(&mut self) {
        if let Some(pid) = self.lockscreen_pid {
            if is_pid_alive(pid) {
                return;
            }
            self.lockscreen_pid = None;
        }

        let Ok(cur_exe) = std::env::current_exe() else {
            return;
        };
        let Some(dir) = cur_exe.parent() else {
            return;
        };
        let ui_exe = ["ShardLock.exe", "shardlock-desktop.exe"]
            .iter()
            .map(|name| dir.join(name))
            .find(|p| p.exists());
        let Some(ui_path) = ui_exe else {
            return;
        };

        if let Ok(child) = Command::new(ui_path).arg("--lockscreen").spawn() {
            self.lockscreen_pid = Some(child.id());
        }
    }

    pub fn release(&mut self) {
        if let Some(pid) = self.lockscreen_pid.take() {
            let _ = terminate_pid(pid);
        }
    }
}

#[cfg(windows)]
fn is_pid_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const STILL_ACTIVE: u32 = 259;
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut code = 0u32;
        let ok = GetExitCodeProcess(handle, &mut code) != 0;
        CloseHandle(handle);
        ok && code == STILL_ACTIVE
    }
}

#[cfg(not(windows))]
fn is_pid_alive(_pid: u32) -> bool {
    false
}

#[cfg(windows)]
fn terminate_pid(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if handle.is_null() {
            return false;
        }
        let ok = TerminateProcess(handle, 1) != 0;
        CloseHandle(handle);
        ok
    }
}

#[cfg(not(windows))]
fn terminate_pid(_pid: u32) -> bool {
    false
}

#[cfg(windows)]
fn list_running_processes() -> Vec<(u32, String, String)> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut result = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return result;
        }

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let pid = entry.th32ProcessID;
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe_name = OsString::from_wide(&entry.szExeFile[..end])
                    .to_string_lossy()
                    .to_string();

                let mut full_path = String::new();
                if pid > 4 {
                    let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                    if !handle.is_null() {
                        let mut buf = [0u16; 1024];
                        let mut len = buf.len() as u32;
                        if QueryFullProcessImageNameW(
                            handle,
                            PROCESS_NAME_WIN32,
                            buf.as_mut_ptr(),
                            &mut len,
                        ) != 0
                            && len > 0
                        {
                            full_path = OsString::from_wide(&buf[..len as usize])
                                .to_string_lossy()
                                .to_string();
                        }
                        CloseHandle(handle);
                    }
                }

                result.push((pid, exe_name, full_path));

                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    result
}

#[cfg(not(windows))]
fn list_running_processes() -> Vec<(u32, String, String)> {
    Vec::new()
}

fn is_protected_process(name: &str) -> bool {
    PROTECTED_BINARIES
        .iter()
        .any(|p| p.eq_ignore_ascii_case(name))
}

fn matches_rule_or_filename(
    rules: &[AppRule],
    exe_name: &str,
    exe_path: &str,
    fp_cache: &mut FingerprintCache,
) -> Option<AppRule> {
    // Fast check by path or executable filename before hashing.
    for rule in rules {
        if !rule.executable_path.is_empty() {
            if !exe_path.is_empty() && rule.executable_path.eq_ignore_ascii_case(exe_path) {
                return Some(rule.clone());
            }
            if let Some(rule_file) = Path::new(&rule.executable_path).file_name() {
                if rule_file.to_string_lossy().eq_ignore_ascii_case(exe_name) {
                    return Some(rule.clone());
                }
            }
        }
        if let Some(orig) = rule.original_filename.as_deref() {
            if !orig.is_empty() && orig.eq_ignore_ascii_case(exe_name) {
                return Some(rule.clone());
            }
        }
    }

    if exe_path.is_empty() {
        return None;
    }

    let fp = fp_cache.inspect(exe_path);
    match_app_rule(
        rules,
        exe_path,
        fp.sha256.as_deref(),
        fp.original_filename.as_deref(),
        fp.product_name.as_deref(),
    )
    .cloned()
}

fn should_enforce_app(rule: &AppRule) -> bool {
    rule.blocked
        || rule
            .daily_limit_minutes
            .map(|m| rule.used_seconds_today >= u64::from(m) * 60)
            .unwrap_or(false)
}

fn check_blocked_browser_domain(
    snapshot: &ActiveWindowSnapshot,
    domain_rules: &[DomainRule],
) -> Option<String> {
    let is_browser = BROWSER_PROCESSES
        .iter()
        .any(|b| b.eq_ignore_ascii_case(&snapshot.process_name));
    if !is_browser || snapshot.window_title.trim().is_empty() {
        return None;
    }
    let title_lower = snapshot.window_title.to_ascii_lowercase();
    for rule in domain_rules {
        let over_limit = rule
            .daily_limit_minutes
            .map(|m| rule.used_seconds_today >= u64::from(m) * 60)
            .unwrap_or(false);
        if !rule.blocked && !over_limit {
            continue;
        }
        let dom = rule.domain.trim_start_matches("*.").to_ascii_lowercase();
        let brand = dom.split('.').next().unwrap_or(&dom);
        if title_lower.contains(&dom) || (brand.len() >= 4 && title_lower.contains(brand)) {
            return Some(rule.domain.clone());
        }
    }
    None
}

fn hosts_file_path() -> PathBuf {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    PathBuf::from(sys_root)
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts")
}

/// Synchronizes blocked domains into the Windows hosts file inside `# BEGIN SHARDLOCK` markers.
/// Gracefully skips if the process lacks write permissions to the hosts file.
fn sync_hosts_blocks(blocked_domains: &[String]) {
    let path = hosts_file_path();
    let Ok(existing) = std::fs::read_to_string(&path) else {
        return;
    };

    let mut clean_lines = Vec::new();
    let mut inside_block = false;
    for line in existing.lines() {
        if line.trim() == HOSTS_BEGIN_MARKER {
            inside_block = true;
            continue;
        }
        if line.trim() == HOSTS_END_MARKER {
            inside_block = false;
            continue;
        }
        if !inside_block {
            clean_lines.push(line.to_string());
        }
    }

    if !blocked_domains.is_empty() {
        clean_lines.push(HOSTS_BEGIN_MARKER.to_string());
        for dom in blocked_domains {
            let d = dom.trim().trim_start_matches("*.").to_ascii_lowercase();
            if d.is_empty() || d.contains(' ') {
                continue;
            }
            clean_lines.push(format!("0.0.0.0 {d}"));
            if !d.starts_with("www.") {
                clean_lines.push(format!("0.0.0.0 www.{d}"));
            }
        }
        clean_lines.push(HOSTS_END_MARKER.to_string());
    }

    let next_content = format!("{}\r\n", clean_lines.join("\r\n"));
    if next_content != existing {
        let _ = std::fs::write(&path, next_content);
    }
}

/// Removes all ShardLock entries from the Windows hosts file.
pub fn clear_hosts_blocks() {
    sync_hosts_blocks(&[]);
}

/// Runs the 1-second monotonic screen-time tracking and enforcement loop.
pub async fn run_enforcement_loop(state: ServiceRuntimeState) {
    let mut clock = MonotonicClock::new();
    let mut fp_cache = FingerprintCache::new();
    let mut lockscreen = LockScreenLauncher::new();
    let mut was_locked = false;
    let mut last_hosts_key = String::new();
    let mut scan_tick: u32 = 0;

    {
        let mut sec = state.security.write().await;
        sec.isolated_desktop_ready = cfg!(windows);
    }

    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        scan_tick = scan_tick.wrapping_add(1);

        let elapsed_secs = clock.tick_elapsed_secs();
        let cfg = match state.db.get_daily_limit_config() {
            Ok(c) => c,
            Err(e) => {
                warn!(error = %e, "Failed to read daily limit config");
                continue;
            }
        };

        let (snapshot, fg_pid) = sample_activity(
            &state.session_flags,
            cfg.idle_threshold_secs,
            cfg.audio_peak_threshold,
            &mut fp_cache,
        );

        {
            let mut active_guard = state.active_window.write().await;
            *active_guard = snapshot.clone();
        }

        // Record active time only when anti-idle & media rules allow counting.
        if snapshot.is_counting && elapsed_secs > 0 {
            if let Err(e) = state.db.add_usage_seconds(elapsed_secs) {
                warn!(error = %e, "Failed to increment daily usage");
            }
            let display_name = snapshot
                .product_name
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| {
                    snapshot
                        .process_name
                        .strip_suffix(".exe")
                        .or_else(|| snapshot.process_name.strip_suffix(".EXE"))
                        .unwrap_or(&snapshot.process_name)
                        .to_string()
                });
            let _ = state.db.record_seen_app_usage(
                &snapshot.executable_path,
                &snapshot.process_name,
                &display_name,
                snapshot.sha256.as_deref(),
                snapshot.original_filename.as_deref(),
                snapshot.product_name.as_deref(),
                elapsed_secs,
            );
        }

        // Enforce application rules on foreground window and running processes.
        if let Ok(rules) = state.db.list_app_rules() {
            if let Some(matched) = match_app_rule(
                &rules,
                &snapshot.executable_path,
                snapshot.sha256.as_deref(),
                snapshot.original_filename.as_deref(),
                snapshot.product_name.as_deref(),
            ) {
                if snapshot.is_counting && elapsed_secs > 0 {
                    let _ = state.db.increment_app_usage(matched.id, elapsed_secs);
                }
                if should_enforce_app(matched) {
                    if let Some(pid) = fg_pid {
                        if pid > 4 && !is_protected_process(&snapshot.process_name) && terminate_pid(pid) {
                            warn!(app = %matched.display_name, pid, "Terminated blocked/over-limit foreground app");
                            let _ = state.db.append_audit_log(
                                "app_enforced",
                                &format!("Terminated {} (PID {})", matched.display_name, pid),
                            );
                        }
                    }
                }
            }

            let active_enforced: Vec<AppRule> =
                rules.into_iter().filter(should_enforce_app).collect();
            if !active_enforced.is_empty() && scan_tick % 2 == 0 {
                let mut terminated_pids = HashSet::new();
                for (pid, exe_name, exe_path) in list_running_processes() {
                    if pid <= 4 || is_protected_process(&exe_name) || terminated_pids.contains(&pid)
                    {
                        continue;
                    }
                    if let Some(rule) =
                        matches_rule_or_filename(&active_enforced, &exe_name, &exe_path, &mut fp_cache)
                    {
                        if terminate_pid(pid) {
                            terminated_pids.insert(pid);
                            warn!(app = %rule.display_name, pid, "Terminated blocked background process");
                        }
                    }
                }
            }
        }

        // Enforce domain rules via hosts sync + active browser title inspection.
        if let Ok(domain_rules) = state.db.list_domain_rules() {
            let blocked_domains: Vec<String> = domain_rules
                .iter()
                .filter(|r| {
                    r.blocked
                        || r.daily_limit_minutes
                            .map(|m| r.used_seconds_today >= u64::from(m) * 60)
                            .unwrap_or(false)
                })
                .map(|r| r.domain.clone())
                .collect();

            let key = blocked_domains.join(",");
            if key != last_hosts_key {
                sync_hosts_blocks(&blocked_domains);
                last_hosts_key = key;
            }

            if let Some(blocked_dom) = check_blocked_browser_domain(&snapshot, &domain_rules) {
                if let Some(pid) = fg_pid {
                    if pid > 4 && terminate_pid(pid) {
                        warn!(domain = %blocked_dom, pid, "Closed browser session accessing blocked website");
                        let _ = state.db.append_audit_log(
                            "domain_enforced",
                            &format!("Blocked access to {blocked_dom} in {}", snapshot.process_name),
                        );
                    }
                }
            }
        }

        // Evaluate daily screen-time limit, bedtime, and manual parent lock.
        let (used_secs, bonus_secs) = state.db.get_today_usage().unwrap_or((0, 0));
        let total_allowed_secs = u64::from(cfg.daily_limit_minutes) * 60 + bonus_secs;
        let limit_reached = total_allowed_secs > 0 && used_secs >= total_allowed_secs;

        let now_local = chrono::Local::now();
        let now_minutes = now_local.hour() * 60 + now_local.minute();
        let bedtime_overridden = state
            .bedtime_override_until
            .read()
            .await
            .map(|until| Instant::now() < until)
            .unwrap_or(false);
        let in_bedtime = !bedtime_overridden
            && is_within_bedtime(
                cfg.bedtime_start.as_deref(),
                cfg.bedtime_end.as_deref(),
                now_minutes,
            );
        let manual = *state.manual_lock.read().await;

        let reason = if manual {
            Some("manual".to_string())
        } else if in_bedtime {
            Some("bedtime".to_string())
        } else if limit_reached {
            Some("limit".to_string())
        } else {
            None
        };
        let should_lock = reason.is_some();

        {
            *state.is_locked.write().await = should_lock;
            *state.lock_reason.write().await = reason.clone();
        }

        if should_lock && !was_locked {
            info!(reason = ?reason, "Screen time lock engaged; showing lock screen");
            lockscreen.engage();
            let _ = state
                .db
                .append_audit_log("pc_locked", "Screen time lock engaged");
        } else if !should_lock && was_locked {
            info!("Screen time lock released");
            lockscreen.release();
            let _ = state
                .db
                .append_audit_log("pc_unlocked", "Screen time unlocked");
        }
        was_locked = should_lock;

        {
            let mut sec = state.security.write().await;
            sec.monotonic_clock_ok = clock.is_monotonic_ok();
        }

        if scan_tick % 30 == 0 {
            state.db.checkpoint();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_within_bedtime;

    #[test]
    fn overnight_bedtime_window_works() {
        assert!(is_within_bedtime(Some("21:30"), Some("07:00"), 21 * 60 + 30));
        assert!(is_within_bedtime(Some("21:30"), Some("07:00"), 23 * 60 + 45));
        assert!(is_within_bedtime(Some("21:30"), Some("07:00"), 2 * 60));
        assert!(!is_within_bedtime(Some("21:30"), Some("07:00"), 7 * 60));
        assert!(!is_within_bedtime(Some("21:30"), Some("07:00"), 15 * 60));
    }

    #[test]
    fn same_day_bedtime_window_works() {
        assert!(is_within_bedtime(Some("13:00"), Some("15:00"), 13 * 60));
        assert!(is_within_bedtime(Some("13:00"), Some("15:00"), 14 * 60 + 59));
        assert!(!is_within_bedtime(Some("13:00"), Some("15:00"), 15 * 60));
        assert!(!is_within_bedtime(Some("13:00"), Some("15:00"), 12 * 60 + 59));
    }

    #[test]
    fn none_or_equal_bedtime_never_locks() {
        assert!(!is_within_bedtime(None, Some("07:00"), 23 * 60));
        assert!(!is_within_bedtime(Some("21:30"), None, 23 * 60));
        assert!(!is_within_bedtime(Some("22:00"), Some("22:00"), 22 * 60));
    }
}
