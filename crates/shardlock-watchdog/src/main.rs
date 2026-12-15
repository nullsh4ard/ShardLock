use std::env;
use std::process::Command;
use std::thread;
use std::time::Duration;

use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

fn parse_service_pid(args: &[String]) -> Option<u32> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--service-pid" {
            if let Some(pid_str) = iter.next() {
                if let Ok(pid) = pid_str.parse::<u32>() {
                    return Some(pid);
                }
            }
        }
    }
    None
}

fn parse_console_mode(args: &[String]) -> bool {
    args.iter().any(|a| a == "--console")
}

#[cfg(windows)]
mod win {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, StartServiceW, SC_MANAGER_CONNECT,
        SERVICE_START,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, INFINITE, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE,
    };

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsString::from(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub fn find_service_pid_by_name(target_exe: &str) -> Option<u32> {
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

            let mut found = None;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let end = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let exe_name = OsString::from_wide(&entry.szExeFile[..end])
                        .to_string_lossy()
                        .to_string();
                    if exe_name.eq_ignore_ascii_case(target_exe) {
                        found = Some(entry.th32ProcessID);
                        break;
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
            found
        }
    }

    pub fn wait_for_pid_exit(pid: u32) -> bool {
        unsafe {
            let handle: HANDLE = OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            );
            if handle.is_null() {
                return false;
            }
            WaitForSingleObject(handle, INFINITE);
            CloseHandle(handle);
            true
        }
    }

    pub fn start_scm_service(service_name: &str) -> bool {
        unsafe {
            let scm = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return false;
            }
            let wide_name = to_wide_null(service_name);
            let svc = OpenServiceW(scm, wide_name.as_ptr(), SERVICE_START);
            if svc.is_null() {
                CloseServiceHandle(scm);
                return false;
            }
            let ok = StartServiceW(svc, 0, ptr::null()) != 0;
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            ok
        }
    }
}

fn spawn_console_fallback() -> Option<u32> {
    let exe_dir = env::current_exe().ok()?.parent()?.to_path_buf();
    let svc_exe = exe_dir.join("shardlock-service.exe");
    if !svc_exe.exists() {
        return None;
    }
    match Command::new(&svc_exe).arg("--console").spawn() {
        Ok(child) => {
            info!(pid = child.id(), "Spawned shardlock-service.exe in console fallback mode");
            Some(child.id())
        }
        Err(e) => {
            error!(error = %e, "Failed to spawn shardlock-service.exe fallback");
            None
        }
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = env::args().collect();
    let mut watched_pid = parse_service_pid(&args);
    let console_mode = parse_console_mode(&args);

    info!(
        pid = ?watched_pid,
        console_mode,
        "ShardLock watchdog initialized"
    );

    #[cfg(windows)]
    loop {
        if watched_pid.is_none() {
            watched_pid = win::find_service_pid_by_name("shardlock-service.exe");
        }

        if let Some(pid) = watched_pid {
            info!(pid, "Monitoring shardlock-service process via WaitForSingleObject");
            let waited = win::wait_for_pid_exit(pid);
            if waited {
                warn!(pid, "shardlock-service terminated; triggering immediate recovery (<100ms)");
            } else {
                warn!(pid, "Could not attach to shardlock-service PID; attempting recovery");
            }

            if !console_mode && win::start_scm_service("ShardLockService") {
                info!("Restarted ShardLockService via Windows SCM");
                thread::sleep(Duration::from_millis(50));
                watched_pid = win::find_service_pid_by_name("shardlock-service.exe");
            } else if let Some(new_pid) = spawn_console_fallback() {
                watched_pid = Some(new_pid);
            } else {
                watched_pid = None;
                thread::sleep(Duration::from_millis(80));
            }
        } else {
            if !console_mode && win::start_scm_service("ShardLockService") {
                info!("Started ShardLockService via Windows SCM");
                thread::sleep(Duration::from_millis(50));
                watched_pid = win::find_service_pid_by_name("shardlock-service.exe");
            } else {
                thread::sleep(Duration::from_millis(250));
            }
        }
    }

    #[cfg(not(windows))]
    {
        warn!("shardlock-watchdog is designed for Windows");
        let _ = (watched_pid, console_mode);
    }
}
