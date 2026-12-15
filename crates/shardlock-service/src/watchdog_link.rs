use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::RwLock;
use tracing::{info, warn};

use shardlock_core::models::SecurityStatus;

/// Spawns `shardlock-watchdog.exe --service-pid <CURRENT_PID>` and waits on its handle
/// via `WaitForSingleObject`, restarting it within <100ms if terminated.
pub fn spawn_watchdog_monitor(security: Arc<RwLock<SecurityStatus>>, console_mode: bool) {
    #[cfg(windows)]
    std::thread::spawn(move || {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, WaitForSingleObject, INFINITE, PROCESS_SYNCHRONIZE,
        };

        let my_pid = std::process::id();
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let Some(dir) = exe.parent() else {
            return;
        };
        let watchdog_exe = dir.join("shardlock-watchdog.exe");

        loop {
            if !watchdog_exe.exists() {
                if let Ok(mut guard) = security.try_write() {
                    guard.watchdog_running = false;
                }
                std::thread::sleep(Duration::from_secs(5));
                continue;
            }

            let mut cmd = Command::new(&watchdog_exe);
            cmd.arg("--service-pid").arg(my_pid.to_string());
            if console_mode {
                cmd.arg("--console");
            }

            match cmd.spawn() {
                Ok(child) => {
                    let child_pid = child.id();
                    info!(watchdog_pid = child_pid, "Watchdog companion process running");
                    if let Ok(mut guard) = security.try_write() {
                        guard.watchdog_running = true;
                    }

                    unsafe {
                        let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, child_pid);
                        if !handle.is_null() {
                            WaitForSingleObject(handle, INFINITE);
                            CloseHandle(handle);
                        } else {
                            let mut c = child;
                            let _ = c.wait();
                        }
                    }

                    warn!("shardlock-watchdog terminated; respawning within <100ms");
                    if let Ok(mut guard) = security.try_write() {
                        guard.watchdog_running = false;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    warn!(error = %e, "Failed to spawn shardlock-watchdog.exe");
                    std::thread::sleep(Duration::from_secs(2));
                }
            }
        }
    });

    #[cfg(not(windows))]
    let _ = (security, console_mode);
}
