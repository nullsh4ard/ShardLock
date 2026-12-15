mod activity;
mod discovery;
mod dns_guard;
mod enforcement;
mod fingerprint;
mod ipc_server;
mod remote_relay;
mod update_manager;
mod web_server;

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::RwLock;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use shardlock_core::auth::PinRateLimiter;
use shardlock_core::config::{
    load_encrypted_config, resolve_config_path, resolve_data_dir, resolve_db_path,
    resolve_user_fallback_dir,
};
use shardlock_core::db::Database;
use shardlock_core::models::{ActiveWindowSnapshot, SecurityStatus};
use shardlock_core::time_integrity::query_sntp_offset;
use shardlock_core::INSTALL_DIR;

use crate::activity::SessionStateFlags;
use crate::dns_guard::{enforce_doh_disable_policies, run_local_dns_proxy, WfpDnsGuard};
use crate::enforcement::{clear_hosts_blocks, run_enforcement_loop, ServiceRuntimeState};
use crate::ipc_server::{run_dashboard_url_monitor, run_ipc_server};
use crate::update_manager::run_update_monitor;
use crate::web_server::run_web_server;

const SERVICE_NAME: &str = "ShardLockService";

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();

    if args.iter().any(|a| a == "--cleanup") {
        cleanup_runtime_and_legacy_service();
        return Ok(());
    }

    if args.iter().any(|a| a == "--install") {
        info!("Install flag acknowledged; background engine runs cleanly in the active user session");
        cleanup_legacy_locks_only();
        return Ok(());
    }

    if args.iter().any(|a| a == "--uninstall" || a == "--uninstall-authorized") {
        cleanup_runtime_and_legacy_service();
        return Ok(());
    }

    if args.iter().any(|a| a == "--console") {
        info!("Starting ShardLock background engine in user session");
        return run_async_runtime(true, Arc::new(SessionStateFlags::default()));
    }

    #[cfg(windows)]
    {
        if args.iter().any(|a| a == "--service") {
            return win_service::start_scm_dispatcher();
        }
        run_async_runtime(true, Arc::new(SessionStateFlags::default()))
    }

    #[cfg(not(windows))]
    {
        run_async_runtime(true, Arc::new(SessionStateFlags::default()))
    }
}

fn run_async_runtime(
    console_mode: bool,
    session_flags: Arc<SessionStateFlags>,
) -> anyhow::Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    rt.block_on(async move {
        let db_path = resolve_db_path()?;
        let db = match Database::open(&db_path) {
            Ok(db) => db,
            Err(e) => {
                warn!(
                    error = %e,
                    path = %db_path.display(),
                    "Primary database not writable; falling back to user AppData"
                );
                let fallback_dir = resolve_user_fallback_dir();
                std::fs::create_dir_all(&fallback_dir)?;
                Database::open(&fallback_dir.join("shardlock.db"))?
            }
        };
        let cfg_path = resolve_config_path()?;
        let enc_cfg = load_encrypted_config(&cfg_path).unwrap_or_default();

        let wfp_guard = WfpDnsGuard::activate();
        let doh_enforced = enforce_doh_disable_policies();

        let security = Arc::new(RwLock::new(SecurityStatus {
            service_running: true,
            watchdog_running: false,
            monotonic_clock_ok: true,
            ntp_offset_ms: enc_cfg.last_ntp_offset_ms,
            ntp_synced: false,
            wfp_dns_filter_active: wfp_guard.is_active(),
            doh_policies_enforced: doh_enforced,
            isolated_desktop_ready: cfg!(windows),
            ntfs_acl_protected: false,
            safe_mode_registered: false,
        }));

        let state = ServiceRuntimeState {
            db: db.clone(),
            active_window: Arc::new(RwLock::new(ActiveWindowSnapshot::default())),
            security: Arc::clone(&security),
            is_locked: Arc::new(RwLock::new(false)),
            lock_reason: Arc::new(RwLock::new(None)),
            manual_lock: Arc::new(RwLock::new(false)),
            bedtime_override_until: Arc::new(RwLock::new(None)),
            latest_update: Arc::new(RwLock::new(None)),
            active_dashboard_url: Arc::new(RwLock::new(format!(
                "http://127.0.0.1:{}",
                shardlock_core::WEB_PORT
            ))),
            device_identity: discovery::local_device_identity(),
            peers: Arc::new(RwLock::new(std::collections::HashMap::new())),
            remote: Arc::new(remote_relay::RemoteRuntimeState::new(
                enc_cfg.clone(),
                cfg_path,
            )),
            pin_limiter: Arc::new(tokio::sync::Mutex::new(PinRateLimiter::new())),
            session_flags,
        };

        // Background SNTP synchronization task (pool.ntp.org:123).
        let sec_ntp = Arc::clone(&security);
        tokio::spawn(async move {
            loop {
                match tokio::task::spawn_blocking(|| query_sntp_offset("pool.ntp.org:123")).await {
                    Ok(Ok(offset_ms)) => {
                        let mut guard = sec_ntp.write().await;
                        guard.ntp_offset_ms = Some(offset_ms);
                        guard.ntp_synced = true;
                        info!(offset_ms, "SNTP clock verification succeeded");
                    }
                    Ok(Err(e)) => {
                        warn!(error = %e, "SNTP verification unavailable");
                    }
                    Err(_) => {}
                }
                tokio::time::sleep(Duration::from_secs(900)).await;
            }
        });

        let enforcement_task = tokio::spawn(run_enforcement_loop(state.clone()));
        let _ipc_task = tokio::spawn(run_ipc_server(state.clone()));
        let _web_task = tokio::spawn(run_web_server(state.clone()));
        let _url_monitor_task = tokio::spawn(run_dashboard_url_monitor(state.clone()));
        let _discovery_task = tokio::spawn(discovery::run_lan_discovery(state.clone()));
        let _remote_task = tokio::spawn(remote_relay::run_remote_relay_client(state.clone()));
        let _dns_task = tokio::spawn(run_local_dns_proxy(db.clone(), enc_cfg.dns_upstream));
        let _update_task = tokio::spawn(run_update_monitor(state.clone()));

        if console_mode {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    info!("Shutdown signal received; stopping ShardLock background engine");
                }
                res = enforcement_task => {
                    warn!(result = ?res, "Enforcement loop exited unexpectedly");
                }
            }
        } else {
            let _ = tokio::join!(enforcement_task, _ipc_task, _web_task, _dns_task);
        }

        db.checkpoint();
        drop(wfp_guard);
        Ok(())
    })
}

/// Removes any legacy SafeBoot registry keys or restrictive NTFS ACLs without blocking uninstall.
fn cleanup_legacy_locks_only() {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use std::process::Command;
        use windows_sys::Win32::System::Registry::{RegDeleteKeyW, HKEY_LOCAL_MACHINE};

        for mode in ["Minimal", "Network"] {
            let key_path = format!(r"SYSTEM\CurrentControlSet\Control\SafeBoot\{mode}\{SERVICE_NAME}");
            let wide_key: Vec<u16> = OsStr::new(&key_path)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            unsafe {
                let _ = RegDeleteKeyW(HKEY_LOCAL_MACHINE, wide_key.as_ptr());
            }
        }

        let data_dir = resolve_data_dir();
        if data_dir.exists() {
            let _ = Command::new("icacls")
                .arg(&data_dir)
                .args(["/inheritance:e", "/grant:r", "Administrators:(OI)(CI)F"])
                .status();
        }
        let install_dir = std::path::Path::new(INSTALL_DIR);
        if install_dir.exists() {
            let _ = Command::new("icacls")
                .arg(install_dir)
                .args(["/inheritance:e", "/grant:r", "Administrators:(OI)(CI)F"])
                .status();
        }
    }
}

/// Cleans up any legacy Windows service registration, hosts blocks, SafeBoot keys, and ACLs.
fn cleanup_runtime_and_legacy_service() {
    clear_hosts_blocks();
    cleanup_legacy_locks_only();

    #[cfg(windows)]
    {
        use windows_service::service::ServiceAccess;
        use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

        if let Ok(manager) =
            ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        {
            if let Ok(service) = manager.open_service(
                SERVICE_NAME,
                ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
            ) {
                let _ = service.stop();
                let _ = service.delete();
            }
        }
    }

    info!("ShardLock cleanup completed");
}

#[cfg(windows)]
mod win_service {
    use super::*;
    use std::ffi::OsString;
    use windows_service::service::{
        PowerEventParam, ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState,
        ServiceStatus, ServiceType, SessionChangeReason,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    define_windows_service!(ffi_service_main, my_service_main);

    pub fn start_scm_dispatcher() -> anyhow::Result<()> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)?;
        Ok(())
    }

    fn my_service_main(_arguments: Vec<OsString>) {
        if let Err(e) = run_service() {
            error!(error = %e, "Windows service exited with error");
        }
    }

    fn run_service() -> anyhow::Result<()> {
        let session_flags = Arc::new(SessionStateFlags::default());
        let flags_handler = Arc::clone(&session_flags);

        let status_handle = service_control_handler::register(
            SERVICE_NAME,
            move |control_event| match control_event {
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::SessionChange(param) => {
                    match param.reason {
                        SessionChangeReason::SessionLock => flags_handler.set_locked(true),
                        SessionChangeReason::SessionUnlock => flags_handler.set_locked(false),
                        _ => {}
                    }
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::PowerEvent(param) => {
                    match param {
                        PowerEventParam::Suspend => flags_handler.set_suspended(true),
                        PowerEventParam::ResumeAutomatic | PowerEventParam::ResumeSuspend => {
                            flags_handler.set_suspended(false)
                        }
                        _ => {}
                    }
                    ServiceControlHandlerResult::NoError
                }
                _ => ServiceControlHandlerResult::NotImplemented,
            },
        )?;

        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP
                | ServiceControlAccept::SHUTDOWN
                | ServiceControlAccept::SESSION_CHANGE
                | ServiceControlAccept::POWER_EVENT,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        })?;

        let result = run_async_runtime(false, session_flags);

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        result
    }
}
