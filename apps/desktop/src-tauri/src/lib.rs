mod ipc_client;
mod updater;

use shardlock_core::ipc::IpcRequest;
use shardlock_core::models::{
    AppRule, DailyLimitConfig, DashboardState, DomainRule, NewAppRule, NewDomainRule,
    PinVerifyResult, RemoteAccessStatus, SeenApp, TimeRequest, UpdateCheckResult, UpdateMode,
};
use shardlock_core::WEB_PORT;
use tauri::{Manager, State};

use crate::ipc_client::{ensure_background_engine, send_ipc, ClientAppState};

#[tauri::command]
async fn bootstrap_client() -> Result<serde_json::Value, String> {
    Ok(ensure_background_engine().await)
}

fn sanitize_dashboard_url(raw: Option<&str>) -> String {
    let default_url = format!("http://127.0.0.1:{WEB_PORT}");
    let Some(candidate) = raw.map(str::trim) else {
        return default_url;
    };
    let suffix = format!(":{WEB_PORT}");
    if let Some(host) = candidate
        .strip_prefix("http://")
        .and_then(|s| s.strip_suffix(&suffix))
    {
        if host == "127.0.0.1"
            || host == "shardlock.local"
            || host.parse::<std::net::Ipv4Addr>().is_ok()
        {
            return candidate.to_string();
        }
    }
    default_url
}

#[tauri::command]
fn open_parent_dashboard(url: Option<String>) -> Result<(), String> {
    let target_url = sanitize_dashboard_url(url.as_deref());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new("cmd")
            .args(["/c", "start", "", &target_url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Failed to open browser: {e}"))?;
    }
    #[cfg(not(windows))]
    {
        let _ = target_url;
    }
    Ok(())
}

#[tauri::command]
async fn get_dashboard(state: State<'_, ClientAppState>) -> Result<DashboardState, String> {
    send_ipc(&state, IpcRequest::GetDashboard).await
}

#[tauri::command]
async fn verify_pin(
    state: State<'_, ClientAppState>,
    pin: String,
) -> Result<PinVerifyResult, String> {
    send_ipc(&state, IpcRequest::VerifyPin { pin }).await
}

#[tauri::command]
async fn change_pin(
    state: State<'_, ClientAppState>,
    current_pin: String,
    new_pin: String,
) -> Result<serde_json::Value, String> {
    send_ipc(
        &state,
        IpcRequest::ChangePin {
            current_pin,
            new_pin,
        },
    )
    .await
}

#[tauri::command]
async fn get_daily_limit_config(
    state: State<'_, ClientAppState>,
) -> Result<DailyLimitConfig, String> {
    send_ipc(&state, IpcRequest::GetDailyLimitConfig).await
}

#[tauri::command]
async fn update_daily_limit(
    state: State<'_, ClientAppState>,
    pin: String,
    config: DailyLimitConfig,
) -> Result<DailyLimitConfig, String> {
    send_ipc(&state, IpcRequest::UpdateDailyLimit { pin, config }).await
}

#[tauri::command]
async fn grant_bonus_minutes(
    state: State<'_, ClientAppState>,
    pin: String,
    minutes: u32,
) -> Result<serde_json::Value, String> {
    send_ipc(&state, IpcRequest::GrantBonusMinutes { pin, minutes }).await
}

#[tauri::command]
async fn lock_now(
    state: State<'_, ClientAppState>,
    pin: String,
) -> Result<serde_json::Value, String> {
    send_ipc(&state, IpcRequest::LockNow { pin }).await
}

#[tauri::command]
async fn list_seen_apps(state: State<'_, ClientAppState>) -> Result<Vec<SeenApp>, String> {
    send_ipc(&state, IpcRequest::ListSeenApps).await
}

#[tauri::command]
async fn list_app_rules(state: State<'_, ClientAppState>) -> Result<Vec<AppRule>, String> {
    send_ipc(&state, IpcRequest::ListAppRules).await
}

#[tauri::command]
async fn upsert_app_rule(
    state: State<'_, ClientAppState>,
    pin: String,
    rule: NewAppRule,
) -> Result<AppRule, String> {
    send_ipc(&state, IpcRequest::UpsertAppRule { pin, rule }).await
}

#[tauri::command]
async fn delete_app_rule(
    state: State<'_, ClientAppState>,
    pin: String,
    id: i64,
) -> Result<serde_json::Value, String> {
    send_ipc(&state, IpcRequest::DeleteAppRule { pin, id }).await
}

#[tauri::command]
async fn list_domain_rules(state: State<'_, ClientAppState>) -> Result<Vec<DomainRule>, String> {
    send_ipc(&state, IpcRequest::ListDomainRules).await
}

#[tauri::command]
async fn upsert_domain_rule(
    state: State<'_, ClientAppState>,
    pin: String,
    rule: NewDomainRule,
) -> Result<DomainRule, String> {
    send_ipc(&state, IpcRequest::UpsertDomainRule { pin, rule }).await
}

#[tauri::command]
async fn delete_domain_rule(
    state: State<'_, ClientAppState>,
    pin: String,
    id: i64,
) -> Result<serde_json::Value, String> {
    send_ipc(&state, IpcRequest::DeleteDomainRule { pin, id }).await
}

#[tauri::command]
async fn list_time_requests(state: State<'_, ClientAppState>) -> Result<Vec<TimeRequest>, String> {
    send_ipc(&state, IpcRequest::ListTimeRequests).await
}

#[tauri::command]
async fn create_time_request(
    state: State<'_, ClientAppState>,
    requested_minutes: u32,
    reason: String,
    target_app: Option<String>,
) -> Result<TimeRequest, String> {
    send_ipc(
        &state,
        IpcRequest::CreateTimeRequest {
            requested_minutes,
            reason,
            target_app,
        },
    )
    .await
}

#[tauri::command]
async fn resolve_time_request(
    state: State<'_, ClientAppState>,
    pin: String,
    id: i64,
    approve: bool,
) -> Result<TimeRequest, String> {
    send_ipc(&state, IpcRequest::ResolveTimeRequest { pin, id, approve }).await
}

#[tauri::command]
async fn unlock_desktop(
    state: State<'_, ClientAppState>,
    pin: String,
) -> Result<serde_json::Value, String> {
    send_ipc(&state, IpcRequest::UnlockDesktop { pin }).await
}

#[tauri::command]
async fn prepare_safe_uninstall(
    state: State<'_, ClientAppState>,
    pin: String,
) -> Result<serde_json::Value, String> {
    send_ipc(&state, IpcRequest::PrepareSafeUninstall { pin }).await
}

#[tauri::command]
async fn check_for_updates() -> Result<UpdateCheckResult, String> {
    updater::check_latest_github_release().await
}

#[tauri::command]
async fn set_update_mode(
    state: State<'_, ClientAppState>,
    pin: String,
    mode: UpdateMode,
) -> Result<serde_json::Value, String> {
    send_ipc(&state, IpcRequest::SetUpdateMode { pin, mode }).await
}

#[tauri::command]
async fn install_update_now(
    state: State<'_, ClientAppState>,
    silent: Option<bool>,
) -> Result<serde_json::Value, String> {
    send_ipc(
        &state,
        IpcRequest::InstallUpdateNow {
            pin: None,
            silent: silent.unwrap_or(false),
        },
    )
    .await
}

#[tauri::command]
async fn get_remote_status(state: State<'_, ClientAppState>) -> Result<RemoteAccessStatus, String> {
    send_ipc(&state, IpcRequest::GetRemoteStatus).await
}

#[tauri::command]
async fn regenerate_pairing_code(
    state: State<'_, ClientAppState>,
    pin: String,
) -> Result<RemoteAccessStatus, String> {
    send_ipc(&state, IpcRequest::RegeneratePairingCode { pin }).await
}

#[tauri::command]
async fn update_remote_settings(
    state: State<'_, ClientAppState>,
    pin: String,
    enabled: bool,
    relay_url: String,
    remote_web_url: String,
) -> Result<RemoteAccessStatus, String> {
    send_ipc(
        &state,
        IpcRequest::UpdateRemoteSettings {
            pin,
            enabled,
            relay_url,
            remote_web_url,
        },
    )
    .await
}

#[tauri::command]
fn is_lockscreen_mode() -> bool {
    std::env::args().any(|a| a == "--lockscreen")
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tracing_subscriber::fmt().init();
    let app_state = ClientAppState::initialize();
    let lockscreen = is_lockscreen_mode();

    tauri::Builder::default()
        .manage(app_state)
        .setup(move |app| {
            if lockscreen {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.set_decorations(false);
                    let _ = win.set_always_on_top(true);
                    let _ = win.set_fullscreen(true);
                }
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            bootstrap_client,
            open_parent_dashboard,
            get_dashboard,
            verify_pin,
            change_pin,
            get_daily_limit_config,
            update_daily_limit,
            grant_bonus_minutes,
            lock_now,
            list_seen_apps,
            list_app_rules,
            upsert_app_rule,
            delete_app_rule,
            list_domain_rules,
            upsert_domain_rule,
            delete_domain_rule,
            list_time_requests,
            create_time_request,
            resolve_time_request,
            unlock_desktop,
            prepare_safe_uninstall,
            check_for_updates,
            set_update_mode,
            install_update_now,
            get_remote_status,
            regenerate_pairing_code,
            update_remote_settings,
            is_lockscreen_mode,
        ])
        .run(tauri::generate_context!())
        .expect("error while running ShardLock application");
}
