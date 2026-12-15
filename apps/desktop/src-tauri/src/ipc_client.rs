use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use serde::de::DeserializeOwned;
use shardlock_core::auth::{hash_pin, PinRateLimiter};
use shardlock_core::config::resolve_db_path;
use shardlock_core::db::Database;
use shardlock_core::ipc::{decode_line, encode_line, IpcRequest, IpcResponse};
use shardlock_core::models::{
    ActiveWindowSnapshot, ActivityReason, DashboardState, SecurityStatus, TimeRequestStatus,
};
use shardlock_core::{APP_VERSION, IPC_PIPE_NAME, UPDATER_DIR, WEB_PORT};
use tokio::sync::Mutex;
use tracing::{info, warn};

#[derive(Clone)]
pub struct ClientAppState {
    pub fallback_db: Arc<Database>,
    pub fallback_limiter: Arc<Mutex<PinRateLimiter>>,
}

impl ClientAppState {
    pub fn initialize() -> Self {
        let fallback_db = match resolve_db_path().and_then(|p| Database::open(&p)) {
            Ok(db) => db,
            Err(e) => {
                warn!(error = %e, "Using in-memory fallback SQLite database");
                Database::open_in_memory().expect("in-memory sqlite")
            }
        };
        Self {
            fallback_db: Arc::new(fallback_db),
            fallback_limiter: Arc::new(Mutex::new(PinRateLimiter::new())),
        }
    }
}

fn find_service_executable() -> Option<PathBuf> {
    let cur = std::env::current_exe().ok()?;
    let dir = cur.parent()?;
    let candidates = [
        dir.join("shardlock-service.exe"),
        dir.join("..").join("shardlock-service.exe"),
        dir.join("..").join("..").join("debug").join("shardlock-service.exe"),
        dir.join("..").join("..").join("release").join("shardlock-service.exe"),
    ];
    candidates.into_iter().find(|p| p.exists())
}

/// Ensures the background tracking & web dashboard process is running in the user's session.
pub async fn ensure_background_engine() -> serde_json::Value {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        if try_named_pipe(&IpcRequest::GetDashboard).await.is_ok() {
            return serde_json::json!({ "connected": true, "spawned": false });
        }

        if let Some(exe) = find_service_executable() {
            info!(path = %exe.display(), "Starting ShardLock background engine");
            let spawn_res = Command::new(&exe)
                .arg("--console")
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();

            if let Err(e) = spawn_res {
                warn!(error = %e, "Failed to launch shardlock-service.exe");
                return serde_json::json!({ "connected": false, "spawned": false });
            }

            for _ in 0..16 {
                tokio::time::sleep(Duration::from_millis(250)).await;
                if try_named_pipe(&IpcRequest::GetDashboard).await.is_ok() {
                    return serde_json::json!({ "connected": true, "spawned": true });
                }
            }
        }
    }

    serde_json::json!({ "connected": false, "spawned": false })
}

pub async fn send_ipc<T: DeserializeOwned>(
    state: &ClientAppState,
    request: IpcRequest,
) -> Result<T, String> {
    #[cfg(windows)]
    match try_named_pipe(&request).await {
        Ok(resp) => return parse_ipc_response(resp),
        Err(pipe_err) => {
            warn!(error = %pipe_err, "Named Pipe unavailable; using local fallback DB");
        }
    }

    let resp = handle_local_fallback(state, request).await;
    parse_ipc_response(resp)
}

fn parse_ipc_response<T: DeserializeOwned>(resp: IpcResponse) -> Result<T, String> {
    match resp {
        IpcResponse::Ok { data } => {
            serde_json::from_value(data).map_err(|e| format!("Invalid IPC payload: {e}"))
        }
        IpcResponse::Error { code, message } => Err(format!("{code}: {message}")),
    }
}

#[cfg(windows)]
async fn try_named_pipe(request: &IpcRequest) -> Result<IpcResponse, String> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::windows::named_pipe::ClientOptions;

    let client = ClientOptions::new()
        .open(IPC_PIPE_NAME)
        .map_err(|e| e.to_string())?;

    let encoded = encode_line(request).map_err(|e| e.to_string())?;
    let (reader, mut writer) = tokio::io::split(client);
    writer
        .write_all(encoded.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    writer.flush().await.map_err(|e| e.to_string())?;

    let mut line = String::new();
    let mut buf_reader = BufReader::new(reader);
    buf_reader
        .read_line(&mut line)
        .await
        .map_err(|e| e.to_string())?;

    decode_line::<IpcResponse>(&line).map_err(|e| e.to_string())
}

async fn verify_fallback_pin(state: &ClientAppState, pin: &str) -> Result<(), IpcResponse> {
    let hash = state
        .fallback_db
        .get_pin_hash()
        .map_err(|e| IpcResponse::err("DB_ERROR", e.to_string()))?;
    let mut limiter = state.fallback_limiter.lock().await;
    let res = limiter
        .verify(pin, &hash)
        .map_err(|e| IpcResponse::err("AUTH_ERROR", e.to_string()))?;
    if res.valid {
        return Ok(());
    }
    if let Some(secs) = res.locked_until_secs {
        return Err(IpcResponse::err(
            "RATE_LIMITED",
            format!("Too many attempts. Try again in {secs}s."),
        ));
    }
    Err(IpcResponse::err(
        "INVALID_PIN",
        format!("Incorrect PIN ({} attempts remaining)", res.remaining_attempts),
    ))
}

async fn handle_local_fallback(state: &ClientAppState, req: IpcRequest) -> IpcResponse {
    match req {
        IpcRequest::GetDashboard => {
            let cfg = state.fallback_db.get_daily_limit_config().unwrap_or_default();
            let (used, bonus) = state.fallback_db.get_today_usage().unwrap_or((0, 0));
            let limit_secs = u64::from(cfg.daily_limit_minutes) * 60;
            let remaining = (limit_secs + bonus).saturating_sub(used);
            let pending = state
                .fallback_db
                .list_time_requests()
                .map(|v| {
                    v.iter()
                        .filter(|r| matches!(r.status, TimeRequestStatus::Pending))
                        .count() as u32
                })
                .unwrap_or(0);

            let is_locked = limit_secs > 0 && used >= limit_secs + bonus;
            let dash = DashboardState {
                used_seconds_today: used,
                daily_limit_seconds: limit_secs,
                bonus_seconds_today: bonus,
                remaining_seconds: remaining,
                is_locked,
                lock_reason: if is_locked {
                    Some("limit".to_string())
                } else {
                    None
                },
                active_window: ActiveWindowSnapshot {
                    process_name: "ShardLock.exe".to_string(),
                    executable_path: String::new(),
                    window_title: "ShardLock".to_string(),
                    sha256: None,
                    original_filename: None,
                    product_name: Some("ShardLock".to_string()),
                    is_counting: false,
                    reason: ActivityReason::SelfApp,
                    audio_peak: 0.0,
                },
                security: SecurityStatus {
                    service_running: false,
                    watchdog_running: false,
                    monotonic_clock_ok: true,
                    ntp_offset_ms: None,
                    ntp_synced: false,
                    wfp_dns_filter_active: false,
                    doh_policies_enforced: false,
                    isolated_desktop_ready: cfg!(windows),
                    ntfs_acl_protected: false,
                    safe_mode_registered: false,
                },
                pending_requests_count: pending,
                local_urls: vec![format!("http://127.0.0.1:{WEB_PORT}")],
                update_mode: state.fallback_db.get_update_mode().unwrap_or_default(),
                update_info: None,
                version: APP_VERSION.to_string(),
            };
            IpcResponse::ok(&dash).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
        }
        IpcRequest::GetDailyLimitConfig => {
            match state.fallback_db.get_daily_limit_config() {
                Ok(cfg) => {
                    IpcResponse::ok(&cfg).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
                }
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
            }
        }
        IpcRequest::ListSeenApps => match state.fallback_db.list_seen_apps() {
            Ok(v) => IpcResponse::ok(&v).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
            Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
        },
        IpcRequest::VerifyPin { pin } => {
            let Ok(hash) = state.fallback_db.get_pin_hash() else {
                return IpcResponse::err("DB_ERROR", "Missing PIN hash");
            };
            let mut limiter = state.fallback_limiter.lock().await;
            match limiter.verify(&pin, &hash) {
                Ok(res) => {
                    IpcResponse::ok(&res).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
                }
                Err(e) => IpcResponse::err("AUTH_ERROR", e.to_string()),
            }
        }
        IpcRequest::ChangePin {
            current_pin,
            new_pin,
        } => {
            if let Err(err) = verify_fallback_pin(state, &current_pin).await {
                return err;
            }
            match hash_pin(&new_pin).and_then(|h| state.fallback_db.set_pin_hash(&h)) {
                Ok(()) => IpcResponse::ok(&serde_json::json!({ "changed": true }))
                    .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
                Err(e) => IpcResponse::err("INVALID_NEW_PIN", e.to_string()),
            }
        }
        IpcRequest::UpdateDailyLimit { pin, config } => {
            if let Err(err) = verify_fallback_pin(state, &pin).await {
                return err;
            }
            match state.fallback_db.save_daily_limit_config(&config) {
                Ok(()) => IpcResponse::ok(&config)
                    .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
            }
        }
        IpcRequest::GrantBonusMinutes { pin, minutes } => {
            if let Err(err) = verify_fallback_pin(state, &pin).await {
                return err;
            }
            match state.fallback_db.grant_bonus_minutes(minutes) {
                Ok((used, bonus)) => IpcResponse::ok(&serde_json::json!({
                    "usedSecondsToday": used,
                    "bonusSecondsToday": bonus
                }))
                .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
            }
        }
        IpcRequest::LockNow { pin } => {
            if let Err(err) = verify_fallback_pin(state, &pin).await {
                return err;
            }
            IpcResponse::ok(&serde_json::json!({ "locked": true }))
                .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
        }
        IpcRequest::ListAppRules => match state.fallback_db.list_app_rules() {
            Ok(v) => IpcResponse::ok(&v).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
            Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
        },
        IpcRequest::UpsertAppRule { pin, rule } => {
            if let Err(err) = verify_fallback_pin(state, &pin).await {
                return err;
            }
            match state.fallback_db.upsert_app_rule(&rule) {
                Ok(v) => IpcResponse::ok(&v).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
            }
        }
        IpcRequest::DeleteAppRule { pin, id } => {
            if let Err(err) = verify_fallback_pin(state, &pin).await {
                return err;
            }
            match state.fallback_db.delete_app_rule(id) {
                Ok(()) => IpcResponse::ok(&serde_json::json!({ "deleted": id }))
                    .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
            }
        }
        IpcRequest::ListDomainRules => match state.fallback_db.list_domain_rules() {
            Ok(v) => IpcResponse::ok(&v).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
            Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
        },
        IpcRequest::UpsertDomainRule { pin, rule } => {
            if let Err(err) = verify_fallback_pin(state, &pin).await {
                return err;
            }
            match state.fallback_db.upsert_domain_rule(&rule) {
                Ok(v) => IpcResponse::ok(&v).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
            }
        }
        IpcRequest::DeleteDomainRule { pin, id } => {
            if let Err(err) = verify_fallback_pin(state, &pin).await {
                return err;
            }
            match state.fallback_db.delete_domain_rule(id) {
                Ok(()) => IpcResponse::ok(&serde_json::json!({ "deleted": id }))
                    .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
            }
        }
        IpcRequest::ListTimeRequests => match state.fallback_db.list_time_requests() {
            Ok(v) => IpcResponse::ok(&v).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
            Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
        },
        IpcRequest::CreateTimeRequest {
            requested_minutes,
            reason,
            target_app,
        } => match state
            .fallback_db
            .create_time_request(requested_minutes, &reason, target_app.as_deref())
        {
            Ok(v) => IpcResponse::ok(&v).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
            Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
        },
        IpcRequest::ResolveTimeRequest { pin, id, approve } => {
            if let Err(err) = verify_fallback_pin(state, &pin).await {
                return err;
            }
            match state.fallback_db.resolve_time_request(id, approve) {
                Ok(v) => IpcResponse::ok(&v).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
            }
        }
        IpcRequest::UnlockDesktop { pin } => {
            if let Err(err) = verify_fallback_pin(state, &pin).await {
                return err;
            }
            let _ = state.fallback_db.grant_bonus_minutes(15);
            IpcResponse::ok(&serde_json::json!({ "unlocked": true }))
                .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
        }
        IpcRequest::PrepareSafeUninstall { pin } => {
            if let Err(err) = verify_fallback_pin(state, &pin).await {
                return err;
            }
            IpcResponse::ok(&serde_json::json!({ "authorized": true }))
                .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
        }
        IpcRequest::SetUpdateMode { pin, mode } => {
            if let Err(err) = verify_fallback_pin(state, &pin).await {
                return err;
            }
            match state.fallback_db.set_update_mode(mode) {
                Ok(()) => IpcResponse::ok(&serde_json::json!({ "updateMode": mode }))
                    .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
            }
        }
        IpcRequest::CheckUpdatesNow => match crate::updater::check_latest_github_release().await {
            Ok(info) => {
                IpcResponse::ok(&info).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
            }
            Err(e) => IpcResponse::err("UPDATE_CHECK_FAILED", e),
        },
        IpcRequest::InstallUpdateNow { pin, silent } => {
            if let Some(p) = pin.as_deref() {
                if let Err(err) = verify_fallback_pin(state, p).await {
                    return err;
                }
            }
            match launch_updater_fallback(silent) {
                Ok(()) => IpcResponse::ok(&serde_json::json!({ "started": true }))
                    .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
                Err(e) => IpcResponse::err("UPDATER_ERROR", e),
            }
        }
        IpcRequest::GetRemoteStatus => {
            use shardlock_core::config::{load_encrypted_config, resolve_config_path};
            use shardlock_core::models::RemoteAccessStatus;
            use shardlock_core::remote_crypto::build_remote_qr_url;
            let cfg = resolve_config_path()
                .and_then(|p| load_encrypted_config(&p))
                .unwrap_or_default();
            let qr_url = build_remote_qr_url(&cfg.remote_web_url, &cfg.pairing_code, &cfg.relay_url);
            let status = RemoteAccessStatus {
                enabled: cfg.remote_enabled,
                connected: false,
                connected_clients: 0,
                pairing_code: cfg.pairing_code,
                qr_url,
                relay_url: cfg.relay_url,
                remote_web_url: cfg.remote_web_url,
                key_ready: cfg.remote_key_hex.is_some(),
                last_error: Some("Background service is still starting.".to_string()),
            };
            IpcResponse::ok(&status).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
        }
        IpcRequest::RegeneratePairingCode { pin } => {
            if let Err(err) = verify_fallback_pin(state, &pin).await {
                return err;
            }
            use shardlock_core::config::{load_encrypted_config, resolve_config_path, save_encrypted_config};
            use shardlock_core::models::RemoteAccessStatus;
            use shardlock_core::remote_crypto::{
                build_remote_qr_url, derive_remote_key, generate_pairing_code,
            };
            match resolve_config_path() {
                Ok(path) => {
                    let mut cfg = load_encrypted_config(&path).unwrap_or_default();
                    cfg.pairing_code = generate_pairing_code();
                    cfg.remote_key_hex = Some(hex::encode(derive_remote_key(&cfg.pairing_code, &pin)));
                    let _ = save_encrypted_config(&path, &cfg);
                    let qr_url = build_remote_qr_url(&cfg.remote_web_url, &cfg.pairing_code, &cfg.relay_url);
                    let status = RemoteAccessStatus {
                        enabled: cfg.remote_enabled,
                        connected: false,
                        connected_clients: 0,
                        pairing_code: cfg.pairing_code,
                        qr_url,
                        relay_url: cfg.relay_url,
                        remote_web_url: cfg.remote_web_url,
                        key_ready: true,
                        last_error: None,
                    };
                    IpcResponse::ok(&status)
                        .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
                }
                Err(e) => IpcResponse::err("CONFIG_ERROR", e.to_string()),
            }
        }
        IpcRequest::UpdateRemoteSettings {
            pin,
            enabled,
            relay_url,
            remote_web_url,
        } => {
            if let Err(err) = verify_fallback_pin(state, &pin).await {
                return err;
            }
            use shardlock_core::config::{load_encrypted_config, resolve_config_path, save_encrypted_config};
            use shardlock_core::models::RemoteAccessStatus;
            use shardlock_core::remote_crypto::{build_remote_qr_url, derive_remote_key};
            match resolve_config_path() {
                Ok(path) => {
                    let mut cfg = load_encrypted_config(&path).unwrap_or_default();
                    cfg.remote_enabled = enabled;
                    cfg.relay_url = relay_url.trim().trim_end_matches('/').to_string();
                    cfg.remote_web_url = remote_web_url.trim().to_string();
                    if cfg.remote_key_hex.is_none() {
                        cfg.remote_key_hex =
                            Some(hex::encode(derive_remote_key(&cfg.pairing_code, &pin)));
                    }
                    let _ = save_encrypted_config(&path, &cfg);
                    let qr_url = build_remote_qr_url(&cfg.remote_web_url, &cfg.pairing_code, &cfg.relay_url);
                    let status = RemoteAccessStatus {
                        enabled: cfg.remote_enabled,
                        connected: false,
                        connected_clients: 0,
                        pairing_code: cfg.pairing_code,
                        qr_url,
                        relay_url: cfg.relay_url,
                        remote_web_url: cfg.remote_web_url,
                        key_ready: true,
                        last_error: None,
                    };
                    IpcResponse::ok(&status)
                        .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
                }
                Err(e) => IpcResponse::err("CONFIG_ERROR", e.to_string()),
            }
        }
    }
}

fn launch_updater_fallback(silent: bool) -> Result<(), String> {
    let mut candidates = vec![Path::new(UPDATER_DIR).join("shardlock-updater.exe")];
    if let Ok(cur) = std::env::current_exe() {
        if let Some(dir) = cur.parent() {
            candidates.push(dir.join("shardlock-updater.exe"));
            candidates.push(dir.join("..").join("debug").join("shardlock-updater.exe"));
            candidates.push(dir.join("..").join("release").join("shardlock-updater.exe"));
        }
    }
    let Some(exe) = candidates.into_iter().find(|p| p.exists()) else {
        return Err("shardlock-updater.exe was not found.".to_string());
    };
    let mut cmd = Command::new(&exe);
    cmd.arg(if silent { "--silent" } else { "--update" });
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.spawn()
        .map_err(|e| format!("Failed to start updater: {e}"))?;
    Ok(())
}
