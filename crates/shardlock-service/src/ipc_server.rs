use std::net::{IpAddr, UdpSocket};
use std::time::Duration;

use shardlock_core::auth::hash_pin;
use shardlock_core::ipc::{decode_line, encode_line, IpcRequest, IpcResponse};
use shardlock_core::models::DashboardState;
use shardlock_core::{APP_VERSION, IPC_PIPE_NAME, WEB_PORT};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tracing::{info, warn};

use crate::enforcement::ServiceRuntimeState;
use crate::update_manager::{fetch_latest_release, launch_updater};

pub fn is_usable_lan_ipv4(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_unspecified() && !v4.is_link_local(),
        IpAddr::V6(_) => false,
    }
}

fn detect_local_ipv4() -> Option<String> {
    for target in ["1.1.1.1:80", "8.8.8.8:80"] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(target).is_ok() {
                if let Ok(addr) = sock.local_addr() {
                    let ip = addr.ip();
                    if is_usable_lan_ipv4(ip) {
                        return Some(ip.to_string());
                    }
                }
            }
        }
    }
    None
}

async fn has_internet_access() -> bool {
    for target in ["1.1.1.1:443", "8.8.8.8:53"] {
        if matches!(
            tokio::time::timeout(
                Duration::from_millis(1200),
                tokio::net::TcpStream::connect(target),
            )
            .await,
            Ok(Ok(_))
        ) {
            return true;
        }
    }
    false
}

async fn probe_dashboard_url(client: &reqwest::Client, base_url: &str) -> bool {
    let url = format!("{base_url}/api/health");
    let Ok(Ok(resp)) = tokio::time::timeout(Duration::from_millis(1200), client.get(&url).send()).await else {
        return false;
    };
    if !resp.status().is_success() {
        return false;
    }
    let Ok(body) = resp.text().await else {
        return false;
    };
    body.contains("\"service\":\"shardlock\"")
}

pub fn select_dashboard_url(
    has_internet: bool,
    mdns_ok: bool,
    lan_ip: Option<&str>,
    lan_ok: bool,
    port: u16,
) -> String {
    if !has_internet {
        return format!("http://127.0.0.1:{port}");
    }
    if mdns_ok {
        return format!("http://shardlock.local:{port}");
    }
    if lan_ok {
        if let Some(ip) = lan_ip {
            return format!("http://{ip}:{port}");
        }
    }
    format!("http://127.0.0.1:{port}")
}

pub async fn resolve_active_dashboard_url() -> String {
    let lan_ip = detect_local_ipv4();
    let online = has_internet_access().await;
    if !online || lan_ip.is_none() {
        return select_dashboard_url(false, false, None, false, WEB_PORT);
    }

    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(1200))
        .build()
    else {
        return select_dashboard_url(false, false, None, false, WEB_PORT);
    };

    let mdns_url = format!("http://shardlock.local:{WEB_PORT}");
    if probe_dashboard_url(&client, &mdns_url).await {
        return mdns_url;
    }

    let lan_ok = if let Some(ref ip) = lan_ip {
        let lan_url = format!("http://{ip}:{WEB_PORT}");
        probe_dashboard_url(&client, &lan_url).await
    } else {
        false
    };

    select_dashboard_url(true, false, lan_ip.as_deref(), lan_ok, WEB_PORT)
}

pub async fn run_dashboard_url_monitor(state: ServiceRuntimeState) {
    tokio::time::sleep(Duration::from_millis(500)).await;
    loop {
        let resolved = resolve_active_dashboard_url().await;
        {
            let mut guard = state.active_dashboard_url.write().await;
            if *guard != resolved {
                info!(url = %resolved, "Updated active Parent Web Dashboard URL");
                *guard = resolved;
            }
        }
        tokio::time::sleep(Duration::from_secs(15)).await;
    }
}

pub async fn build_dashboard_state(state: &ServiceRuntimeState) -> DashboardState {
    let cfg = state.db.get_daily_limit_config().unwrap_or_default();
    let (used_secs, bonus_secs) = state.db.get_today_usage().unwrap_or((0, 0));
    let daily_limit_seconds = u64::from(cfg.daily_limit_minutes) * 60;
    let total_allowed = daily_limit_seconds + bonus_secs;
    let remaining_seconds = total_allowed.saturating_sub(used_secs);
    let is_locked = *state.is_locked.read().await;
    let lock_reason = state.lock_reason.read().await.clone();
    let active_window = state.active_window.read().await.clone();
    let security = state.security.read().await.clone();
    let pending_requests_count = state
        .db
        .list_time_requests()
        .map(|reqs| {
            reqs.iter()
                .filter(|r| matches!(r.status, shardlock_core::models::TimeRequestStatus::Pending))
                .count() as u32
        })
        .unwrap_or(0);

    let active_url = state.active_dashboard_url.read().await.clone();
    let local_urls = vec![active_url];

    let update_mode = state.db.get_update_mode().unwrap_or_default();
    let update_info = state.latest_update.read().await.clone();

    DashboardState {
        used_seconds_today: used_secs,
        daily_limit_seconds,
        bonus_seconds_today: bonus_secs,
        remaining_seconds,
        is_locked,
        lock_reason,
        active_window,
        security,
        pending_requests_count,
        local_urls,
        update_mode,
        update_info,
        version: APP_VERSION.to_string(),
    }
}

pub async fn verify_parent_pin(
    state: &ServiceRuntimeState,
    pin: &str,
) -> Result<shardlock_core::models::PinVerifyResult, IpcResponse> {
    let hash = state
        .db
        .get_pin_hash()
        .map_err(|e| IpcResponse::err("DB_ERROR", e.to_string()))?;
    let mut limiter = state.pin_limiter.lock().await;
    limiter
        .verify(pin, &hash)
        .map_err(|e| IpcResponse::err("AUTH_ERROR", e.to_string()))
}

async fn require_valid_pin(state: &ServiceRuntimeState, pin: &str) -> Result<(), IpcResponse> {
    let res = verify_parent_pin(state, pin).await?;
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

pub async fn handle_ipc_request(state: &ServiceRuntimeState, req: IpcRequest) -> IpcResponse {
    match req {
        IpcRequest::GetDashboard => {
            let dash = build_dashboard_state(state).await;
            IpcResponse::ok(&dash).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
        }
        IpcRequest::GetDailyLimitConfig => match state.db.get_daily_limit_config() {
            Ok(cfg) => {
                IpcResponse::ok(&cfg).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
            }
            Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
        },
        IpcRequest::ListSeenApps => match state.db.list_seen_apps() {
            Ok(apps) => {
                IpcResponse::ok(&apps).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
            }
            Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
        },
        IpcRequest::VerifyPin { pin } => match verify_parent_pin(state, &pin).await {
            Ok(res) => {
                if res.valid {
                    crate::remote_relay::sync_remote_key_with_pin(state, &pin, false).await;
                }
                IpcResponse::ok(&res).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
            }
            Err(err_resp) => err_resp,
        },
        IpcRequest::ChangePin {
            current_pin,
            new_pin,
        } => {
            if let Err(err_resp) = require_valid_pin(state, &current_pin).await {
                return err_resp;
            }
            let new_hash = match hash_pin(&new_pin) {
                Ok(h) => h,
                Err(e) => return IpcResponse::err("INVALID_NEW_PIN", e.to_string()),
            };
            match state.db.set_pin_hash(&new_hash) {
                Ok(()) => {
                    crate::remote_relay::sync_remote_key_with_pin(state, &new_pin, true).await;
                    let _ = state.db.append_audit_log("pin_changed", "Parent PIN updated");
                    IpcResponse::ok(&serde_json::json!({ "changed": true }))
                        .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
                }
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
            }
        }
        IpcRequest::UpdateDailyLimit { pin, config } => {
            if let Err(err_resp) = require_valid_pin(state, &pin).await {
                return err_resp;
            }
            match state.db.save_daily_limit_config(&config) {
                Ok(()) => {
                    let _ = state.db.append_audit_log(
                        "limit_updated",
                        &format!("Daily limit set to {}m", config.daily_limit_minutes),
                    );
                    IpcResponse::ok(&config)
                        .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
                }
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
            }
        }
        IpcRequest::GrantBonusMinutes { pin, minutes } => {
            if let Err(err_resp) = require_valid_pin(state, &pin).await {
                return err_resp;
            }
            match state.db.grant_bonus_minutes(minutes) {
                Ok((used, bonus)) => {
                    *state.manual_lock.write().await = false;
                    *state.is_locked.write().await = false;
                    *state.lock_reason.write().await = None;
                    let _ = state
                        .db
                        .append_audit_log("bonus_granted", &format!("Granted +{minutes}m"));
                    IpcResponse::ok(&serde_json::json!({
                        "usedSecondsToday": used,
                        "bonusSecondsToday": bonus
                    }))
                    .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
                }
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
            }
        }
        IpcRequest::LockNow { pin } => {
            if let Err(err_resp) = require_valid_pin(state, &pin).await {
                return err_resp;
            }
            *state.manual_lock.write().await = true;
            *state.is_locked.write().await = true;
            *state.lock_reason.write().await = Some("manual".to_string());
            let _ = state
                .db
                .append_audit_log("manual_lock", "Device locked by parent");
            IpcResponse::ok(&serde_json::json!({ "locked": true }))
                .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
        }
        IpcRequest::ListAppRules => match state.db.list_app_rules() {
            Ok(rules) => {
                IpcResponse::ok(&rules).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
            }
            Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
        },
        IpcRequest::UpsertAppRule { pin, rule } => {
            if let Err(err_resp) = require_valid_pin(state, &pin).await {
                return err_resp;
            }
            match state.db.upsert_app_rule(&rule) {
                Ok(saved) => IpcResponse::ok(&saved)
                    .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
            }
        }
        IpcRequest::DeleteAppRule { pin, id } => {
            if let Err(err_resp) = require_valid_pin(state, &pin).await {
                return err_resp;
            }
            match state.db.delete_app_rule(id) {
                Ok(()) => IpcResponse::ok(&serde_json::json!({ "deleted": id }))
                    .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
            }
        }
        IpcRequest::ListDomainRules => match state.db.list_domain_rules() {
            Ok(rules) => {
                IpcResponse::ok(&rules).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
            }
            Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
        },
        IpcRequest::UpsertDomainRule { pin, rule } => {
            if let Err(err_resp) = require_valid_pin(state, &pin).await {
                return err_resp;
            }
            match state.db.upsert_domain_rule(&rule) {
                Ok(saved) => IpcResponse::ok(&saved)
                    .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
            }
        }
        IpcRequest::DeleteDomainRule { pin, id } => {
            if let Err(err_resp) = require_valid_pin(state, &pin).await {
                return err_resp;
            }
            match state.db.delete_domain_rule(id) {
                Ok(()) => IpcResponse::ok(&serde_json::json!({ "deleted": id }))
                    .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
            }
        }
        IpcRequest::ListTimeRequests => match state.db.list_time_requests() {
            Ok(reqs) => {
                IpcResponse::ok(&reqs).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
            }
            Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
        },
        IpcRequest::CreateTimeRequest {
            requested_minutes,
            reason,
            target_app,
        } => match state
            .db
            .create_time_request(requested_minutes, &reason, target_app.as_deref())
        {
            Ok(created) => {
                IpcResponse::ok(&created).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
            }
            Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
        },
        IpcRequest::ResolveTimeRequest { pin, id, approve } => {
            if let Err(err_resp) = require_valid_pin(state, &pin).await {
                return err_resp;
            }
            match state.db.resolve_time_request(id, approve) {
                Ok(resolved) => {
                    if approve {
                        *state.manual_lock.write().await = false;
                        *state.is_locked.write().await = false;
                        *state.lock_reason.write().await = None;
                    }
                    IpcResponse::ok(&resolved)
                        .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
                }
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
            }
        }
        IpcRequest::UnlockDesktop { pin } => {
            if let Err(err_resp) = require_valid_pin(state, &pin).await {
                return err_resp;
            }
            let _ = state.db.grant_bonus_minutes(15);
            *state.manual_lock.write().await = false;
            *state.bedtime_override_until.write().await =
                Some(std::time::Instant::now() + std::time::Duration::from_secs(900));
            *state.is_locked.write().await = false;
            *state.lock_reason.write().await = None;
            IpcResponse::ok(&serde_json::json!({ "unlocked": true }))
                .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
        }
        IpcRequest::PrepareSafeUninstall { pin } => {
            if let Err(err_resp) = require_valid_pin(state, &pin).await {
                return err_resp;
            }
            IpcResponse::ok(&serde_json::json!({ "authorized": true }))
                .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
        }
        IpcRequest::SetUpdateMode { pin, mode } => {
            if let Err(err_resp) = require_valid_pin(state, &pin).await {
                return err_resp;
            }
            match state.db.set_update_mode(mode) {
                Ok(()) => IpcResponse::ok(&serde_json::json!({ "updateMode": mode }))
                    .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
                Err(e) => IpcResponse::err("DB_ERROR", e.to_string()),
            }
        }
        IpcRequest::CheckUpdatesNow => match fetch_latest_release().await {
            Ok(info) => {
                *state.latest_update.write().await = Some(info.clone());
                IpcResponse::ok(&info)
                    .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
            }
            Err(e) => IpcResponse::err("UPDATE_CHECK_FAILED", e),
        },
        IpcRequest::InstallUpdateNow { pin, silent } => {
            if let Some(p) = pin.as_deref() {
                if let Err(err_resp) = require_valid_pin(state, p).await {
                    return err_resp;
                }
            }
            match launch_updater(silent) {
                Ok(()) => IpcResponse::ok(&serde_json::json!({ "started": true }))
                    .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
                Err(e) => IpcResponse::err("UPDATER_ERROR", e),
            }
        }
        IpcRequest::GetRemoteStatus => {
            let status = crate::remote_relay::build_remote_status(state).await;
            IpcResponse::ok(&status).unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string()))
        }
        IpcRequest::RegeneratePairingCode { pin } => {
            if let Err(err_resp) = require_valid_pin(state, &pin).await {
                return err_resp;
            }
            match crate::remote_relay::regenerate_pairing_code(state, &pin).await {
                Ok(status) => IpcResponse::ok(&status)
                    .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
                Err(e) => IpcResponse::err("REMOTE_ERROR", e),
            }
        }
        IpcRequest::UpdateRemoteSettings {
            pin,
            enabled,
            relay_url,
            remote_web_url,
        } => {
            if let Err(err_resp) = require_valid_pin(state, &pin).await {
                return err_resp;
            }
            match crate::remote_relay::update_remote_settings(
                state,
                &pin,
                enabled,
                relay_url,
                remote_web_url,
            )
            .await
            {
                Ok(status) => IpcResponse::ok(&status)
                    .unwrap_or_else(|e| IpcResponse::err("SERDE", e.to_string())),
                Err(e) => IpcResponse::err("REMOTE_ERROR", e),
            }
        }
    }
}

#[cfg(windows)]
pub async fn run_ipc_server(state: ServiceRuntimeState) {
    use tokio::net::windows::named_pipe::ServerOptions;

    info!(pipe = IPC_PIPE_NAME, "Named Pipe IPC server starting");
    let mut first = true;

    loop {
        let server = match ServerOptions::new()
            .first_pipe_instance(first)
            .create(IPC_PIPE_NAME)
        {
            Ok(s) => {
                first = false;
                s
            }
            Err(e) => {
                warn!(error = %e, "Failed to create Named Pipe instance");
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                first = false;
                continue;
            }
        };

        if let Err(e) = server.connect().await {
            warn!(error = %e, "Named Pipe accept failed");
            continue;
        }

        let state_clone = state.clone();
        tokio::spawn(async move {
            let (reader, mut writer) = tokio::io::split(server);
            let mut lines = BufReader::new(reader).lines();

            while let Ok(Some(line)) = lines.next_line().await {
                if line.trim().is_empty() {
                    continue;
                }
                let response = match decode_line::<IpcRequest>(&line) {
                    Ok(req) => handle_ipc_request(&state_clone, req).await,
                    Err(e) => IpcResponse::err("BAD_REQUEST", e.to_string()),
                };
                if let Ok(encoded) = encode_line(&response) {
                    if writer.write_all(encoded.as_bytes()).await.is_err() {
                        break;
                    }
                    let _ = writer.flush().await;
                }
            }
        });
    }
}

#[cfg(not(windows))]
pub async fn run_ipc_server(_state: ServiceRuntimeState) {
    info!(pipe = IPC_PIPE_NAME, "Named Pipe IPC server skipped on non-Windows");
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{is_usable_lan_ipv4, select_dashboard_url};

    #[test]
    fn usable_lan_ipv4_filters_loopback_and_apipa() {
        assert!(is_usable_lan_ipv4(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 25))));
        assert!(is_usable_lan_ipv4(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));
        assert!(!is_usable_lan_ipv4(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_usable_lan_ipv4(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))));
        assert!(!is_usable_lan_ipv4(IpAddr::V4(Ipv4Addr::new(169, 254, 12, 8))));
        assert!(!is_usable_lan_ipv4(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn select_dashboard_url_respects_offline_mdns_and_lan_priority() {
        assert_eq!(
            select_dashboard_url(false, true, Some("192.168.1.50"), true, 8443),
            "http://127.0.0.1:8443"
        );
        assert_eq!(
            select_dashboard_url(true, true, Some("192.168.1.50"), true, 8443),
            "http://shardlock.local:8443"
        );
        assert_eq!(
            select_dashboard_url(true, false, Some("192.168.1.50"), true, 8443),
            "http://192.168.1.50:8443"
        );
        assert_eq!(
            select_dashboard_url(true, false, Some("192.168.1.50"), false, 8443),
            "http://127.0.0.1:8443"
        );
    }
}
