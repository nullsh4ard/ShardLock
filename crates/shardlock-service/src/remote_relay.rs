use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use shardlock_core::auth::{hash_pin, verify_pin_hash};
use shardlock_core::config::{save_encrypted_config, EncryptedConfig};
use shardlock_core::models::{
    DailyLimitConfig, NewAppRule, NewDomainRule, RemoteAccessStatus,
};
use shardlock_core::remote_crypto::{
    build_remote_qr_url, decrypt_envelope, derive_remote_key, derive_room_id, encrypt_envelope,
    generate_pairing_code, EncryptedEnvelope,
};
use shardlock_core::{APP_VERSION, DEFAULT_PIN, DEFAULT_RELAY_URL, DEFAULT_REMOTE_WEB_URL};
use tokio::sync::{Notify, RwLock};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tracing::{info, warn};

use crate::enforcement::ServiceRuntimeState;
use crate::ipc_server::build_dashboard_state;

const MAX_AUTH_FAILURES: u32 = 5;
const AUTH_LOCKOUT_SECS: u64 = 300;
const REPLAY_WINDOW_SECS: i64 = 120;
const MAX_SEEN_IDS: usize = 512;

pub struct RemoteRuntimeState {
    pub config: Arc<RwLock<EncryptedConfig>>,
    pub config_path: PathBuf,
    pub connected: Arc<RwLock<bool>>,
    pub connected_clients: Arc<RwLock<u32>>,
    pub last_error: Arc<RwLock<Option<String>>>,
    pub reconnect_notify: Arc<Notify>,
}

impl RemoteRuntimeState {
    pub fn new(config: EncryptedConfig, config_path: PathBuf) -> Self {
        Self {
            config: Arc::new(RwLock::new(config)),
            config_path,
            connected: Arc::new(RwLock::new(false)),
            connected_clients: Arc::new(RwLock::new(0)),
            last_error: Arc::new(RwLock::new(None)),
            reconnect_notify: Arc::new(Notify::new()),
        }
    }
}

#[derive(Debug, Default)]
pub struct RemoteAuthLimiter {
    failures: u32,
    locked_until: Option<Instant>,
}

impl RemoteAuthLimiter {
    pub fn is_locked(&mut self) -> Option<u64> {
        if let Some(until) = self.locked_until {
            let now = Instant::now();
            if now < until {
                return Some((until - now).as_secs().max(1));
            }
            self.locked_until = None;
            self.failures = 0;
        }
        None
    }

    /// Records a failed decryption/authentication attempt and returns `Some(lock_secs)` when rate-limited.
    pub fn record_failure(&mut self) -> (u32, Option<u64>) {
        self.failures += 1;
        if self.failures >= MAX_AUTH_FAILURES {
            self.locked_until = Some(Instant::now() + Duration::from_secs(AUTH_LOCKOUT_SECS));
            return (0, Some(AUTH_LOCKOUT_SECS));
        }
        (MAX_AUTH_FAILURES - self.failures, None)
    }

    pub fn reset(&mut self) {
        self.failures = 0;
        self.locked_until = None;
    }
}

#[derive(Debug, Default)]
pub struct ReplayGuard {
    order: VecDeque<String>,
    seen: HashSet<String>,
}

impl ReplayGuard {
    pub fn check_and_record(&mut self, id: &str, msg_ts: i64, now_ts: i64) -> bool {
        if id.trim().is_empty() || (now_ts - msg_ts).abs() > REPLAY_WINDOW_SECS {
            return false;
        }
        if self.seen.contains(id) {
            return false;
        }
        self.seen.insert(id.to_string());
        self.order.push_back(id.to_string());
        while self.order.len() > MAX_SEEN_IDS {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        true
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemoteCommand {
    id: String,
    ts: i64,
    #[serde(default)]
    #[allow(dead_code)]
    seq: u64,
    cmd: String,
    #[serde(default)]
    data: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RemoteResponse {
    id: String,
    ts: i64,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayControlMessage {
    #[serde(rename = "type")]
    msg_type: String,
    #[serde(default)]
    clients_count: u32,
}

fn unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn decode_remote_key(hex_str: Option<&str>) -> Option<[u8; 32]> {
    let raw = hex_str?.trim();
    let bytes = hex::decode(raw).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(arr)
}

pub async fn sync_remote_key_with_pin(
    state: &ServiceRuntimeState,
    pin: &str,
    force_recompute: bool,
) {
    let should_update = {
        let cfg = state.remote.config.read().await;
        force_recompute || cfg.remote_key_hex.is_none()
    };
    if !should_update {
        return;
    }

    let mut cfg = state.remote.config.write().await;
    if cfg.pairing_code.trim().is_empty() {
        cfg.pairing_code = generate_pairing_code();
    }
    let key = derive_remote_key(&cfg.pairing_code, pin);
    cfg.remote_key_hex = Some(hex::encode(key));
    if let Err(e) = save_encrypted_config(&state.remote.config_path, &cfg) {
        warn!(error = %e, "Failed to persist DPAPI config after syncing remote key");
    }
    drop(cfg);
    state.remote.reconnect_notify.notify_waiters();
}

pub async fn build_remote_status(state: &ServiceRuntimeState) -> RemoteAccessStatus {
    let cfg = state.remote.config.read().await.clone();
    let connected = *state.remote.connected.read().await;
    let connected_clients = *state.remote.connected_clients.read().await;
    let last_error = state.remote.last_error.read().await.clone();
    let relay_url = if cfg.relay_url.trim().is_empty() {
        DEFAULT_RELAY_URL.to_string()
    } else {
        cfg.relay_url
    };
    let remote_web_url = if cfg.remote_web_url.trim().is_empty() {
        DEFAULT_REMOTE_WEB_URL.to_string()
    } else {
        cfg.remote_web_url
    };
    let qr_url = build_remote_qr_url(&remote_web_url, &cfg.pairing_code, &relay_url);

    RemoteAccessStatus {
        enabled: cfg.remote_enabled,
        connected,
        connected_clients,
        pairing_code: cfg.pairing_code,
        qr_url,
        relay_url,
        remote_web_url,
        key_ready: cfg.remote_key_hex.is_some(),
        last_error,
    }
}

pub async fn regenerate_pairing_code(
    state: &ServiceRuntimeState,
    pin: &str,
) -> Result<RemoteAccessStatus, String> {
    {
        let mut cfg = state.remote.config.write().await;
        let new_code = generate_pairing_code();
        let new_key = derive_remote_key(&new_code, pin);
        cfg.pairing_code = new_code;
        cfg.remote_key_hex = Some(hex::encode(new_key));
        save_encrypted_config(&state.remote.config_path, &cfg)
            .map_err(|e| format!("Failed to save config: {e}"))?;
    }
    *state.remote.connected.write().await = false;
    *state.remote.connected_clients.write().await = 0;
    *state.remote.last_error.write().await = None;
    state.remote.reconnect_notify.notify_waiters();
    Ok(build_remote_status(state).await)
}

pub async fn update_remote_settings(
    state: &ServiceRuntimeState,
    pin: &str,
    enabled: bool,
    relay_url: String,
    remote_web_url: String,
) -> Result<RemoteAccessStatus, String> {
    let clean_relay = relay_url.trim().trim_end_matches('/').to_string();
    if !clean_relay.starts_with("wss://") && !clean_relay.starts_with("ws://") {
        return Err("Relay URL must start with wss:// or ws://".to_string());
    }
    let clean_web = remote_web_url.trim().to_string();
    if !clean_web.starts_with("https://") && !clean_web.starts_with("http://") {
        return Err("Remote Web URL must start with https:// or http://".to_string());
    }

    {
        let mut cfg = state.remote.config.write().await;
        cfg.remote_enabled = enabled;
        cfg.relay_url = clean_relay;
        cfg.remote_web_url = clean_web;
        if cfg.pairing_code.trim().is_empty() {
            cfg.pairing_code = generate_pairing_code();
        }
        if cfg.remote_key_hex.is_none() {
            cfg.remote_key_hex = Some(hex::encode(derive_remote_key(&cfg.pairing_code, pin)));
        }
        save_encrypted_config(&state.remote.config_path, &cfg)
            .map_err(|e| format!("Failed to save config: {e}"))?;
    }

    *state.remote.last_error.write().await = None;
    state.remote.reconnect_notify.notify_waiters();
    Ok(build_remote_status(state).await)
}

async fn dispatch_remote_command(
    state: &ServiceRuntimeState,
    cmd: &str,
    data: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
    match cmd {
        "ping" => Ok(serde_json::json!({
            "pong": true,
            "deviceId": state.device_identity.device_id,
            "deviceName": state.device_identity.device_name,
            "version": APP_VERSION,
        })),
        "get_state" => {
            let dashboard = build_dashboard_state(state).await;
            let limits = state
                .db
                .get_daily_limit_config()
                .map_err(|e| e.to_string())?;
            let seen_apps = state.db.list_seen_apps().map_err(|e| e.to_string())?;
            let app_rules = state.db.list_app_rules().map_err(|e| e.to_string())?;
            let domain_rules = state.db.list_domain_rules().map_err(|e| e.to_string())?;
            let requests = state.db.list_time_requests().map_err(|e| e.to_string())?;
            Ok(serde_json::json!({
                "deviceId": state.device_identity.device_id,
                "deviceName": state.device_identity.device_name,
                "dashboard": dashboard,
                "limits": limits,
                "seenApps": seen_apps,
                "appRules": app_rules,
                "domainRules": domain_rules,
                "requests": requests,
            }))
        }
        "lock_now" => {
            *state.manual_lock.write().await = true;
            *state.is_locked.write().await = true;
            *state.lock_reason.write().await = Some("manual".to_string());
            let _ = state
                .db
                .append_audit_log("remote_lock", "Device locked via E2EE Remote Control");
            Ok(serde_json::json!({ "locked": true }))
        }
        "unlock_now" => {
            let _ = state.db.grant_bonus_minutes(15);
            *state.manual_lock.write().await = false;
            *state.bedtime_override_until.write().await =
                Some(Instant::now() + Duration::from_secs(900));
            *state.is_locked.write().await = false;
            *state.lock_reason.write().await = None;
            let _ = state
                .db
                .append_audit_log("remote_unlock", "Unlocked (+15m) via E2EE Remote Control");
            Ok(serde_json::json!({ "unlocked": true }))
        }
        "grant_bonus" => {
            let minutes = data
                .as_ref()
                .and_then(|d| d.get("minutes"))
                .and_then(|v| v.as_u64())
                .ok_or_else(|| "Missing bonus minutes".to_string())?;
            let mins_u32 = u32::try_from(minutes).map_err(|_| "Invalid minutes".to_string())?;
            let (used, bonus) = state
                .db
                .grant_bonus_minutes(mins_u32)
                .map_err(|e| e.to_string())?;
            *state.manual_lock.write().await = false;
            *state.is_locked.write().await = false;
            *state.lock_reason.write().await = None;
            let _ = state
                .db
                .append_audit_log("remote_bonus", &format!("Granted +{mins_u32}m remotely"));
            Ok(serde_json::json!({ "usedSecondsToday": used, "bonusSecondsToday": bonus }))
        }
        "update_limits" => {
            let val = data.ok_or_else(|| "Missing limit config".to_string())?;
            let cfg: DailyLimitConfig =
                serde_json::from_value(val).map_err(|e| format!("Invalid limits payload: {e}"))?;
            state
                .db
                .save_daily_limit_config(&cfg)
                .map_err(|e| e.to_string())?;
            let _ = state.db.append_audit_log(
                "remote_limits",
                &format!("Daily limit updated to {}m remotely", cfg.daily_limit_minutes),
            );
            Ok(serde_json::to_value(cfg).unwrap_or_default())
        }
        "upsert_app_rule" => {
            let val = data.ok_or_else(|| "Missing app rule".to_string())?;
            let rule: NewAppRule =
                serde_json::from_value(val).map_err(|e| format!("Invalid app rule: {e}"))?;
            let saved = state.db.upsert_app_rule(&rule).map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(saved).unwrap_or_default())
        }
        "delete_app_rule" => {
            let id = data
                .as_ref()
                .and_then(|d| d.get("id"))
                .and_then(|v| v.as_i64())
                .ok_or_else(|| "Missing rule id".to_string())?;
            state.db.delete_app_rule(id).map_err(|e| e.to_string())?;
            Ok(serde_json::json!({ "deleted": id }))
        }
        "upsert_domain_rule" => {
            let val = data.ok_or_else(|| "Missing domain rule".to_string())?;
            let rule: NewDomainRule =
                serde_json::from_value(val).map_err(|e| format!("Invalid domain rule: {e}"))?;
            let saved = state
                .db
                .upsert_domain_rule(&rule)
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(saved).unwrap_or_default())
        }
        "delete_domain_rule" => {
            let id = data
                .as_ref()
                .and_then(|d| d.get("id"))
                .and_then(|v| v.as_i64())
                .ok_or_else(|| "Missing domain rule id".to_string())?;
            state.db.delete_domain_rule(id).map_err(|e| e.to_string())?;
            Ok(serde_json::json!({ "deleted": id }))
        }
        "resolve_request" => {
            let id = data
                .as_ref()
                .and_then(|d| d.get("id"))
                .and_then(|v| v.as_i64())
                .ok_or_else(|| "Missing request id".to_string())?;
            let approve = data
                .as_ref()
                .and_then(|d| d.get("approve"))
                .and_then(|v| v.as_bool())
                .ok_or_else(|| "Missing approve flag".to_string())?;
            let resolved = state
                .db
                .resolve_time_request(id, approve)
                .map_err(|e| e.to_string())?;
            if approve {
                *state.manual_lock.write().await = false;
                *state.is_locked.write().await = false;
                *state.lock_reason.write().await = None;
            }
            Ok(serde_json::to_value(resolved).unwrap_or_default())
        }
        "change_pin" => {
            let new_pin = data
                .as_ref()
                .and_then(|d| d.get("newPin"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .ok_or_else(|| "Missing newPin".to_string())?;
            let new_hash = hash_pin(new_pin).map_err(|e| e.to_string())?;
            state.db.set_pin_hash(&new_hash).map_err(|e| e.to_string())?;
            let _ = state
                .db
                .append_audit_log("remote_pin_changed", "Parent PIN updated remotely via E2EE");

            {
                let mut cfg = state.remote.config.write().await;
                let new_key = derive_remote_key(&cfg.pairing_code, new_pin);
                cfg.remote_key_hex = Some(hex::encode(new_key));
                if let Err(e) = save_encrypted_config(&state.remote.config_path, &cfg) {
                    warn!(error = %e, "Failed to persist DPAPI config after remote PIN change");
                }
            }

            // Delay reconnect slightly so the encrypted confirmation reaches mobile under the prior key first.
            let notify = Arc::clone(&state.remote.reconnect_notify);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(350)).await;
                notify.notify_waiters();
            });

            Ok(serde_json::json!({ "changed": true }))
        }
        other => Err(format!("Unsupported remote command: {other}")),
    }
}

pub async fn run_remote_relay_client(state: ServiceRuntimeState) {
    // Seed remote E2EE key automatically if still using the default initial PIN.
    if let Ok(pin_hash) = state.db.get_pin_hash() {
        if verify_pin_hash(DEFAULT_PIN, &pin_hash).unwrap_or(false) {
            sync_remote_key_with_pin(&state, DEFAULT_PIN, false).await;
        }
    }

    let mut backoff_secs: u64 = 2;
    let mut auth_limiter = RemoteAuthLimiter::default();
    let mut replay_guard = ReplayGuard::default();

    loop {
        let cfg = state.remote.config.read().await.clone();
        let key_opt = decode_remote_key(cfg.remote_key_hex.as_deref());

        if !cfg.remote_enabled || key_opt.is_none() || cfg.pairing_code.trim().is_empty() {
            *state.remote.connected.write().await = false;
            *state.remote.connected_clients.write().await = 0;
            if cfg.remote_enabled && key_opt.is_none() {
                *state.remote.last_error.write().await =
                    Some("Enter Parent PIN once to initialize remote encryption key.".to_string());
            } else {
                *state.remote.last_error.write().await = None;
            }
            state.remote.reconnect_notify.notified().await;
            backoff_secs = 2;
            continue;
        }

        let key = key_opt.expect("checked above");
        let room_id = derive_room_id(&cfg.pairing_code);
        let relay_base = cfg.relay_url.trim().trim_end_matches('/');
        let ws_url = format!("{relay_base}/ws?room={room_id}&role=host");

        match connect_async(&ws_url).await {
            Ok((ws_stream, _)) => {
                backoff_secs = 2;
                *state.remote.connected.write().await = true;
                *state.remote.last_error.write().await = None;
                info!(room = %&room_id[..12], "Connected to E2EE Remote Control relay");

                let (mut write, mut read) = ws_stream.split();
                let mut ping_interval = tokio::time::interval(Duration::from_secs(25));
                ping_interval.tick().await;

                loop {
                    tokio::select! {
                        _ = state.remote.reconnect_notify.notified() => {
                            let _ = write.close().await;
                            break;
                        }
                        _ = ping_interval.tick() => {
                            if write.send(Message::Ping(Vec::new().into())).await.is_err() {
                                break;
                            }
                        }
                        msg = read.next() => {
                            let Some(Ok(frame)) = msg else {
                                break;
                            };
                            match frame {
                                Message::Text(txt) => {
                                    if let Ok(ctrl) = serde_json::from_str::<RelayControlMessage>(&txt) {
                                        if ctrl.msg_type == "relay_status" {
                                            *state.remote.connected_clients.write().await = ctrl.clients_count;
                                        }
                                        continue;
                                    }

                                    let Ok(env) = serde_json::from_str::<EncryptedEnvelope>(&txt) else {
                                        continue;
                                    };

                                    if let Some(secs) = auth_limiter.is_locked() {
                                        let err_json = serde_json::json!({
                                            "type": "error",
                                            "code": "RATE_LIMITED",
                                            "retryAfterSecs": secs,
                                            "message": format!("Too many failed PIN attempts. Try again in {secs}s.")
                                        });
                                        let _ = write.send(Message::Text(err_json.to_string().into())).await;
                                        continue;
                                    }

                                    let plaintext = match decrypt_envelope(&key, &env) {
                                        Ok(pt) => {
                                            auth_limiter.reset();
                                            pt
                                        }
                                        Err(_) => {
                                            let (rem, locked_secs) = auth_limiter.record_failure();
                                            let err_json = if let Some(secs) = locked_secs {
                                                serde_json::json!({
                                                    "type": "error",
                                                    "code": "RATE_LIMITED",
                                                    "retryAfterSecs": secs,
                                                    "message": format!("Too many failed PIN attempts. Locked for {secs}s.")
                                                })
                                            } else {
                                                serde_json::json!({
                                                    "type": "error",
                                                    "code": "AUTH_FAILED",
                                                    "remainingAttempts": rem,
                                                    "message": format!("Incorrect PIN or pairing code ({rem} attempts left).")
                                                })
                                            };
                                            let _ = write.send(Message::Text(err_json.to_string().into())).await;
                                            continue;
                                        }
                                    };

                                    let Ok(cmd_req) = serde_json::from_slice::<RemoteCommand>(&plaintext) else {
                                        continue;
                                    };

                                    let now = unix_secs();
                                    if !replay_guard.check_and_record(&cmd_req.id, cmd_req.ts, now) {
                                        let err_json = serde_json::json!({
                                            "type": "error",
                                            "code": "REPLAY_REJECTED",
                                            "message": "Rejected stale or replayed remote command."
                                        });
                                        let _ = write.send(Message::Text(err_json.to_string().into())).await;
                                        continue;
                                    }

                                    let response = match dispatch_remote_command(&state, &cmd_req.cmd, cmd_req.data).await {
                                        Ok(data) => RemoteResponse {
                                            id: cmd_req.id,
                                            ts: unix_secs(),
                                            ok: true,
                                            data: Some(data),
                                            error: None,
                                        },
                                        Err(e) => RemoteResponse {
                                            id: cmd_req.id,
                                            ts: unix_secs(),
                                            ok: false,
                                            data: None,
                                            error: Some(e),
                                        },
                                    };

                                    if let Ok(resp_bytes) = serde_json::to_vec(&response) {
                                        if let Ok(resp_env) = encrypt_envelope(&key, &resp_bytes) {
                                            if let Ok(encoded) = serde_json::to_string(&resp_env) {
                                                if write.send(Message::Text(encoded.into())).await.is_err() {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                                Message::Close(_) => break,
                                Message::Ping(payload) => {
                                    let _ = write.send(Message::Pong(payload)).await;
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            Err(e) => {
                *state.remote.last_error.write().await = Some(format!("Relay unreachable: {e}"));
                warn!(error = %e, "Failed to connect to E2EE Remote Control relay");
            }
        }

        *state.remote.connected.write().await = false;
        *state.remote.connected_clients.write().await = 0;

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {
                backoff_secs = (backoff_secs * 2).min(30);
            }
            _ = state.remote.reconnect_notify.notified() => {
                backoff_secs = 2;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{RemoteAuthLimiter, ReplayGuard};

    #[test]
    fn replay_guard_rejects_duplicates_and_stale_timestamps() {
        let mut guard = ReplayGuard::default();
        assert!(guard.check_and_record("msg-1", 1000, 1005));
        assert!(!guard.check_and_record("msg-1", 1000, 1006));
        assert!(!guard.check_and_record("msg-old", 800, 1000));
        assert!(guard.check_and_record("msg-2", 1050, 1000));
    }

    #[test]
    fn remote_auth_limiter_locks_after_five_failures() {
        let mut limiter = RemoteAuthLimiter::default();
        for expected_rem in (1..=4).rev() {
            let (rem, lock) = limiter.record_failure();
            assert_eq!(rem, expected_rem);
            assert!(lock.is_none());
        }
        let (rem, lock) = limiter.record_failure();
        assert_eq!(rem, 0);
        assert_eq!(lock, Some(300));
        assert!(limiter.is_locked().is_some());

        limiter.reset();
        assert!(limiter.is_locked().is_none());
    }
}
