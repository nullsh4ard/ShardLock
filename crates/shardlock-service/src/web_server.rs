use std::net::IpAddr;
use std::time::Instant;

use axum::{
    extract::{Path, State},
    http::{header::HeaderName, HeaderValue, Request, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Json, Response},
    routing::{delete, get, post},
    Router,
};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::Deserialize;
use shardlock_core::ipc::{IpcRequest, IpcResponse};
use shardlock_core::models::{DailyLimitConfig, NewAppRule, NewDomainRule, UpdateMode};
use shardlock_core::{APP_VERSION, WEB_PORT};
use tower_http::cors::CorsLayer;
use tracing::{info, warn};

use crate::discovery::{
    list_peers, probe_and_add_peer, LocalDeviceIdentity, PeerRegistry, StoredPeer,
};
use crate::enforcement::ServiceRuntimeState;
use crate::ipc_server::{handle_ipc_request, is_usable_lan_ipv4};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PinPayload {
    pin: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangePinPayload {
    current_pin: String,
    new_pin: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateLimitsPayload {
    pin: String,
    config: DailyLimitConfig,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BonusPayload {
    pin: String,
    minutes: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpsertAppPayload {
    pin: String,
    rule: NewAppRule,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpsertDomainPayload {
    pin: String,
    rule: NewDomainRule,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateRequestPayload {
    requested_minutes: u32,
    reason: String,
    target_app: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolveRequestPayload {
    pin: String,
    approve: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateModePayload {
    pin: String,
    mode: UpdateMode,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InstallUpdatePayload {
    pin: String,
    #[serde(default)]
    silent: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProbePeerPayload {
    host: String,
}

fn map_ipc_to_http(resp: IpcResponse) -> impl IntoResponse {
    match resp {
        IpcResponse::Ok { data } => (StatusCode::OK, Json(data)).into_response(),
        IpcResponse::Error { code, message } => {
            let status = match code.as_str() {
                "INVALID_PIN" => StatusCode::UNAUTHORIZED,
                "RATE_LIMITED" => StatusCode::TOO_MANY_REQUESTS,
                "NOT_FOUND" => StatusCode::NOT_FOUND,
                "BAD_REQUEST" | "INVALID_NEW_PIN" => StatusCode::BAD_REQUEST,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            (
                status,
                Json(serde_json::json!({ "code": code, "message": message })),
            )
                .into_response()
        }
    }
}

async fn get_dashboard(State(state): State<ServiceRuntimeState>) -> impl IntoResponse {
    map_ipc_to_http(handle_ipc_request(&state, IpcRequest::GetDashboard).await)
}

async fn get_limits(State(state): State<ServiceRuntimeState>) -> impl IntoResponse {
    map_ipc_to_http(handle_ipc_request(&state, IpcRequest::GetDailyLimitConfig).await)
}

async fn update_limits(
    State(state): State<ServiceRuntimeState>,
    Json(body): Json<UpdateLimitsPayload>,
) -> impl IntoResponse {
    map_ipc_to_http(
        handle_ipc_request(
            &state,
            IpcRequest::UpdateDailyLimit {
                pin: body.pin,
                config: body.config,
            },
        )
        .await,
    )
}

async fn verify_pin(
    State(state): State<ServiceRuntimeState>,
    Json(body): Json<PinPayload>,
) -> impl IntoResponse {
    map_ipc_to_http(handle_ipc_request(&state, IpcRequest::VerifyPin { pin: body.pin }).await)
}

async fn change_pin(
    State(state): State<ServiceRuntimeState>,
    Json(body): Json<ChangePinPayload>,
) -> impl IntoResponse {
    map_ipc_to_http(
        handle_ipc_request(
            &state,
            IpcRequest::ChangePin {
                current_pin: body.current_pin,
                new_pin: body.new_pin,
            },
        )
        .await,
    )
}

async fn grant_bonus(
    State(state): State<ServiceRuntimeState>,
    Json(body): Json<BonusPayload>,
) -> impl IntoResponse {
    map_ipc_to_http(
        handle_ipc_request(
            &state,
            IpcRequest::GrantBonusMinutes {
                pin: body.pin,
                minutes: body.minutes,
            },
        )
        .await,
    )
}

async fn lock_now(
    State(state): State<ServiceRuntimeState>,
    Json(body): Json<PinPayload>,
) -> impl IntoResponse {
    map_ipc_to_http(handle_ipc_request(&state, IpcRequest::LockNow { pin: body.pin }).await)
}

async fn unlock_now(
    State(state): State<ServiceRuntimeState>,
    Json(body): Json<PinPayload>,
) -> impl IntoResponse {
    map_ipc_to_http(handle_ipc_request(&state, IpcRequest::UnlockDesktop { pin: body.pin }).await)
}

async fn list_seen_apps(State(state): State<ServiceRuntimeState>) -> impl IntoResponse {
    map_ipc_to_http(handle_ipc_request(&state, IpcRequest::ListSeenApps).await)
}

async fn list_apps(State(state): State<ServiceRuntimeState>) -> impl IntoResponse {
    map_ipc_to_http(handle_ipc_request(&state, IpcRequest::ListAppRules).await)
}

async fn upsert_app(
    State(state): State<ServiceRuntimeState>,
    Json(body): Json<UpsertAppPayload>,
) -> impl IntoResponse {
    map_ipc_to_http(
        handle_ipc_request(
            &state,
            IpcRequest::UpsertAppRule {
                pin: body.pin,
                rule: body.rule,
            },
        )
        .await,
    )
}

async fn delete_app(
    State(state): State<ServiceRuntimeState>,
    Path(id): Path<i64>,
    Json(body): Json<PinPayload>,
) -> impl IntoResponse {
    map_ipc_to_http(
        handle_ipc_request(
            &state,
            IpcRequest::DeleteAppRule {
                pin: body.pin,
                id,
            },
        )
        .await,
    )
}

async fn list_domains(State(state): State<ServiceRuntimeState>) -> impl IntoResponse {
    map_ipc_to_http(handle_ipc_request(&state, IpcRequest::ListDomainRules).await)
}

async fn upsert_domain(
    State(state): State<ServiceRuntimeState>,
    Json(body): Json<UpsertDomainPayload>,
) -> impl IntoResponse {
    map_ipc_to_http(
        handle_ipc_request(
            &state,
            IpcRequest::UpsertDomainRule {
                pin: body.pin,
                rule: body.rule,
            },
        )
        .await,
    )
}

async fn delete_domain(
    State(state): State<ServiceRuntimeState>,
    Path(id): Path<i64>,
    Json(body): Json<PinPayload>,
) -> impl IntoResponse {
    map_ipc_to_http(
        handle_ipc_request(
            &state,
            IpcRequest::DeleteDomainRule {
                pin: body.pin,
                id,
            },
        )
        .await,
    )
}

async fn list_requests(State(state): State<ServiceRuntimeState>) -> impl IntoResponse {
    map_ipc_to_http(handle_ipc_request(&state, IpcRequest::ListTimeRequests).await)
}

async fn create_request(
    State(state): State<ServiceRuntimeState>,
    Json(body): Json<CreateRequestPayload>,
) -> impl IntoResponse {
    map_ipc_to_http(
        handle_ipc_request(
            &state,
            IpcRequest::CreateTimeRequest {
                requested_minutes: body.requested_minutes,
                reason: body.reason,
                target_app: body.target_app,
            },
        )
        .await,
    )
}

async fn resolve_request(
    State(state): State<ServiceRuntimeState>,
    Path(id): Path<i64>,
    Json(body): Json<ResolveRequestPayload>,
) -> impl IntoResponse {
    map_ipc_to_http(
        handle_ipc_request(
            &state,
            IpcRequest::ResolveTimeRequest {
                pin: body.pin,
                id,
                approve: body.approve,
            },
        )
        .await,
    )
}

async fn set_update_mode(
    State(state): State<ServiceRuntimeState>,
    Json(body): Json<UpdateModePayload>,
) -> impl IntoResponse {
    map_ipc_to_http(
        handle_ipc_request(
            &state,
            IpcRequest::SetUpdateMode {
                pin: body.pin,
                mode: body.mode,
            },
        )
        .await,
    )
}

async fn check_updates_now(State(state): State<ServiceRuntimeState>) -> impl IntoResponse {
    map_ipc_to_http(handle_ipc_request(&state, IpcRequest::CheckUpdatesNow).await)
}

async fn install_update_now(
    State(state): State<ServiceRuntimeState>,
    Json(body): Json<InstallUpdatePayload>,
) -> impl IntoResponse {
    map_ipc_to_http(
        handle_ipc_request(
            &state,
            IpcRequest::InstallUpdateNow {
                pin: Some(body.pin),
                silent: body.silent,
            },
        )
        .await,
    )
}

async fn parent_dashboard_page() -> Html<&'static str> {
    Html(PARENT_DASHBOARD_HTML)
}

async fn health_check(State(state): State<ServiceRuntimeState>) -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "service": "shardlock",
            "ok": true,
            "deviceId": state.device_identity.device_id,
            "deviceName": state.device_identity.device_name,
            "version": APP_VERSION,
        })),
    )
}

async fn get_peers(State(state): State<ServiceRuntimeState>) -> impl IntoResponse {
    let peers = list_peers(&state).await;
    (StatusCode::OK, Json(peers))
}

async fn probe_peer(
    State(state): State<ServiceRuntimeState>,
    Json(body): Json<ProbePeerPayload>,
) -> impl IntoResponse {
    match probe_and_add_peer(&state, &body.host).await {
        Ok(peer) => (StatusCode::OK, Json(peer)).into_response(),
        Err(message) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "code": "PEER_UNREACHABLE", "message": message })),
        )
            .into_response(),
    }
}

async fn add_private_network_header(req: Request<axum::body::Body>, next: Next) -> Response {
    let mut res = next.run(req).await;
    res.headers_mut().insert(
        HeaderName::from_static("access-control-allow-private-network"),
        HeaderValue::from_static("true"),
    );
    res
}

pub fn start_mdns_advertiser(
    identity: &LocalDeviceIdentity,
    peers: PeerRegistry,
) -> Option<ServiceDaemon> {
    let daemon = match ServiceDaemon::new() {
        Ok(d) => d,
        Err(e) => {
            warn!(error = %e, "Failed to initialize mDNS daemon");
            return None;
        }
    };

    let info = match ServiceInfo::new(
        "_http._tcp.local.",
        "ShardLock",
        "shardlock.local.",
        "",
        WEB_PORT,
        None,
    ) {
        Ok(si) => si.enable_addr_auto(),
        Err(e) => {
            warn!(error = %e, "Failed to construct mDNS ServiceInfo");
            return None;
        }
    };

    if let Err(e) = daemon.register(info) {
        warn!(error = %e, "Failed to register mDNS hostname shardlock.local");
        return None;
    }

    let peer_instance = format!("ShardLock-{}", identity.device_id);
    let peer_host = format!("{}.local.", identity.device_id);
    let props = [
        ("device_id", identity.device_id.as_str()),
        ("device_name", identity.device_name.as_str()),
        ("version", APP_VERSION),
    ];
    match ServiceInfo::new(
        "_shardlock._tcp.local.",
        &peer_instance,
        &peer_host,
        "",
        WEB_PORT,
        &props[..],
    ) {
        Ok(si) => {
            if let Err(e) = daemon.register(si.enable_addr_auto()) {
                warn!(error = %e, "Failed to register _shardlock._tcp.local. mDNS peer service");
            }
        }
        Err(e) => {
            warn!(error = %e, "Failed to construct _shardlock._tcp.local. ServiceInfo");
        }
    }

    let self_id = identity.device_id.clone();
    match daemon.browse("_shardlock._tcp.local.") {
        Ok(receiver) => {
            std::thread::spawn(move || {
                while let Ok(event) = receiver.recv() {
                    if let ServiceEvent::ServiceResolved(resolved) = event {
                        let peer_id = resolved
                            .get_property_val_str("device_id")
                            .map(ToString::to_string)
                            .unwrap_or_else(|| resolved.get_fullname().to_string());
                        if peer_id.trim().is_empty() || peer_id == self_id {
                            continue;
                        }
                        let peer_name = resolved
                            .get_property_val_str("device_name")
                            .map(ToString::to_string)
                            .unwrap_or_else(|| {
                                resolved
                                    .get_hostname()
                                    .trim_end_matches(".local.")
                                    .trim_end_matches('.')
                                    .to_string()
                            });
                        let version = resolved
                            .get_property_val_str("version")
                            .map(ToString::to_string)
                            .unwrap_or_else(|| APP_VERSION.to_string());

                        let Some(ip) = resolved
                            .get_addresses_v4()
                            .into_iter()
                            .find(|v4| is_usable_lan_ipv4(IpAddr::V4(**v4)))
                            .map(|v4| v4.to_string())
                        else {
                            continue;
                        };

                        let port = if resolved.get_port() > 0 {
                            resolved.get_port()
                        } else {
                            WEB_PORT
                        };

                        let mut guard = peers.blocking_write();
                        let preserve_manual =
                            guard.get(&peer_id).map(|p| p.manual).unwrap_or(false);
                        guard.insert(
                            peer_id.clone(),
                            StoredPeer {
                                device_id: peer_id,
                                device_name: peer_name,
                                ip,
                                port,
                                version,
                                last_seen: Instant::now(),
                                manual: preserve_manual,
                            },
                        );
                    }
                }
            });
        }
        Err(e) => {
            warn!(error = %e, "Failed to browse _shardlock._tcp.local. mDNS peers");
        }
    }

    info!(url = %format!("http://shardlock.local:{WEB_PORT}"), "mDNS advertiser registered");
    Some(daemon)
}

pub async fn run_web_server(state: ServiceRuntimeState) {
    let _mdns = start_mdns_advertiser(&state.device_identity, state.peers.clone());

    let app = Router::new()
        .route("/", get(parent_dashboard_page))
        .route("/api/health", get(health_check))
        .route("/api/peers", get(get_peers))
        .route("/api/peers/probe", post(probe_peer))
        .route("/api/dashboard", get(get_dashboard))
        .route("/api/limits", get(get_limits).post(update_limits))
        .route("/api/pin/verify", post(verify_pin))
        .route("/api/pin/change", post(change_pin))
        .route("/api/bonus", post(grant_bonus))
        .route("/api/lock", post(lock_now))
        .route("/api/unlock", post(unlock_now))
        .route("/api/apps/seen", get(list_seen_apps))
        .route("/api/rules/apps", get(list_apps).post(upsert_app))
        .route("/api/rules/apps/:id", delete(delete_app))
        .route("/api/rules/domains", get(list_domains).post(upsert_domain))
        .route("/api/rules/domains/:id", delete(delete_domain))
        .route("/api/requests", get(list_requests).post(create_request))
        .route("/api/requests/:id/resolve", post(resolve_request))
        .route("/api/updates/mode", post(set_update_mode))
        .route("/api/updates/check", post(check_updates_now))
        .route("/api/updates/install", post(install_update_now))
        .layer(CorsLayer::permissive())
        .layer(middleware::from_fn(add_private_network_header))
        .with_state(state);

    let addr = format!("0.0.0.0:{WEB_PORT}");
    match tokio::net::TcpListener::bind(&addr).await {
        Ok(listener) => {
            info!(
                local = %format!("http://127.0.0.1:{WEB_PORT}"),
                mdns = %format!("http://shardlock.local:{WEB_PORT}"),
                "ShardLock Parent Web Dashboard listening"
            );
            if let Err(e) = axum::serve(listener, app).await {
                warn!(error = %e, "Web server terminated");
            }
        }
        Err(e) => {
            warn!(addr = %addr, error = %e, "Failed to bind web dashboard port");
        }
    }
}

const PARENT_DASHBOARD_HTML: &str = include_str!("parent_dashboard.html");
