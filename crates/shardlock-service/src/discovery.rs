use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shardlock_core::{APP_VERSION, WEB_PORT};
use tokio::net::UdpSocket;
use tokio::sync::RwLock;
use tracing::{info, warn};

use crate::enforcement::ServiceRuntimeState;
use crate::ipc_server::is_usable_lan_ipv4;

pub const DISCOVERY_PORT: u16 = 48443;
pub const DISCOVERY_MAGIC: &str = "SHARDLOCK_PEER_V1";
const PEER_TTL_SECS: u64 = 25;

#[derive(Debug, Clone)]
pub struct LocalDeviceIdentity {
    pub device_id: String,
    pub device_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerDeviceInfo {
    pub device_id: String,
    pub device_name: String,
    pub url: String,
    pub version: String,
    pub is_self: bool,
    pub online: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerBeacon {
    pub magic: String,
    pub device_id: String,
    pub device_name: String,
    pub port: u16,
    pub version: String,
}

#[derive(Debug, Clone)]
pub struct StoredPeer {
    pub device_id: String,
    pub device_name: String,
    pub ip: String,
    pub port: u16,
    pub version: String,
    pub last_seen: Instant,
    pub manual: bool,
}

pub type PeerRegistry = Arc<RwLock<HashMap<String, StoredPeer>>>;

/// Computes a stable identity for the current machine using computer name and account context.
pub fn local_device_identity() -> LocalDeviceIdentity {
    let raw_name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "ShardLock-PC".to_string());
    let device_name = {
        let trimmed = raw_name.trim();
        if trimmed.is_empty() {
            "ShardLock-PC".to_string()
        } else {
            trimmed.to_string()
        }
    };

    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    let user = std::env::var("USERNAME").unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(device_name.as_bytes());
    hasher.update(b"|");
    hasher.update(domain.as_bytes());
    hasher.update(b"|");
    hasher.update(user.as_bytes());
    let hex_hash = hex::encode(hasher.finalize());
    let short = &hex_hash[..12];

    LocalDeviceIdentity {
        device_id: format!("sl-{short}"),
        device_name,
    }
}

pub fn build_beacon_bytes(identity: &LocalDeviceIdentity, port: u16) -> Vec<u8> {
    let beacon = PeerBeacon {
        magic: DISCOVERY_MAGIC.to_string(),
        device_id: identity.device_id.clone(),
        device_name: identity.device_name.clone(),
        port,
        version: APP_VERSION.to_string(),
    };
    serde_json::to_vec(&beacon).unwrap_or_default()
}

pub fn parse_beacon(bytes: &[u8]) -> Option<PeerBeacon> {
    let beacon: PeerBeacon = serde_json::from_slice(bytes).ok()?;
    if beacon.magic != DISCOVERY_MAGIC
        || beacon.device_id.trim().is_empty()
        || beacon.device_name.trim().is_empty()
        || beacon.port == 0
    {
        return None;
    }
    Some(beacon)
}

/// Validates and parses a user-supplied IPv4 or `.local` hostname (optionally with `http://` and `:port`).
pub fn sanitize_peer_target(raw: &str, default_port: u16) -> Option<(String, u16)> {
    let mut cleaned = raw.trim();
    if cleaned.is_empty() {
        return None;
    }
    if let Some(rest) = cleaned.strip_prefix("http://") {
        cleaned = rest;
    } else if let Some(rest) = cleaned.strip_prefix("https://") {
        cleaned = rest;
    }
    if let Some((before_slash, _)) = cleaned.split_once('/') {
        cleaned = before_slash;
    }
    cleaned = cleaned.trim();
    if cleaned.is_empty() {
        return None;
    }

    let (host, port) = if let Some((h, p)) = cleaned.rsplit_once(':') {
        let parsed_port = p.parse::<u16>().ok()?;
        if parsed_port == 0 {
            return None;
        }
        (h.trim(), parsed_port)
    } else {
        (cleaned, default_port)
    };

    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        if is_usable_lan_ipv4(IpAddr::V4(v4)) {
            return Some((v4.to_string(), port));
        }
        return None;
    }

    let lower = host.to_ascii_lowercase();
    if lower.ends_with(".local")
        && lower.len() > ".local".len()
        && lower
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Some((lower, port));
    }

    None
}

#[allow(clippy::too_many_arguments)]
pub async fn upsert_discovered_peer(
    peers: &PeerRegistry,
    self_id: &str,
    device_id: String,
    device_name: String,
    ip: String,
    port: u16,
    version: String,
    manual: bool,
) {
    if device_id.trim().is_empty() || device_id == self_id {
        return;
    }

    let mut guard = peers.write().await;
    let preserve_manual = guard
        .get(&device_id)
        .map(|existing| existing.manual)
        .unwrap_or(false);
    guard.insert(
        device_id.clone(),
        StoredPeer {
            device_id,
            device_name,
            ip,
            port,
            version,
            last_seen: Instant::now(),
            manual: manual || preserve_manual,
        },
    );
}

pub async fn list_peers(state: &ServiceRuntimeState) -> Vec<PeerDeviceInfo> {
    let self_url = state.active_dashboard_url.read().await.clone();
    let mut out = vec![PeerDeviceInfo {
        device_id: state.device_identity.device_id.clone(),
        device_name: state.device_identity.device_name.clone(),
        url: self_url.clone(),
        version: APP_VERSION.to_string(),
        is_self: true,
        online: true,
    }];

    let mut remote: Vec<StoredPeer> = {
        let mut guard = state.peers.write().await;
        guard.retain(|_, p| p.manual || p.last_seen.elapsed().as_secs() <= PEER_TTL_SECS);
        guard.values().cloned().collect()
    };

    remote.sort_by(|a, b| {
        a.device_name
            .to_ascii_lowercase()
            .cmp(&b.device_name.to_ascii_lowercase())
            .then_with(|| a.device_id.cmp(&b.device_id))
    });

    let mut seen_ids = HashSet::from([state.device_identity.device_id.clone()]);
    let mut seen_urls = HashSet::from([self_url]);

    for peer in remote {
        let url = format!("http://{}:{}", peer.ip, peer.port);
        if seen_ids.contains(&peer.device_id) || seen_urls.contains(&url) {
            continue;
        }
        seen_ids.insert(peer.device_id.clone());
        seen_urls.insert(url.clone());

        out.push(PeerDeviceInfo {
            device_id: peer.device_id,
            device_name: peer.device_name,
            url,
            version: peer.version,
            is_self: false,
            online: true,
        });
    }

    out
}

pub async fn probe_and_add_peer(
    state: &ServiceRuntimeState,
    raw_host: &str,
) -> Result<PeerDeviceInfo, String> {
    let Some((host, port)) = sanitize_peer_target(raw_host, WEB_PORT) else {
        return Err("Enter a valid LAN IPv4 address or .local hostname (e.g. 192.168.1.120).".to_string());
    };

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(2000))
        .build()
        .map_err(|e| format!("Failed to initialize HTTP probe client: {e}"))?;

    let health_url = format!("http://{host}:{port}/api/health");
    let resp = client
        .get(&health_url)
        .send()
        .await
        .map_err(|e| format!("Could not connect to {host}:{port}: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("Device at {host}:{port} returned HTTP {}", resp.status()));
    }

    let json: serde_json::Value = resp
        .json()
        .await
        .map_err(|_| format!("Device at {host}:{port} is not a ShardLock instance."))?;

    if json.get("service").and_then(|v| v.as_str()) != Some("shardlock") {
        return Err(format!("Endpoint at {host}:{port} is not ShardLock."));
    }

    let device_id = json
        .get("deviceId")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("manual-{host}-{port}"));

    if device_id == state.device_identity.device_id {
        return Err("That address belongs to this PC.".to_string());
    }

    let device_name = json
        .get("deviceName")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| host.clone());

    let version = json
        .get("version")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| "unknown".to_string());

    upsert_discovered_peer(
        &state.peers,
        &state.device_identity.device_id,
        device_id.clone(),
        device_name.clone(),
        host.clone(),
        port,
        version.clone(),
        true,
    )
    .await;

    Ok(PeerDeviceInfo {
        device_id,
        device_name,
        url: format!("http://{host}:{port}"),
        version,
        is_self: false,
        online: true,
    })
}

pub async fn run_lan_discovery(state: ServiceRuntimeState) {
    let identity = state.device_identity.clone();
    tokio::spawn(async move {
        let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
            warn!("Failed to bind UDP broadcaster socket for LAN discovery");
            return;
        };
        if let Err(e) = sock.set_broadcast(true) {
            warn!(error = %e, "Failed to enable UDP broadcast for LAN discovery");
            return;
        }
        let target = format!("255.255.255.255:{DISCOVERY_PORT}");
        loop {
            let payload = build_beacon_bytes(&identity, WEB_PORT);
            let _ = sock.send_to(&payload, &target).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });

    let listener = match UdpSocket::bind(("0.0.0.0", DISCOVERY_PORT)).await {
        Ok(sock) => sock,
        Err(e) => {
            warn!(port = DISCOVERY_PORT, error = %e, "UDP LAN discovery listener unavailable");
            return;
        }
    };

    info!(port = DISCOVERY_PORT, "LAN multi-device discovery listener started");
    let mut buf = [0u8; 1024];
    loop {
        let Ok((len, src)) = listener.recv_from(&mut buf).await else {
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        };
        if !is_usable_lan_ipv4(src.ip()) {
            continue;
        }
        if let Some(beacon) = parse_beacon(&buf[..len]) {
            upsert_discovered_peer(
                &state.peers,
                &state.device_identity.device_id,
                beacon.device_id,
                beacon.device_name,
                src.ip().to_string(),
                beacon.port,
                beacon.version,
                false,
            )
            .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        build_beacon_bytes, parse_beacon, sanitize_peer_target, LocalDeviceIdentity, PeerBeacon,
    };

    #[test]
    fn beacon_round_trips_and_rejects_wrong_magic() {
        let identity = LocalDeviceIdentity {
            device_id: "sl-abc123def456".to_string(),
            device_name: "KIDS-PC".to_string(),
        };
        let bytes = build_beacon_bytes(&identity, 8443);
        let parsed = parse_beacon(&bytes).expect("valid beacon should parse");
        assert_eq!(parsed.device_id, "sl-abc123def456");
        assert_eq!(parsed.device_name, "KIDS-PC");
        assert_eq!(parsed.port, 8443);

        let bad = serde_json::to_vec(&PeerBeacon {
            magic: "OTHER_MAGIC".to_string(),
            device_id: "sl-abc".to_string(),
            device_name: "PC".to_string(),
            port: 8443,
            version: "0.1.3".to_string(),
        })
        .unwrap();
        assert!(parse_beacon(&bad).is_none());
    }

    #[test]
    fn sanitize_peer_target_parses_ip_url_and_rejects_bad_input() {
        assert_eq!(
            sanitize_peer_target("192.168.1.42", 8443),
            Some(("192.168.1.42".to_string(), 8443))
        );
        assert_eq!(
            sanitize_peer_target("http://192.168.1.42:9000/overview", 8443),
            Some(("192.168.1.42".to_string(), 9000))
        );
        assert_eq!(
            sanitize_peer_target("http://kids-pc.local:8443", 8443),
            Some(("kids-pc.local".to_string(), 8443))
        );
        assert_eq!(sanitize_peer_target("127.0.0.1", 8443), None);
        assert_eq!(sanitize_peer_target("169.254.1.10", 8443), None);
        assert_eq!(sanitize_peer_target("evil.com;calc", 8443), None);
    }
}
