use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::UdpSocket;
use tracing::{info, warn};

use shardlock_core::db::Database;

/// Disables DNS-over-HTTPS (DoH) via Windows Registry policies for Chrome, Edge, and Firefox
/// so browser traffic cannot bypass local DNS filtering.
#[cfg(windows)]
pub fn enforce_doh_disable_policies() -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE,
        REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    unsafe fn set_reg_sz(subkey: &str, name: &str, value: &str) -> bool {
        let wide_sub = to_wide(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_sub.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            ptr::null(),
            &mut hkey,
            ptr::null_mut(),
        );
        if rc != ERROR_SUCCESS {
            return false;
        }
        let wide_name = to_wide(name);
        let wide_val = to_wide(value);
        let byte_len = (wide_val.len() * 2) as u32;
        let set_rc = RegSetValueExW(
            hkey,
            wide_name.as_ptr(),
            0,
            REG_SZ,
            wide_val.as_ptr() as *const u8,
            byte_len,
        );
        RegCloseKey(hkey);
        set_rc == ERROR_SUCCESS
    }

    unsafe fn set_reg_dword(subkey: &str, name: &str, value: u32) -> bool {
        let wide_sub = to_wide(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_sub.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            ptr::null(),
            &mut hkey,
            ptr::null_mut(),
        );
        if rc != ERROR_SUCCESS {
            return false;
        }
        let wide_name = to_wide(name);
        let bytes = value.to_le_bytes();
        let set_rc = RegSetValueExW(
            hkey,
            wide_name.as_ptr(),
            0,
            REG_DWORD,
            bytes.as_ptr(),
            bytes.len() as u32,
        );
        RegCloseKey(hkey);
        set_rc == ERROR_SUCCESS
    }

    unsafe {
        let chrome_ok = set_reg_sz(
            r"SOFTWARE\Policies\Google\Chrome",
            "DnsOverHttpsMode",
            "off",
        );
        let edge_ok = set_reg_sz(
            r"SOFTWARE\Policies\Microsoft\Edge",
            "DnsOverHttpsMode",
            "off",
        );
        let firefox_ok = set_reg_dword(
            r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS",
            "Enabled",
            0,
        );
        chrome_ok || edge_ok || firefox_ok
    }
}

#[cfg(not(windows))]
pub fn enforce_doh_disable_policies() -> bool {
    false
}

/// Windows Filtering Platform (WFP) guard blocking outbound DNS (ports 53 & 853)
/// for all processes except `shardlock-service.exe`.
pub struct WfpDnsGuard {
    #[cfg(windows)]
    engine_handle: isize,
    active: bool,
}

impl WfpDnsGuard {
    pub fn activate() -> Self {
        #[cfg(windows)]
        {
            match win_wfp::install_dns_filters() {
                Ok(handle) => {
                    info!("WFP outbound DNS (53/853) filter installed");
                    Self {
                        engine_handle: handle,
                        active: true,
                    }
                }
                Err(msg) => {
                    warn!(reason = %msg, "WFP DNS filter inactive (requires Administrator/SYSTEM privileges)");
                    Self {
                        engine_handle: 0,
                        active: false,
                    }
                }
            }
        }
        #[cfg(not(windows))]
        {
            Self { active: false }
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }
}

impl Drop for WfpDnsGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        if self.engine_handle != 0 {
            unsafe {
                windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmEngineClose0(
                    self.engine_handle as _,
                );
            }
        }
    }
}

#[cfg(windows)]
mod win_wfp {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFreeMemory0,
        FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FWPM_ACTION0, FWPM_DISPLAY_DATA0,
        FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0,
        FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_REMOTE_PORT, FWP_ACTION_BLOCK,
        FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_EMPTY, FWP_MATCH_EQUAL,
        FWP_UINT16,
    };

    const SUBLAYER_GUID: GUID = GUID {
        data1: 0x6f2d8c91,
        data2: 0x4123,
        data3: 0x4b5c,
        data4: [0x9a, 0x11, 0x73, 0x44, 0x55, 0x66, 0x77, 0x88],
    };

    pub fn install_dns_filters() -> Result<isize, String> {
        unsafe {
            let mut session: FWPM_SESSION0 = std::mem::zeroed();
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;

            let mut engine: HANDLE = ptr::null_mut();
            let open_rc = FwpmEngineOpen0(
                ptr::null(),
                10, // RPC_C_AUTHN_WINNT
                ptr::null(),
                &session,
                &mut engine,
            );
            if open_rc != ERROR_SUCCESS || engine.is_null() {
                return Err(format!("FwpmEngineOpen0 error {open_rc:#x}"));
            }

            let mut sublayer_name: Vec<u16> = OsStr::new("ShardLock DNS Guard Sublayer")
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            let mut sublayer: FWPM_SUBLAYER0 = std::mem::zeroed();
            sublayer.subLayerKey = SUBLAYER_GUID;
            sublayer.displayData = FWPM_DISPLAY_DATA0 {
                name: sublayer_name.as_mut_ptr(),
                description: ptr::null_mut(),
            };
            sublayer.weight = u16::MAX;
            let _ = FwpmSubLayerAdd0(engine, &sublayer, ptr::null_mut());

            // Obtain current shardlock-service.exe appId so the service itself can query upstream DNS.
            let exe_path = std::env::current_exe().map_err(|e| e.to_string())?;
            let exe_wide: Vec<u16> = exe_path
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            let mut app_id: *mut FWP_BYTE_BLOB = ptr::null_mut();
            let app_rc = FwpmGetAppIdFromFileName0(exe_wide.as_ptr(), &mut app_id);
            if app_rc != ERROR_SUCCESS || app_id.is_null() {
                FwpmEngineClose0(engine);
                return Err(format!("FwpmGetAppIdFromFileName0 error {app_rc:#x}"));
            }

            let layers = [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ];
            let ports = [53_u16, 853_u16];

            for layer in layers {
                for port in ports {
                    add_port_filter(engine, layer, port, FWP_ACTION_BLOCK, None)?;
                    add_port_filter(engine, layer, port, FWP_ACTION_PERMIT, Some(app_id))?;
                }
            }

            FwpmFreeMemory0(&mut app_id as *mut *mut FWP_BYTE_BLOB as *mut *mut _);
            Ok(engine as isize)
        }
    }

    unsafe fn add_port_filter(
        engine: HANDLE,
        layer: GUID,
        port: u16,
        action_type: u32,
        permit_app_id: Option<*mut FWP_BYTE_BLOB>,
    ) -> Result<(), String> {
        let mut name: Vec<u16> = OsStr::new(if action_type == FWP_ACTION_PERMIT {
            "ShardLock Permit Service DNS"
        } else {
            "ShardLock Block Direct DNS"
        })
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

        let mut conditions: [FWPM_FILTER_CONDITION0; 2] = std::mem::zeroed();
        conditions[0].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
        conditions[0].matchType = FWP_MATCH_EQUAL;
        conditions[0].conditionValue.r#type = FWP_UINT16;
        conditions[0].conditionValue.Anonymous.uint16 = port;

        let cond_count = if let Some(app_blob) = permit_app_id {
            conditions[1].fieldKey = FWPM_CONDITION_ALE_APP_ID;
            conditions[1].matchType = FWP_MATCH_EQUAL;
            conditions[1].conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
            conditions[1].conditionValue.Anonymous.byteBlob = app_blob;
            2
        } else {
            1
        };

        let mut filter: FWPM_FILTER0 = std::mem::zeroed();
        filter.displayData = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: ptr::null_mut(),
        };
        filter.layerKey = layer;
        filter.subLayerKey = SUBLAYER_GUID;
        filter.weight.r#type = FWP_EMPTY;
        filter.numFilterConditions = cond_count;
        filter.filterCondition = conditions.as_mut_ptr();
        filter.action = FWPM_ACTION0 {
            r#type: action_type,
            Anonymous: std::mem::zeroed(),
        };

        let mut filter_id = 0u64;
        let rc = FwpmFilterAdd0(engine, &filter, ptr::null_mut(), &mut filter_id);
        if rc != ERROR_SUCCESS {
            return Err(format!("FwpmFilterAdd0 error {rc:#x}"));
        }
        Ok(())
    }
}

/// Runs a local UDP DNS proxy that blocks disallowed domains with NXDOMAIN
/// and forwards permitted lookups to upstream DNS.
pub async fn run_local_dns_proxy(db: Database, upstream: String) {
    let bind_addr = "127.0.0.1:15353";
    let socket = match UdpSocket::bind(bind_addr).await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            warn!(addr = bind_addr, error = %e, "Could not bind local DNS proxy socket");
            return;
        }
    };
    info!(addr = bind_addr, upstream = %upstream, "Local DNS filtering proxy listening");

    let mut buf = [0u8; 1500];
    loop {
        let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
            continue;
        };
        if len < 12 {
            continue;
        }
        let packet = buf[..len].to_vec();
        let sock_clone = Arc::clone(&socket);
        let db_clone = db.clone();
        let upstream_clone = upstream.clone();

        tokio::spawn(async move {
            if let Some(qname) = extract_dns_qname(&packet) {
                if is_domain_blocked(&db_clone, &qname) {
                    let nx = build_nxdomain_response(&packet);
                    let _ = sock_clone.send_to(&nx, peer).await;
                    return;
                }
            }
            if let Ok(resp) = forward_dns_query(&packet, &upstream_clone).await {
                let _ = sock_clone.send_to(&resp, peer).await;
            }
        });
    }
}

fn is_domain_blocked(db: &Database, qname: &str) -> bool {
    let normalized = qname.trim_end_matches('.').to_ascii_lowercase();
    let Ok(rules) = db.list_domain_rules() else {
        return false;
    };
    rules.iter().any(|r| {
        let blocked_over_limit = r
            .daily_limit_minutes
            .map(|m| r.used_seconds_today >= u64::from(m) * 60)
            .unwrap_or(false);
        if !r.blocked && !blocked_over_limit {
            return false;
        }
        let rule_dom = r.domain.trim_start_matches("*.").to_ascii_lowercase();
        normalized == rule_dom || normalized.ends_with(&format!(".{rule_dom}"))
    })
}

fn extract_dns_qname(packet: &[u8]) -> Option<String> {
    let mut idx = 12;
    let mut labels = Vec::new();
    while idx < packet.len() {
        let label_len = packet[idx] as usize;
        if label_len == 0 {
            break;
        }
        if label_len & 0xC0 == 0xC0 {
            break;
        }
        idx += 1;
        if idx + label_len > packet.len() {
            return None;
        }
        let label = String::from_utf8_lossy(&packet[idx..idx + label_len]).to_string();
        labels.push(label);
        idx += label_len;
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

fn build_nxdomain_response(query: &[u8]) -> Vec<u8> {
    let mut resp = query.to_vec();
    if resp.len() >= 12 {
        // QR = 1, keep RD bit, RCODE = 3 (NXDOMAIN)
        resp[2] = (resp[2] & 0x01) | 0x81;
        resp[3] = 0x83;
        // ANCOUNT/NSCOUNT/ARCOUNT = 0
        resp[6..12].fill(0);
    }
    resp
}

async fn forward_dns_query(packet: &[u8], upstream: &str) -> Result<Vec<u8>, std::io::Error> {
    let target: SocketAddr = upstream
        .parse()
        .unwrap_or_else(|_| "1.1.1.1:53".parse().expect("valid fallback"));
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.send_to(packet, target).await?;
    let mut resp = vec![0u8; 1500];
    let (n, _) =
        tokio::time::timeout(std::time::Duration::from_secs(2), sock.recv_from(&mut resp)).await??;
    resp.truncate(n);
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::{build_nxdomain_response, extract_dns_qname};

    #[test]
    fn extracts_qname_and_builds_nxdomain_for_tiktok() {
        // Minimal RFC 1035 DNS query for "tiktok.com" (Type A, Class IN)
        let query: Vec<u8> = vec![
            0x12, 0x34, // ID
            0x01, 0x00, // Flags: standard query, RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // AN/NS/AR = 0
            6, b't', b'i', b'k', b't', b'o', b'k',
            3, b'c', b'o', b'm',
            0, // root label
            0x00, 0x01, 0x00, 0x01, // QTYPE=A, QCLASS=IN
        ];

        assert_eq!(extract_dns_qname(&query).as_deref(), Some("tiktok.com"));

        let resp = build_nxdomain_response(&query);
        assert_eq!(&resp[0..2], &[0x12, 0x34]); // transaction ID preserved
        assert_eq!(resp[2] & 0x80, 0x80); // QR=1 (response)
        assert_eq!(resp[3] & 0x0F, 3); // RCODE=3 (NXDOMAIN)
        assert_eq!(&resp[6..12], &[0u8; 6]); // zero answers
    }
}
