use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ActivityReason {
    ActiveInput,
    MediaAudio,
    DisplayRequired,
    DesktopIdle,
    SelfApp,
    UserIdle,
    SessionLocked,
    Suspended,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveWindowSnapshot {
    pub process_name: String,
    pub executable_path: String,
    pub window_title: String,
    pub sha256: Option<String>,
    pub original_filename: Option<String>,
    pub product_name: Option<String>,
    pub is_counting: bool,
    pub reason: ActivityReason,
    pub audio_peak: f32,
}

impl Default for ActiveWindowSnapshot {
    fn default() -> Self {
        Self {
            process_name: "explorer.exe".to_string(),
            executable_path: String::new(),
            window_title: "Desktop".to_string(),
            sha256: None,
            original_filename: None,
            product_name: None,
            is_counting: false,
            reason: ActivityReason::DesktopIdle,
            audio_peak: 0.0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DailyLimitConfig {
    pub daily_limit_minutes: u32,
    pub bonus_minutes_today: u32,
    pub bedtime_start: Option<String>,
    pub bedtime_end: Option<String>,
    pub idle_threshold_secs: u32,
    pub audio_peak_threshold: f32,
}

impl Default for DailyLimitConfig {
    fn default() -> Self {
        Self {
            daily_limit_minutes: 120,
            bonus_minutes_today: 0,
            bedtime_start: None,
            bedtime_end: None,
            idle_threshold_secs: 60,
            audio_peak_threshold: 0.001,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRule {
    pub id: i64,
    pub display_name: String,
    pub executable_path: String,
    pub sha256: Option<String>,
    pub original_filename: Option<String>,
    pub product_name: Option<String>,
    pub daily_limit_minutes: Option<u32>,
    pub used_seconds_today: u64,
    pub blocked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewAppRule {
    pub id: Option<i64>,
    pub display_name: String,
    pub executable_path: String,
    pub sha256: Option<String>,
    pub original_filename: Option<String>,
    pub product_name: Option<String>,
    pub daily_limit_minutes: Option<u32>,
    pub blocked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainRule {
    pub id: i64,
    pub domain: String,
    pub daily_limit_minutes: Option<u32>,
    pub used_seconds_today: u64,
    pub blocked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewDomainRule {
    pub id: Option<i64>,
    pub domain: String,
    pub daily_limit_minutes: Option<u32>,
    pub blocked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TimeRequestStatus {
    Pending,
    Approved,
    Denied,
}

impl TimeRequestStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
        }
    }

    pub fn from_db(value: &str) -> Self {
        match value {
            "approved" => Self::Approved,
            "denied" => Self::Denied,
            _ => Self::Pending,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimeRequest {
    pub id: i64,
    pub requested_minutes: u32,
    pub reason: String,
    pub target_app: Option<String>,
    pub status: TimeRequestStatus,
    pub created_at: String,
    pub resolved_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityStatus {
    pub service_running: bool,
    pub watchdog_running: bool,
    pub monotonic_clock_ok: bool,
    pub ntp_offset_ms: Option<i64>,
    pub ntp_synced: bool,
    pub wfp_dns_filter_active: bool,
    pub doh_policies_enforced: bool,
    pub isolated_desktop_ready: bool,
    pub ntfs_acl_protected: bool,
    pub safe_mode_registered: bool,
}

impl Default for SecurityStatus {
    fn default() -> Self {
        Self {
            service_running: false,
            watchdog_running: false,
            monotonic_clock_ok: true,
            ntp_offset_ms: None,
            ntp_synced: false,
            wfp_dns_filter_active: false,
            doh_policies_enforced: false,
            isolated_desktop_ready: false,
            ntfs_acl_protected: false,
            safe_mode_registered: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeenApp {
    pub process_name: String,
    pub display_name: String,
    pub executable_path: String,
    pub sha256: Option<String>,
    pub original_filename: Option<String>,
    pub product_name: Option<String>,
    pub used_seconds_today: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum UpdateMode {
    Auto,
    #[default]
    Ask,
}

impl UpdateMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Ask => "ask",
        }
    }

    pub fn from_db(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Self::Auto,
            _ => Self::Ask,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DashboardState {
    pub used_seconds_today: u64,
    pub daily_limit_seconds: u64,
    pub bonus_seconds_today: u64,
    pub remaining_seconds: u64,
    pub is_locked: bool,
    pub lock_reason: Option<String>,
    pub active_window: ActiveWindowSnapshot,
    pub security: SecurityStatus,
    pub pending_requests_count: u32,
    pub local_urls: Vec<String>,
    pub update_mode: UpdateMode,
    pub update_info: Option<UpdateCheckResult>,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PinVerifyResult {
    pub valid: bool,
    pub remaining_attempts: u32,
    pub locked_until_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub download_url: Option<String>,
    pub release_notes: Option<String>,
    pub published_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteAccessStatus {
    pub enabled: bool,
    pub connected: bool,
    pub connected_clients: u32,
    pub pairing_code: String,
    pub qr_url: String,
    pub relay_url: String,
    pub remote_web_url: String,
    pub key_ready: bool,
    pub last_error: Option<String>,
}
