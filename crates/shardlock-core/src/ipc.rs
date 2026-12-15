use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::models::{DailyLimitConfig, NewAppRule, NewDomainRule, UpdateMode};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", content = "payload", rename_all = "camelCase")]
pub enum IpcRequest {
    GetDashboard,
    GetDailyLimitConfig,
    ListSeenApps,
    VerifyPin {
        pin: String,
    },
    ChangePin {
        current_pin: String,
        new_pin: String,
    },
    UpdateDailyLimit {
        pin: String,
        config: DailyLimitConfig,
    },
    GrantBonusMinutes {
        pin: String,
        minutes: u32,
    },
    LockNow {
        pin: String,
    },
    ListAppRules,
    UpsertAppRule {
        pin: String,
        rule: NewAppRule,
    },
    DeleteAppRule {
        pin: String,
        id: i64,
    },
    ListDomainRules,
    UpsertDomainRule {
        pin: String,
        rule: NewDomainRule,
    },
    DeleteDomainRule {
        pin: String,
        id: i64,
    },
    ListTimeRequests,
    CreateTimeRequest {
        requested_minutes: u32,
        reason: String,
        target_app: Option<String>,
    },
    ResolveTimeRequest {
        pin: String,
        id: i64,
        approve: bool,
    },
    UnlockDesktop {
        pin: String,
    },
    PrepareSafeUninstall {
        pin: String,
    },
    SetUpdateMode {
        pin: String,
        mode: UpdateMode,
    },
    CheckUpdatesNow,
    InstallUpdateNow {
        pin: Option<String>,
        silent: bool,
    },
    GetRemoteStatus,
    RegeneratePairingCode {
        pin: String,
    },
    UpdateRemoteSettings {
        pin: String,
        enabled: bool,
        relay_url: String,
        remote_web_url: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum IpcResponse {
    Ok { data: serde_json::Value },
    Error { code: String, message: String },
}

impl IpcResponse {
    pub fn ok<T: Serialize>(value: &T) -> Result<Self, CoreError> {
        Ok(Self::Ok {
            data: serde_json::to_value(value)?,
        })
    }

    pub fn err(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Error {
            code: code.into(),
            message: message.into(),
        }
    }
}

pub fn encode_line<T: Serialize>(value: &T) -> Result<String, CoreError> {
    let mut line = serde_json::to_string(value)?;
    line.push('\n');
    Ok(line)
}

pub fn decode_line<T: for<'de> Deserialize<'de>>(line: &str) -> Result<T, CoreError> {
    serde_json::from_str(line.trim()).map_err(CoreError::Serialization)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_ipc_messages() {
        let req = IpcRequest::VerifyPin {
            pin: "0000".to_string(),
        };
        let encoded = encode_line(&req).expect("encode");
        let decoded: IpcRequest = decode_line(&encoded).expect("decode");
        match decoded {
            IpcRequest::VerifyPin { pin } => assert_eq!(pin, "0000"),
            _ => panic!("unexpected variant"),
        }
    }
}
