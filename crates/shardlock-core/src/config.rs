use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::remote_crypto::generate_pairing_code;
use crate::{DATA_DIR, DEFAULT_RELAY_URL, DEFAULT_REMOTE_WEB_URL};

fn default_true() -> bool {
    true
}

fn default_relay_url() -> String {
    DEFAULT_RELAY_URL.to_string()
}

fn default_remote_web_url() -> String {
    DEFAULT_REMOTE_WEB_URL.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedConfig {
    pub service_id: String,
    pub mdns_hostname: String,
    pub dns_upstream: String,
    pub last_ntp_offset_ms: Option<i64>,
    pub safe_uninstall_authorized_until_epoch: Option<i64>,
    #[serde(default = "default_true")]
    pub remote_enabled: bool,
    #[serde(default)]
    pub pairing_code: String,
    #[serde(default = "default_relay_url")]
    pub relay_url: String,
    #[serde(default = "default_remote_web_url")]
    pub remote_web_url: String,
    #[serde(default)]
    pub remote_key_hex: Option<String>,
}

impl Default for EncryptedConfig {
    fn default() -> Self {
        Self {
            service_id: "ShardLockService".to_string(),
            mdns_hostname: "shardlock.local".to_string(),
            dns_upstream: "1.1.1.1:53".to_string(),
            last_ntp_offset_ms: None,
            safe_uninstall_authorized_until_epoch: None,
            remote_enabled: true,
            pairing_code: generate_pairing_code(),
            relay_url: DEFAULT_RELAY_URL.to_string(),
            remote_web_url: DEFAULT_REMOTE_WEB_URL.to_string(),
            remote_key_hex: None,
        }
    }
}

fn is_file_writable_if_exists(path: &Path) -> bool {
    if !path.exists() {
        return true;
    }
    fs::OpenOptions::new().read(true).write(true).open(path).is_ok()
}

fn is_data_dir_usable(dir: &Path) -> bool {
    if fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(".shardlock_write_probe");
    if fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&probe)
        .is_err()
    {
        return false;
    }
    let _ = fs::remove_file(&probe);

    is_file_writable_if_exists(&dir.join("shardlock.db"))
        && is_file_writable_if_exists(&dir.join("shardlock.db-wal"))
        && is_file_writable_if_exists(&dir.join("shardlock.db-shm"))
        && is_file_writable_if_exists(&dir.join("config.dat"))
}

pub fn resolve_user_fallback_dir() -> PathBuf {
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        if !local_app_data.trim().is_empty() {
            return PathBuf::from(local_app_data).join("NullShard").join("ShardLock");
        }
    }
    std::env::temp_dir().join("NullShard").join("ShardLock")
}

/// Resolves the ShardLock data directory:
/// 1) `SHARDLOCK_DATA_DIR` override when set,
/// 2) `C:\ProgramData\NullShard\ShardLock` if directory and existing DB files are writable,
/// 3) `%LOCALAPPDATA%\NullShard\ShardLock` for standard non-admin sessions.
pub fn resolve_data_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("SHARDLOCK_DATA_DIR") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    let system_dir = PathBuf::from(DATA_DIR);
    if is_data_dir_usable(&system_dir) {
        return system_dir;
    }
    resolve_user_fallback_dir()
}

/// Ensures the data directory exists and returns the path to `shardlock.db`.
pub fn resolve_db_path() -> Result<PathBuf, CoreError> {
    let dir = resolve_data_dir();
    fs::create_dir_all(&dir)?;
    Ok(dir.join("shardlock.db"))
}

/// Returns the path to the DPAPI-protected `config.dat` file.
pub fn resolve_config_path() -> Result<PathBuf, CoreError> {
    let dir = resolve_data_dir();
    fs::create_dir_all(&dir)?;
    Ok(dir.join("config.dat"))
}

/// Encrypts bytes using Windows DPAPI (`CRYPTPROTECT_LOCAL_MACHINE`).
#[cfg(windows)]
pub fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, CoreError> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    if data.is_empty() {
        return Ok(Vec::new());
    }

    let mut input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(data.len())
            .map_err(|_| CoreError::Crypto("DPAPI input exceeds u32".to_string()))?,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &mut input,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };

    if ok == 0 {
        return Err(CoreError::Crypto(format!(
            "CryptProtectData failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let encrypted = unsafe {
        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let vec = slice.to_vec();
        LocalFree(output.pbData as _);
        vec
    };

    Ok(encrypted)
}

#[cfg(not(windows))]
pub fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, CoreError> {
    Ok(data.to_vec())
}

/// Decrypts bytes protected with Windows DPAPI.
#[cfg(windows)]
pub fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>, CoreError> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    if data.is_empty() {
        return Ok(Vec::new());
    }

    let mut input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(data.len())
            .map_err(|_| CoreError::Crypto("DPAPI input exceeds u32".to_string()))?,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &mut input,
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };

    if ok == 0 {
        return Err(CoreError::Crypto(format!(
            "CryptUnprotectData failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let plain = unsafe {
        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let vec = slice.to_vec();
        LocalFree(output.pbData as _);
        vec
    };

    Ok(plain)
}

#[cfg(not(windows))]
pub fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>, CoreError> {
    Ok(data.to_vec())
}

pub fn save_encrypted_config(path: &Path, cfg: &EncryptedConfig) -> Result<(), CoreError> {
    let json = serde_json::to_vec(cfg)?;
    let protected = dpapi_protect(&json)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, protected)?;
    Ok(())
}

pub fn load_encrypted_config(path: &Path) -> Result<EncryptedConfig, CoreError> {
    if !path.exists() {
        let defaults = EncryptedConfig::default();
        save_encrypted_config(path, &defaults)?;
        return Ok(defaults);
    }
    let raw = fs::read(path)?;
    let plain = dpapi_unprotect(&raw)?;
    let mut cfg: EncryptedConfig = serde_json::from_slice(&plain)?;
    let mut changed = false;
    if cfg.pairing_code.trim().is_empty() {
        cfg.pairing_code = generate_pairing_code();
        changed = true;
    }
    if cfg.relay_url.trim().is_empty()
        || cfg
            .relay_url
            .trim()
            .eq_ignore_ascii_case("wss://shardlock-relay.nullshard.workers.dev")
    {
        cfg.relay_url = DEFAULT_RELAY_URL.to_string();
        changed = true;
    }
    if cfg.remote_web_url.trim().is_empty() {
        cfg.remote_web_url = DEFAULT_REMOTE_WEB_URL.to_string();
        changed = true;
    }
    if changed {
        let _ = save_encrypted_config(path, &cfg);
    }
    Ok(cfg)
}
