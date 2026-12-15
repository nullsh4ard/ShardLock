use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::UNIX_EPOCH;

use sha2::{Digest, Sha256};
use shardlock_core::models::AppRule;

#[derive(Debug, Clone, Default)]
pub struct ExecutableFingerprint {
    pub sha256: Option<String>,
    pub original_filename: Option<String>,
    pub product_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    path: String,
    size: u64,
    modified_secs: u64,
}

#[derive(Default)]
pub struct FingerprintCache {
    entries: HashMap<CacheKey, ExecutableFingerprint>,
}

impl FingerprintCache {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    pub fn inspect(&mut self, exe_path: &str) -> ExecutableFingerprint {
        let meta = match std::fs::metadata(exe_path) {
            Ok(m) => m,
            Err(_) => return ExecutableFingerprint::default(),
        };
        let modified_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let key = CacheKey {
            path: exe_path.to_ascii_lowercase(),
            size: meta.len(),
            modified_secs,
        };

        if let Some(cached) = self.entries.get(&key) {
            return cached.clone();
        }

        // Prevent unbounded memory growth over long uptimes.
        if self.entries.len() > 1024 {
            self.entries.clear();
        }

        let fp = compute_fingerprint(Path::new(exe_path));
        self.entries.insert(key, fp.clone());
        fp
    }
}

pub fn compute_fingerprint(path: &Path) -> ExecutableFingerprint {
    let sha256 = compute_sha256(path);
    let (original_filename, product_name) = read_pe_version_info(path);
    ExecutableFingerprint {
        sha256,
        original_filename,
        product_name,
    }
}

fn compute_sha256(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

#[cfg(windows)]
fn read_pe_version_info(path: &Path) -> (Option<String>, Option<String>) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::ptr;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
    };

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct LangAndCodePage {
        language: u16,
        code_page: u16,
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    let path_wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut handle = 0u32;
        let size = GetFileVersionInfoSizeW(path_wide.as_ptr(), &mut handle);
        if size == 0 {
            return (None, None);
        }

        let mut data = vec![0u8; size as usize];
        if GetFileVersionInfoW(path_wide.as_ptr(), 0, size, data.as_mut_ptr() as *mut _) == 0 {
            return (None, None);
        }

        let trans_query = wide(r"\VarFileInfo\Translation");
        let mut trans_ptr: *mut std::ffi::c_void = ptr::null_mut();
        let mut trans_len: u32 = 0;

        let (lang, cp) = if VerQueryValueW(
            data.as_ptr() as *const _,
            trans_query.as_ptr(),
            &mut trans_ptr,
            &mut trans_len,
        ) != 0
            && !trans_ptr.is_null()
            && trans_len as usize >= std::mem::size_of::<LangAndCodePage>()
        {
            let first = *(trans_ptr as *const LangAndCodePage);
            (first.language, first.code_page)
        } else {
            (0x0409, 0x04B0)
        };

        let query_str = |field: &str| -> Option<String> {
            let sub = wide(&format!(r"\StringFileInfo\{lang:04x}{cp:04x}\{field}"));
            let mut val_ptr: *mut std::ffi::c_void = ptr::null_mut();
            let mut val_len: u32 = 0;
            if VerQueryValueW(
                data.as_ptr() as *const _,
                sub.as_ptr(),
                &mut val_ptr,
                &mut val_len,
            ) != 0
                && !val_ptr.is_null()
                && val_len > 1
            {
                let slice = std::slice::from_raw_parts(val_ptr as *const u16, val_len as usize);
                let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
                let text = std::ffi::OsString::from_wide(&slice[..end])
                    .to_string_lossy()
                    .trim()
                    .to_string();
                if !text.is_empty() {
                    return Some(text);
                }
            }
            None
        };

        (query_str("OriginalFilename"), query_str("ProductName"))
    }
}

#[cfg(not(windows))]
fn read_pe_version_info(_path: &Path) -> (Option<String>, Option<String>) {
    (None, None)
}

/// Matches a running process against configured `AppRule` entries by:
/// 1) executable path, 2) SHA-256 hash, or 3) PE Version Info (`OriginalFilename` / `ProductName`).
/// This ensures renaming an `.exe` or running from a USB drive cannot bypass limits.
pub fn match_app_rule<'a>(
    rules: &'a [AppRule],
    exe_path: &str,
    sha256: Option<&str>,
    original_filename: Option<&str>,
    product_name: Option<&str>,
) -> Option<&'a AppRule> {
    rules.iter().find(|rule| {
        if !rule.executable_path.is_empty()
            && !exe_path.is_empty()
            && rule.executable_path.eq_ignore_ascii_case(exe_path)
        {
            return true;
        }
        if let (Some(rule_hash), Some(proc_hash)) = (rule.sha256.as_deref(), sha256) {
            if !rule_hash.is_empty() && rule_hash.eq_ignore_ascii_case(proc_hash) {
                return true;
            }
        }
        if let (Some(rule_orig), Some(proc_orig)) =
            (rule.original_filename.as_deref(), original_filename)
        {
            if !rule_orig.is_empty() && rule_orig.eq_ignore_ascii_case(proc_orig) {
                return true;
            }
        }
        if let (Some(rule_prod), Some(proc_prod)) = (rule.product_name.as_deref(), product_name) {
            if !rule_prod.is_empty() && rule_prod.eq_ignore_ascii_case(proc_prod) {
                return true;
            }
        }
        false
    })
}

#[cfg(test)]
mod tests {
    use super::match_app_rule;
    use shardlock_core::models::AppRule;

    fn sample_rule() -> AppRule {
        AppRule {
            id: 1,
            display_name: "Minecraft".to_string(),
            executable_path: r"C:\Games\Minecraft.exe".to_string(),
            sha256: Some("deadbeef12345678".to_string()),
            original_filename: Some("Minecraft.exe".to_string()),
            product_name: Some("Minecraft Launcher".to_string()),
            daily_limit_minutes: Some(60),
            used_seconds_today: 0,
            blocked: false,
        }
    }

    #[test]
    fn matches_by_path_hash_or_pe_metadata() {
        let rules = vec![sample_rule()];

        // 1. Exact path match
        assert!(match_app_rule(&rules, r"c:\games\minecraft.exe", None, None, None).is_some());

        // 2. Renamed .exe on USB drive matched via SHA-256
        assert!(
            match_app_rule(&rules, r"E:\USB\homework.exe", Some("DEADBEEF12345678"), None, None)
                .is_some()
        );

        // 3. Different path/hash matched via PE OriginalFilename
        assert!(
            match_app_rule(&rules, r"D:\Temp\totally_safe.exe", None, Some("Minecraft.exe"), None)
                .is_some()
        );

        // 4. Matched via PE ProductName
        assert!(
            match_app_rule(&rules, r"D:\Temp\app.exe", None, None, Some("Minecraft Launcher"))
                .is_some()
        );

        // 5. Unrelated executable does not match
        assert!(
            match_app_rule(&rules, r"C:\Windows\notepad.exe", Some("0000"), Some("NOTEPAD.EXE"), Some("Notepad"))
                .is_none()
        );
    }
}
