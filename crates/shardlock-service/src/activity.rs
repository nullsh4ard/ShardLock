use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use shardlock_core::models::{ActiveWindowSnapshot, ActivityReason};

use crate::fingerprint::FingerprintCache;

#[derive(Debug, Default)]
pub struct SessionStateFlags {
    pub session_locked: AtomicBool,
    pub system_suspended: AtomicBool,
}

impl SessionStateFlags {
    pub fn set_locked(&self, locked: bool) {
        self.session_locked.store(locked, Ordering::SeqCst);
    }

    pub fn set_suspended(&self, suspended: bool) {
        self.system_suspended.store(suspended, Ordering::SeqCst);
    }

    pub fn is_locked(&self) -> bool {
        self.session_locked.load(Ordering::SeqCst)
    }

    pub fn is_suspended(&self) -> bool {
        self.system_suspended.load(Ordering::SeqCst)
    }
}

/// Evaluates foreground window, workstation lock state, input idle time (`GetLastInputInfo`),
/// WASAPI peak audio meter, and fullscreen/media awareness.
pub fn sample_activity(
    flags: &SessionStateFlags,
    idle_threshold_secs: u32,
    audio_peak_threshold: f32,
    fingerprints: &mut FingerprintCache,
) -> (ActiveWindowSnapshot, Option<u32>) {
    if flags.is_suspended() {
        return (
            ActiveWindowSnapshot {
                process_name: "system".to_string(),
                executable_path: String::new(),
                window_title: "System Suspended".to_string(),
                sha256: None,
                original_filename: None,
                product_name: None,
                is_counting: false,
                reason: ActivityReason::Suspended,
                audio_peak: 0.0,
            },
            None,
        );
    }

    if flags.is_locked() {
        return (
            ActiveWindowSnapshot {
                process_name: "winlogon.exe".to_string(),
                executable_path: String::new(),
                window_title: "Locked Screen".to_string(),
                sha256: None,
                original_filename: None,
                product_name: None,
                is_counting: false,
                reason: ActivityReason::SessionLocked,
                audio_peak: 0.0,
            },
            None,
        );
    }

    #[cfg(windows)]
    {
        win::sample_windows_activity(idle_threshold_secs, audio_peak_threshold, fingerprints)
    }

    #[cfg(not(windows))]
    {
        let _ = (idle_threshold_secs, audio_peak_threshold, fingerprints);
        (ActiveWindowSnapshot::default(), None)
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows::core::Interface;
    use windows::Win32::Media::Audio::Endpoints::IAudioMeterInformation;
    use windows::Win32::Media::Audio::{
        eMultimedia, eRender, IAudioSessionControl, IAudioSessionControl2, IAudioSessionEnumerator,
        IAudioSessionManager2, IMMDeviceEnumerator, MMDeviceEnumerator,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_MULTITHREADED,
    };
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::StationsAndDesktops::{CloseDesktop, OpenInputDesktop};
    use windows_sys::Win32::System::SystemInformation::GetTickCount;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    use windows_sys::Win32::UI::Shell::{
        SHQueryUserNotificationState, QUNS_BUSY, QUNS_PRESENTATION_MODE,
        QUNS_RUNNING_D3D_FULL_SCREEN,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetClassNameW, GetForegroundWindow, GetWindowTextW, GetWindowThreadProcessId,
    };

    const DESKTOP_SHELL_CLASSES: &[&str] = &[
        "Progman",
        "WorkerW",
        "Shell_TrayWnd",
        "Shell_SecondaryTrayWnd",
        "NotifyIconOverflowWindow",
    ];

    const SHELL_IDLE_PROCESSES: &[&str] = &[
        "LockApp.exe",
        "SearchHost.exe",
        "StartMenuExperienceHost.exe",
        "ShellExperienceHost.exe",
    ];

    const SELF_PROCESSES: &[&str] = &["ShardLock.exe", "shardlock-desktop.exe"];

    fn is_input_desktop_locked() -> bool {
        unsafe {
            let h = OpenInputDesktop(0, 0, 0x0100);
            if h.is_null() {
                return true;
            }
            CloseDesktop(h);
            false
        }
    }

    pub fn sample_windows_activity(
        idle_threshold_secs: u32,
        audio_peak_threshold: f32,
        fingerprints: &mut FingerprintCache,
    ) -> (ActiveWindowSnapshot, Option<u32>) {
        if is_input_desktop_locked() {
            return (
                ActiveWindowSnapshot {
                    process_name: "LockApp.exe".to_string(),
                    executable_path: String::new(),
                    window_title: "Windows Lock Screen".to_string(),
                    sha256: None,
                    original_filename: None,
                    product_name: None,
                    is_counting: false,
                    reason: ActivityReason::SessionLocked,
                    audio_peak: 0.0,
                },
                None,
            );
        }

        unsafe {
            let hwnd = GetForegroundWindow();
            if hwnd.is_null() {
                return (ActiveWindowSnapshot::default(), None);
            }

            let mut class_buf = [0u16; 256];
            let class_len = GetClassNameW(hwnd, class_buf.as_mut_ptr(), class_buf.len() as i32);
            let class_name = if class_len > 0 {
                OsString::from_wide(&class_buf[..class_len as usize])
                    .to_string_lossy()
                    .to_string()
            } else {
                String::new()
            };

            let mut title_buf = [0u16; 512];
            let title_len = GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32);
            let window_title = if title_len > 0 {
                OsString::from_wide(&title_buf[..title_len as usize])
                    .to_string_lossy()
                    .to_string()
            } else {
                String::new()
            };

            let mut pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, &mut pid);
            let executable_path = if pid != 0 {
                query_process_path(pid).unwrap_or_default()
            } else {
                String::new()
            };

            let process_name = PathBuf::from(&executable_path)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "unknown.exe".to_string());

            let fp = if !executable_path.is_empty() {
                Some(fingerprints.inspect(&executable_path))
            } else {
                None
            };

            // Viewing ShardLock itself never consumes screen time.
            if SELF_PROCESSES
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&process_name))
            {
                return (
                    ActiveWindowSnapshot {
                        process_name,
                        executable_path,
                        window_title: if window_title.is_empty() {
                            "ShardLock".to_string()
                        } else {
                            window_title
                        },
                        sha256: fp.as_ref().and_then(|f| f.sha256.clone()),
                        original_filename: fp.as_ref().and_then(|f| f.original_filename.clone()),
                        product_name: fp.as_ref().and_then(|f| f.product_name.clone()),
                        is_counting: false,
                        reason: ActivityReason::SelfApp,
                        audio_peak: 0.0,
                    },
                    Some(pid),
                );
            }

            let is_desktop_shell = DESKTOP_SHELL_CLASSES
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&class_name))
                || SHELL_IDLE_PROCESSES
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&process_name))
                || (process_name.eq_ignore_ascii_case("explorer.exe")
                    && (window_title.is_empty()
                        || window_title.eq_ignore_ascii_case("Program Manager")));

            if is_desktop_shell {
                return (
                    ActiveWindowSnapshot {
                        process_name,
                        executable_path,
                        window_title: "Desktop".to_string(),
                        sha256: fp.as_ref().and_then(|f| f.sha256.clone()),
                        original_filename: fp.as_ref().and_then(|f| f.original_filename.clone()),
                        product_name: fp.as_ref().and_then(|f| f.product_name.clone()),
                        is_counting: false,
                        reason: ActivityReason::DesktopIdle,
                        audio_peak: 0.0,
                    },
                    Some(pid),
                );
            }

            let idle_ms = query_input_idle_ms();
            let threshold_ms = u64::from(idle_threshold_secs) * 1000;
            let audio_peak = query_process_audio_peak(pid);

            let (is_counting, reason) = if idle_ms < threshold_ms {
                (true, ActivityReason::ActiveInput)
            } else if audio_peak > audio_peak_threshold {
                (true, ActivityReason::MediaAudio)
            } else if is_display_keepalive_active() {
                (true, ActivityReason::DisplayRequired)
            } else {
                (false, ActivityReason::UserIdle)
            };

            (
                ActiveWindowSnapshot {
                    process_name,
                    executable_path,
                    window_title,
                    sha256: fp.as_ref().and_then(|f| f.sha256.clone()),
                    original_filename: fp.as_ref().and_then(|f| f.original_filename.clone()),
                    product_name: fp.as_ref().and_then(|f| f.product_name.clone()),
                    is_counting,
                    reason,
                    audio_peak,
                },
                Some(pid),
            )
        }
    }

    unsafe fn query_process_path(pid: u32) -> Option<String> {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        if ok != 0 && size > 0 {
            Some(OsString::from_wide(&buf[..size as usize]).to_string_lossy().to_string())
        } else {
            None
        }
    }

    unsafe fn query_input_idle_ms() -> u64 {
        let mut lii = LASTINPUTINFO {
            cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        if GetLastInputInfo(&mut lii) == 0 {
            return 0;
        }
        let tick = GetTickCount();
        u64::from(tick.wrapping_sub(lii.dwTime))
    }

    unsafe fn is_display_keepalive_active() -> bool {
        let mut state: i32 = 0;
        if SHQueryUserNotificationState(&mut state) == 0 {
            return state == QUNS_BUSY
                || state == QUNS_RUNNING_D3D_FULL_SCREEN
                || state == QUNS_PRESENTATION_MODE;
        }
        false
    }

    unsafe fn query_process_audio_peak(target_pid: u32) -> f32 {
        let init_res = CoInitializeEx(None, COINIT_MULTITHREADED);
        let should_uninit = init_res.is_ok();

        let peak = (|| -> windows::core::Result<f32> {
            let enumerator: IMMDeviceEnumerator =
                CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)?;
            let device = enumerator.GetDefaultAudioEndpoint(eRender, eMultimedia)?;
            let mgr: IAudioSessionManager2 = device.Activate(CLSCTX_ALL, None)?;
            let sessions: IAudioSessionEnumerator = mgr.GetSessionEnumerator()?;
            let count = sessions.GetCount()?;

            let mut max_peak = 0.0_f32;
            for i in 0..count {
                let ctrl: IAudioSessionControl = match sessions.GetSession(i) {
                    Ok(c) => c,
                    Err(_) => continue,
                };
                let pid_matches = ctrl
                    .cast::<IAudioSessionControl2>()
                    .and_then(|c2| c2.GetProcessId())
                    .map(|p| target_pid == 0 || p == target_pid)
                    .unwrap_or(false);

                if !pid_matches {
                    continue;
                }

                if let Ok(meter) = ctrl.cast::<IAudioMeterInformation>() {
                    if let Ok(val) = meter.GetPeakValue() {
                        if val > max_peak {
                            max_peak = val;
                        }
                    }
                }
            }
            Ok(max_peak)
        })()
        .unwrap_or(0.0);

        if should_uninit {
            CoUninitialize();
        }
        peak
    }
}

pub type SharedSessionFlags = Arc<SessionStateFlags>;
