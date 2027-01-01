use std::collections::HashSet;

use crate::i18n::Language;

/// Lightweight snapshot of currently running process names and executable paths
/// (lowercased), queried in < 2 ms via WinAPI `CreateToolhelp32Snapshot`.
#[derive(Debug, Clone, Default)]
pub struct RunningProcesses {
    pub exe_names: HashSet<String>,
    pub has_centbrowser: bool,
    pub has_google_chrome: bool,
}

#[cfg(target_os = "windows")]
pub fn snapshot_running_processes() -> RunningProcesses {
    use core::ffi::c_void;
    use std::ptr;

    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut c_void;
        fn Process32FirstW(h_snapshot: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut c_void;
        fn QueryFullProcessImageNameW(
            h_process: *mut c_void,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    let mut result = RunningProcesses::default();
    let invalid = (-1isize) as *mut c_void;
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == invalid {
        return result;
    }

    let mut entry = ProcessEntry32W {
        dw_size: std::mem::size_of::<ProcessEntry32W>() as u32,
        cnt_usage: 0,
        th32_process_id: 0,
        th32_default_heap_id: 0,
        th32_module_id: 0,
        cnt_threads: 0,
        th32_parent_process_id: 0,
        pc_pri_class_base: 0,
        dw_flags: 0,
        sz_exe_file: [0u16; 260],
    };

    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    while ok != 0 {
        let len = entry
            .sz_exe_file
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.sz_exe_file.len());
        let name = String::from_utf16_lossy(&entry.sz_exe_file[..len]).to_ascii_lowercase();
        if !name.is_empty() {
            if name == "chrome.exe" && (!result.has_centbrowser || !result.has_google_chrome) {
                let proc_h = unsafe {
                    OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32_process_id)
                };
                if !proc_h.is_null() {
                    let mut buf = [0u16; 512];
                    let mut sz = buf.len() as u32;
                    if unsafe {
                        QueryFullProcessImageNameW(proc_h, 0, buf.as_mut_ptr(), &mut sz) != 0
                    } {
                        let full =
                            String::from_utf16_lossy(&buf[..sz as usize]).to_ascii_lowercase();
                        if full.contains("centbrowser") {
                            result.has_centbrowser = true;
                        } else if full.contains(r"\google\chrome\") {
                            result.has_google_chrome = true;
                        }
                    }
                    unsafe {
                        let _ = CloseHandle(proc_h);
                    }
                }
            }
            result.exe_names.insert(name);
        }
        ok = unsafe { Process32NextW(snap, &mut entry) };
    }

    unsafe {
        let _ = CloseHandle(snap);
    }
    let _ = ptr::null::<u8>();
    result
}

#[cfg(not(target_os = "windows"))]
pub fn snapshot_running_processes() -> RunningProcesses {
    RunningProcesses::default()
}

/// Returns a Roomy-style running-process lock warning string if the app associated
/// with `tweak_id` is currently open (explaining why part of its cache may be locked).
pub fn active_lock_hint_for_tweak(
    tweak_id: &str,
    procs: &RunningProcesses,
    lang: Language,
) -> Option<String> {
    let mut active_names: Vec<&'static str> = Vec::new();

    match tweak_id {
        "cleanup_app_discord" => {
            if procs.exe_names.contains("discord.exe") {
                active_names.push("Discord");
            }
        }
        "cleanup_app_firefox" => {
            if procs.exe_names.contains("firefox.exe") {
                active_names.push("Firefox");
            }
        }
        "cleanup_app_chrome" => {
            if procs.has_google_chrome {
                active_names.push("Google Chrome");
            }
        }
        "cleanup_app_centbrowser" => {
            if procs.has_centbrowser || procs.exe_names.contains("centbrowser.exe") {
                active_names.push("CentBrowser");
            }
        }
        "cleanup_app_edge" => {
            if procs.exe_names.contains("msedge.exe") {
                active_names.push("Microsoft Edge");
            }
        }
        "cleanup_app_brave" => {
            if procs.exe_names.contains("brave.exe") {
                active_names.push("Brave");
            }
        }
        "cleanup_app_yandex" => {
            if procs.exe_names.contains("browser.exe") {
                active_names.push("Yandex Browser");
            }
        }
        "cleanup_app_vivaldi" => {
            if procs.exe_names.contains("vivaldi.exe") {
                active_names.push("Vivaldi");
            }
        }
        "cleanup_app_opera" => {
            if procs.exe_names.contains("opera.exe") {
                active_names.push("Opera");
            }
        }
        "cleanup_browser_history_telemetry" => {
            if procs.has_google_chrome {
                active_names.push("Chrome");
            }
            if procs.has_centbrowser {
                active_names.push("CentBrowser");
            }
            if procs.exe_names.contains("msedge.exe") {
                active_names.push("Edge");
            }
            if procs.exe_names.contains("firefox.exe") {
                active_names.push("Firefox");
            }
            if procs.exe_names.contains("brave.exe") {
                active_names.push("Brave");
            }
        }
        "cleanup_app_steam" => {
            if procs.exe_names.contains("steam.exe") {
                active_names.push("Steam");
            }
        }
        "cleanup_app_epic" => {
            if procs.exe_names.contains("epicgameslauncher.exe") {
                active_names.push("Epic Games");
            }
        }
        "cleanup_app_battlenet" => {
            if procs.exe_names.contains("battle.net.exe") {
                active_names.push("Battle.net");
            }
        }
        "cleanup_app_spotify" => {
            if procs.exe_names.contains("spotify.exe") {
                active_names.push("Spotify");
            }
        }
        "cleanup_app_vscode" => {
            if procs.exe_names.contains("code.exe") {
                active_names.push("VS Code");
            }
        }
        "cleanup_app_cursor" => {
            if procs.exe_names.contains("cursor.exe") {
                active_names.push("Cursor");
            }
        }
        "cleanup_app_chatgpt" => {
            if procs.exe_names.contains("chatgpt.exe") {
                active_names.push("ChatGPT");
            }
        }
        "winapp_adobe" => {
            for (exe, label) in [
                ("photoshop.exe", "Photoshop"),
                ("adobe premiere pro.exe", "Premiere Pro"),
                ("afterfx.exe", "After Effects"),
                ("creative cloud.exe", "Creative Cloud"),
            ] {
                if procs.exe_names.contains(exe) {
                    active_names.push(label);
                }
            }
        }
        "winapp_multimedia" => {
            for (exe, label) in [
                ("obs64.exe", "OBS Studio"),
                ("capcut.exe", "CapCut"),
                ("vlc.exe", "VLC"),
                ("resolve.exe", "DaVinci Resolve"),
            ] {
                if procs.exe_names.contains(exe) {
                    active_names.push(label);
                }
            }
        }
        _ => {}
    }

    if active_names.is_empty() {
        return None;
    }
    let joined = active_names.join(", ");
    Some(match lang {
        Language::Ru => format!("Запущено: {joined} — часть кэша занята, закройте для полной очистки"),
        Language::En => format!("Running: {joined} — some files are locked, close to clean fully"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_lock_hint_when_matching_process_is_running() {
        let mut procs = RunningProcesses::default();
        procs.exe_names.insert("discord.exe".to_string());
        procs.exe_names.insert("firefox.exe".to_string());

        let hint = active_lock_hint_for_tweak("cleanup_app_discord", &procs, Language::Ru)
            .expect("discord hint");
        assert!(hint.contains("Discord"));

        let hist =
            active_lock_hint_for_tweak("cleanup_browser_history_telemetry", &procs, Language::En)
                .expect("history hint");
        assert!(hist.contains("Firefox"));

        assert!(active_lock_hint_for_tweak("cleanup_app_spotify", &procs, Language::Ru).is_none());
    }
}
