use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::disk_analyzer::lookup::read_pe_version_info;
use crate::disk_analyzer::safety::{classify_path_safety, PathSafety};
use crate::i18n::{tr, Language};
use crate::tweaks::cleanup::{local_app_data, program_data, roaming_app_data};
use crate::tweaks::shortcuts::parse_lnk_local_target;
use crate::uninstaller::inventory::{
    extract_exe_path, scan_installed_apps, InstalledApp, InstallerKind,
};
use crate::uninstaller::runner::{
    build_uninstall_command, execute_trace_cleanup, run_command_in_job_object,
    run_uninstall_command_reliable, TraceCleanupReport,
};
use crate::uninstaller::traces::{
    is_hard_blocked_fs_path, is_hard_blocked_reg_path, scan_app_traces, TraceConfidence, TraceItem,
    TraceKind,
};

#[cfg(target_os = "windows")]
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
#[cfg(target_os = "windows")]
use winreg::RegKey;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmartTargetKind {
    InstalledApp,
    SteamGame,
    PortableWithUninstaller,
    PortableFolder,
    StandaloneFile,
}

impl SmartTargetKind {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (SmartTargetKind::InstalledApp, Language::Ru) => "Установленная программа",
            (SmartTargetKind::InstalledApp, Language::En) => "Installed application",
            (SmartTargetKind::SteamGame, Language::Ru) => "Игра Steam",
            (SmartTargetKind::SteamGame, Language::En) => "Steam game",
            (SmartTargetKind::PortableWithUninstaller, Language::Ru) => {
                "Программа с деинсталлятором"
            }
            (SmartTargetKind::PortableWithUninstaller, Language::En) => "App with local uninstaller",
            (SmartTargetKind::PortableFolder, Language::Ru) => "Портативная программа / папка",
            (SmartTargetKind::PortableFolder, Language::En) => "Portable app / folder",
            (SmartTargetKind::StandaloneFile, Language::Ru) => "Отдельный файл",
            (SmartTargetKind::StandaloneFile, Language::En) => "Standalone file",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmartRemovalMode {
    OfficialThenTraces,
    ForceFullWithTraces,
    TracesOnly,
}

#[derive(Debug, Clone)]
pub struct RunningProcInfo {
    pub pid: u32,
    pub name: String,
    #[allow(dead_code)]
    pub exe_path: String,
}

#[derive(Debug, Clone)]
pub struct SmartUninstallPlan {
    #[allow(dead_code)]
    pub target_path: PathBuf,
    pub root_dir: PathBuf,
    #[allow(dead_code)]
    pub is_dir: bool,
    pub display_name: String,
    pub publisher: String,
    pub version: String,
    pub kind: SmartTargetKind,
    pub matched_app: Option<InstalledApp>,
    pub local_uninstaller: Option<PathBuf>,
    pub running_procs: Vec<RunningProcInfo>,
    pub items: Vec<TraceItem>,
    pub total_bytes: u64,
    pub registry_count: usize,
    pub disk_count: usize,
    pub service_task_count: usize,
}

#[derive(Debug, Clone)]
pub struct SmartExecReport {
    pub official_ran: bool,
    pub procs_terminated: usize,
    pub cleanup: TraceCleanupReport,
}

#[derive(Debug, Clone)]
pub enum SmartAnalysisEvent {
    Progress(String),
    Ready(Result<SmartUninstallPlan, String>),
}

#[derive(Debug, Clone)]
pub enum SmartExecEvent {
    Progress(String),
    Done(Result<SmartExecReport, String>),
}

fn measure_dir_bounded(dir: &Path, max_files: usize, max_depth: usize) -> (u64, usize) {
    let mut total = 0u64;
    let mut files = 0usize;
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    while let Some((cur, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for e in rd.flatten() {
            if files >= max_files {
                return (total, files);
            }
            let p = e.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() && depth < max_depth {
                stack.push((p, depth + 1));
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
                files += 1;
            }
        }
    }
    (total, files)
}

fn norm_path(p: &Path) -> String {
    p.to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

fn path_starts_with(path_low: &str, prefix_low: &str) -> bool {
    if prefix_low.is_empty() {
        return false;
    }
    path_low == prefix_low
        || path_low
            .strip_prefix(prefix_low)
            .is_some_and(|rest| rest.starts_with('\\'))
}

fn is_generic_container_folder(norm_low: &str) -> bool {
    let b = norm_low.as_bytes();
    if b.len() <= 3 {
        return true;
    }
    if b[1] != b':' || b[2] != b'\\' {
        return true;
    }
    let rel = &norm_low[3..];
    const TOP_CONTAINERS: &[&str] = &[
        "windows",
        "program files",
        "program files (x86)",
        "programdata",
        "users",
        "temp",
        "downloads",
        "documents",
        "desktop",
        "pictures",
        "videos",
        "music",
        "portable-progs",
        "games",
        "steamlibrary",
    ];
    if TOP_CONTAINERS.contains(&rel) {
        return true;
    }
    if let Some(after_users) = rel.strip_prefix("users\\") {
        let segs: Vec<&str> = after_users.split('\\').collect();
        if segs.len() == 1 {
            return true; // C:\Users\<name>
        }
        if segs.len() == 2
            && matches!(
                segs[1],
                "appdata"
                    | "desktop"
                    | "documents"
                    | "downloads"
                    | "pictures"
                    | "videos"
                    | "music"
                    | "saved games"
                    | "onedrive"
            )
        {
            return true;
        }
        if segs.len() == 3
            && segs[1] == "appdata"
            && matches!(segs[2], "local" | "roaming" | "locallow")
        {
            return true;
        }
        if segs.len() == 3 && segs[1] == "documents" && segs[2] == "my games" {
            return true;
        }
    }
    false
}

/// Strictly refuses system paths, drive roots, user profile containers, and TrixWinTweaker itself.
pub fn validate_smart_target(path: &Path, lang: Language) -> Result<(), String> {
    let raw = path.to_string_lossy();
    let n = norm_path(path);
    if n.len() <= 3 {
        return Err(tr(
            lang,
            "Нельзя запускать умное удаление для всего диска целиком.",
            "Smart Uninstall cannot target an entire drive root.",
        )
        .to_string());
    }
    if let PathSafety::Blocked {
        reason_ru,
        reason_en,
    } = classify_path_safety(&raw)
    {
        return Err(tr(lang, reason_ru, reason_en).to_string());
    }
    if is_hard_blocked_fs_path(path) || is_generic_container_folder(&n) {
        return Err(tr(
            lang,
            "Выбрана защищённая системная или общая папка — выберите конкретную программу/игру.",
            "Protected system or shared container folder — select a specific app or game.",
        )
        .to_string());
    }
    Ok(())
}

fn extract_vdf_value(content: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    for line in content.lines() {
        let trimmed = line.trim();
        let low = trimmed.to_ascii_lowercase();
        if let Some(rest) = low.strip_prefix(&needle.to_ascii_lowercase()) {
            let offset = trimmed.len() - rest.len();
            let after_key = trimmed[offset..].trim_start();
            if let Some(quoted) = after_key.strip_prefix('"') {
                if let Some(end) = quoted.find('"') {
                    let val = quoted[..end].replace("\\\\", "\\");
                    if !val.is_empty() {
                        return Some(val);
                    }
                }
            }
        }
    }
    None
}

pub fn parse_steam_acf_manifest(content: &str) -> Option<(String, String, String)> {
    let appid = extract_vdf_value(content, "appid")?;
    let name = extract_vdf_value(content, "name")?;
    let installdir = extract_vdf_value(content, "installdir")?;
    Some((appid, name, installdir))
}

fn detect_steam_game(root_dir: &Path) -> Option<(String, String)> {
    let low = norm_path(root_dir);
    let marker = "\\steamapps\\common\\";
    let pos = low.find(marker)?;
    let steamapps_raw = &root_dir.to_string_lossy()[..pos + "\\steamapps".len()];
    let game_folder = low[pos + marker.len()..].split('\\').next()?.to_string();
    let rd = fs::read_dir(steamapps_raw).ok()?;
    for e in rd.flatten() {
        let fname = e.file_name().to_string_lossy().to_ascii_lowercase();
        if fname.starts_with("appmanifest_") && fname.ends_with(".acf") {
            if let Ok(content) = fs::read_to_string(e.path()) {
                if let Some((appid, name, installdir)) = parse_steam_acf_manifest(&content) {
                    if installdir.eq_ignore_ascii_case(&game_folder) {
                        return Some((appid, name));
                    }
                }
            }
        }
    }
    None
}

fn is_local_uninstaller_name(name_low: &str) -> bool {
    matches!(
        name_low,
        "unins000.exe"
            | "unins001.exe"
            | "unins002.exe"
            | "uninstall.exe"
            | "uninst.exe"
            | "uninstaller.exe"
            | "maintenancetool.exe"
            | "uninstallprogram.exe"
    ) || (name_low.starts_with("unins") && name_low.ends_with(".exe") && name_low.len() <= 16)
}

fn inspect_folder_binaries(
    root_dir: &Path,
) -> (Option<PathBuf>, Vec<PathBuf>, Option<String>, Option<String>, Option<String>) {
    let mut local_uninst: Option<PathBuf> = None;
    let mut exes: Vec<PathBuf> = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root_dir.to_path_buf(), 0)];
    let mut visited_files = 0usize;

    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            if visited_files >= 512 || exes.len() >= 64 {
                break;
            }
            visited_files += 1;
            let p = e.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() && depth < 2 {
                stack.push((p, depth + 1));
            } else if meta.is_file() {
                let fname = e.file_name().to_string_lossy().to_ascii_lowercase();
                if fname.ends_with(".exe") {
                    if local_uninst.is_none() && is_local_uninstaller_name(&fname) {
                        local_uninst = Some(p.clone());
                    } else {
                        exes.push(p);
                    }
                }
            }
        }
    }

    // Prefer largest top-level exe (usually main app binary rather than helper)
    exes.sort_by_key(|p| {
        let top = p.parent() == Some(root_dir);
        let sz = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        (!top, std::cmp::Reverse(sz))
    });

    let mut product = None;
    let mut company = None;
    let mut version = None;
    for exe in exes.iter().take(4) {
        if let Some(pe) = read_pe_version_info(exe) {
            if product.is_none() {
                product = pe.product.or(pe.description);
            }
            if company.is_none() {
                company = pe.company;
            }
            if version.is_none() {
                version = pe.version;
            }
            if product.is_some() && company.is_some() {
                break;
            }
        }
    }
    (local_uninst, exes, product, company, version)
}

#[cfg(target_os = "windows")]
pub fn find_running_processes_in_target(target: &Path, is_dir: bool) -> Vec<RunningProcInfo> {
    use core::ffi::c_void;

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
        fn Process32FirstW(h_snap: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snap: *mut c_void, lppe: *mut ProcessEntry32W) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn QueryFullProcessImageNameW(
            h_proc: *mut c_void,
            flags: u32,
            exe_name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CloseHandle(h: *mut c_void) -> i32;
    }

    const TH32CS_SNAPPROCESS: u32 = 0x2;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    let invalid: *mut c_void = (-1isize) as *mut c_void;
    let my_pid = std::process::id();
    let target_low = norm_path(target);
    let mut found = Vec::new();

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == invalid || snap.is_null() {
        return found;
    }

    let mut entry: ProcessEntry32W = unsafe { core::mem::zeroed() };
    entry.dw_size = core::mem::size_of::<ProcessEntry32W>() as u32;
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    while ok != 0 {
        let pid = entry.th32_process_id;
        if pid != 0 && pid != my_pid {
            let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if !h.is_null() {
                let mut buf = [0u16; 1024];
                let mut sz = buf.len() as u32;
                let got = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut sz) };
                unsafe { CloseHandle(h) };
                if got != 0 && sz > 0 {
                    let exe_path = String::from_utf16_lossy(&buf[..sz as usize]);
                    let exe_low = norm_path(Path::new(&exe_path));
                    let matches = if is_dir {
                        path_starts_with(&exe_low, &target_low)
                    } else {
                        exe_low == target_low
                    };
                    if matches {
                        let name_len = entry
                            .sz_exe_file
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(entry.sz_exe_file.len());
                        let name = String::from_utf16_lossy(&entry.sz_exe_file[..name_len]);
                        found.push(RunningProcInfo {
                            pid,
                            name,
                            exe_path,
                        });
                    }
                }
            }
        }
        ok = unsafe { Process32NextW(snap, &mut entry) };
    }
    unsafe { CloseHandle(snap) };
    found
}

#[cfg(not(target_os = "windows"))]
pub fn find_running_processes_in_target(_target: &Path, _is_dir: bool) -> Vec<RunningProcInfo> {
    Vec::new()
}

#[cfg(target_os = "windows")]
pub fn terminate_processes(pids: &[u32]) -> usize {
    use core::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn TerminateProcess(h_proc: *mut c_void, exit_code: u32) -> i32;
        fn WaitForSingleObject(h: *mut c_void, ms: u32) -> u32;
        fn CloseHandle(h: *mut c_void) -> i32;
    }

    const PROCESS_TERMINATE: u32 = 0x0001;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    let my_pid = std::process::id();
    let mut killed = 0usize;

    for &pid in pids {
        if pid == 0 || pid == my_pid {
            continue;
        }
        let h = unsafe { OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, 0, pid) };
        if !h.is_null() {
            if unsafe { TerminateProcess(h, 1) } != 0 {
                unsafe {
                    let _ = WaitForSingleObject(h, 2000);
                }
                killed += 1;
            }
            unsafe { CloseHandle(h) };
        }
    }
    killed
}

#[cfg(not(target_os = "windows"))]
pub fn terminate_processes(_pids: &[u32]) -> usize {
    0
}

fn is_generic_publisher(p: &str) -> bool {
    let low = p.trim().to_ascii_lowercase();
    low.len() < 3
        || matches!(
            low.as_str(),
            "microsoft"
                | "microsoft corporation"
                | "google"
                | "google llc"
                | "adobe"
                | "adobe inc."
                | "nvidia"
                | "nvidia corporation"
                | "intel"
                | "intel corporation"
                | "amd"
                | "advanced micro devices"
                | "unknown"
                | "valve"
                | "epic games"
        )
}

#[cfg(target_os = "windows")]
fn collect_path_anchored_reg_values(
    target_low: &str,
    items: &mut Vec<TraceItem>,
    seen: &mut HashSet<String>,
) {
    let targets: &[(winreg::HKEY, &'static str, &str, &str, &str)] = &[
        (
            HKEY_CURRENT_USER,
            "HKCU",
            r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store",
            "История запуска Windows (AppCompat Store)",
            "Windows launch history (AppCompat Store)",
        ),
        (
            HKEY_CURRENT_USER,
            "HKCU",
            r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
            "Параметры совместимости (AppCompat Layers)",
            "Compatibility flags (AppCompat Layers)",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
            "Системные параметры совместимости (Layers)",
            "System compatibility flags (Layers)",
        ),
        (
            HKEY_CURRENT_USER,
            "HKCU",
            r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
            "Кэш отображаемых имён Windows (MuiCache)",
            "Windows display name cache (MuiCache)",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
            "Правило брандмауэра Windows для этого пути",
            "Windows Firewall rule referencing this path",
        ),
        (
            HKEY_CURRENT_USER,
            "HKCU",
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "Автозагрузка пользователя (Run)",
            "User startup entry (Run)",
        ),
        (
            HKEY_CURRENT_USER,
            "HKCU",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "Разовая автозагрузка пользователя (RunOnce)",
            "User one-time startup entry (RunOnce)",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "Системная автозагрузка (Run)",
            "System startup entry (Run)",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            "Разовая системная автозагрузка (RunOnce)",
            "System one-time startup entry (RunOnce)",
        ),
    ];

    for &(hive, hive_str, subkey, r_ru, r_en) in targets {
        if is_hard_blocked_reg_path(hive_str, subkey) {
            continue;
        }
        let Ok(key) = RegKey::predef(hive).open_subkey_with_flags(subkey, KEY_READ | KEY_WOW64_64KEY)
        else {
            continue;
        };
        for (vname, val) in key.enum_values().flatten() {
            let vname_low = vname.replace('/', "\\").to_lowercase();
            let vdata_low = String::from_utf8_lossy(&val.bytes)
                .replace('\0', "")
                .replace('/', "\\")
                .to_lowercase();
            let matched = vname_low.contains(target_low) || vdata_low.contains(target_low);
            if !matched {
                continue;
            }
            let dedup = format!(
                "REG|{hive_str}|{}|{}",
                subkey.to_ascii_lowercase(),
                vname.to_ascii_lowercase()
            );
            if !seen.insert(dedup.clone()) {
                continue;
            }
            items.push(TraceItem {
                id: dedup,
                kind: TraceKind::RegistryValue,
                confidence: TraceConfidence::High,
                reason_ru: r_ru.to_string(),
                reason_en: r_en.to_string(),
                path: format!(r"{hive_str}\{subkey} -> {vname}"),
                size_bytes: 0,
                file_count: 0,
                hive: Some(hive_str),
                subkey: Some(subkey.to_string()),
                value_name: Some(vname),
                wow32: false,
                reg_params: Vec::new(),
            });
        }
    }
}

#[cfg(target_os = "windows")]
fn collect_path_anchored_services(
    target_low: &str,
    items: &mut Vec<TraceItem>,
    seen: &mut HashSet<String>,
) {
    let base = r"SYSTEM\CurrentControlSet\Services";
    let Ok(root) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(base, KEY_READ) else {
        return;
    };
    for sname in root.enum_keys().flatten() {
        let Ok(sk) = root.open_subkey_with_flags(&sname, KEY_READ) else {
            continue;
        };
        let img: String = sk.get_value("ImagePath").unwrap_or_default();
        let img_low = img.replace('/', "\\").to_lowercase();
        if img_low.is_empty() || !img_low.contains(target_low) {
            continue;
        }
        let dedup = format!("SVC|{}", sname.to_ascii_lowercase());
        if !seen.insert(dedup.clone()) {
            continue;
        }
        items.push(TraceItem {
            id: dedup,
            kind: TraceKind::Service,
            confidence: TraceConfidence::High,
            reason_ru: format!("Служба Windows запускает файл из этой папки ({img})"),
            reason_en: format!("Windows service points into this folder ({img})"),
            path: sname.clone(),
            size_bytes: 0,
            file_count: 0,
            hive: Some("HKLM"),
            subkey: Some(format!(r"{base}\{sname}")),
            value_name: None,
            wow32: false,
            reg_params: Vec::new(),
        });
    }
}

fn collect_path_anchored_tasks(
    target_low: &str,
    items: &mut Vec<TraceItem>,
    seen: &mut HashSet<String>,
) {
    let tasks_root = PathBuf::from(r"C:\Windows\System32\Tasks");
    if !tasks_root.is_dir() {
        return;
    }
    let mut stack = vec![tasks_root.clone()];
    let mut checked = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            if checked >= 600 {
                return;
            }
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            checked += 1;
            let Ok(bytes) = fs::read(&p) else {
                continue;
            };
            // Task XML is UTF-16LE on Windows (or UTF-8 fallback)
            let text_low = if bytes.len() >= 2 && bytes.len() % 2 == 0 && bytes[1] == 0 {
                let u16s: Vec<u16> = bytes
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&u16s).replace('/', "\\").to_lowercase()
            } else {
                String::from_utf8_lossy(&bytes).replace('/', "\\").to_lowercase()
            };
            if !text_low.contains(target_low) {
                continue;
            }
            let rel = p
                .strip_prefix(&tasks_root)
                .map(|r| r.to_string_lossy().into_owned())
                .unwrap_or_else(|_| e.file_name().to_string_lossy().into_owned());
            let dedup = format!("TASK|{}", rel.to_ascii_lowercase());
            if !seen.insert(dedup.clone()) {
                continue;
            }
            items.push(TraceItem {
                id: dedup,
                kind: TraceKind::ScheduledTask,
                confidence: TraceConfidence::High,
                reason_ru: "Задача планировщика ссылается на эту папку / файл".to_string(),
                reason_en: "Scheduled task references this folder / file".to_string(),
                path: rel,
                size_bytes: 0,
                file_count: 0,
                hive: None,
                subkey: None,
                value_name: None,
                wow32: false,
                reg_params: Vec::new(),
            });
        }
    }
}

fn collect_path_anchored_shortcuts(
    target_low: &str,
    items: &mut Vec<TraceItem>,
    seen: &mut HashSet<String>,
) {
    let mut roots = Vec::new();
    if let Ok(up) = std::env::var("USERPROFILE") {
        roots.push(PathBuf::from(&up).join("Desktop"));
    }
    if let Ok(pubd) = std::env::var("PUBLIC") {
        roots.push(PathBuf::from(pubd).join("Desktop"));
    }
    if let Some(roam) = roaming_app_data() {
        roots.push(roam.join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    roots.push(program_data().join(r"Microsoft\Windows\Start Menu\Programs"));

    for r in roots {
        if !r.is_dir() {
            continue;
        }
        let mut stack = vec![(r, 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() && depth < 3 {
                    stack.push((p, depth + 1));
                } else if p
                    .extension()
                    .and_then(|x| x.to_str())
                    .is_some_and(|x| x.eq_ignore_ascii_case("lnk"))
                {
                    if let Ok(bytes) = fs::read(&p) {
                        if let Some(lnk_target) = parse_lnk_local_target(&bytes) {
                            let lt_low = norm_path(Path::new(&lnk_target));
                            if path_starts_with(&lt_low, target_low) {
                                let ps = p.to_string_lossy().into_owned();
                                let dedup = format!("FS|{}", ps.to_ascii_lowercase());
                                if seen.insert(dedup.clone()) {
                                    let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                                    items.push(TraceItem {
                                        id: dedup,
                                        kind: TraceKind::Shortcut,
                                        confidence: TraceConfidence::High,
                                        reason_ru: "Ярлык ведёт прямо в удаляемую папку / на файл"
                                            .to_string(),
                                        reason_en: "Shortcut targets the removed folder / file"
                                            .to_string(),
                                        path: ps,
                                        size_bytes: sz,
                                        file_count: 1,
                                        hive: None,
                                        subkey: None,
                                        value_name: None,
                                        wow32: false,
                                        reg_params: Vec::new(),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn collect_prefetch_and_crashdumps(
    exe_paths: &[PathBuf],
    items: &mut Vec<TraceItem>,
    seen: &mut HashSet<String>,
) {
    let mut exe_names: HashSet<String> = HashSet::new();
    let mut stems: HashSet<String> = HashSet::new();
    for p in exe_paths.iter().take(12) {
        if let Some(fnm) = p.file_name().and_then(|n| n.to_str()) {
            let low = fnm.to_ascii_lowercase();
            if !matches!(
                low.as_str(),
                "uninstall.exe" | "unins000.exe" | "updater.exe" | "crashreporter.exe" | "setup.exe"
            ) {
                exe_names.insert(low.clone());
                if let Some(st) = p.file_stem().and_then(|s| s.to_str()) {
                    let sl = st.to_ascii_uppercase();
                    if sl.len() >= 4 {
                        stems.insert(sl);
                    }
                }
            }
        }
    }

    // %WINDIR%\Prefetch\<STEM>-<HASH>.pf
    if let Ok(wd) = std::env::var("WINDIR") {
        let pf_dir = PathBuf::from(wd).join("Prefetch");
        if let Ok(rd) = fs::read_dir(pf_dir) {
            for e in rd.flatten() {
                let fnm = e.file_name().to_string_lossy().to_ascii_uppercase();
                if !fnm.ends_with(".PF") {
                    continue;
                }
                let hit = stems.iter().any(|st| {
                    fnm.strip_prefix(st.as_str())
                        .is_some_and(|rest| rest.starts_with('-'))
                });
                if hit {
                    let p = e.path();
                    let ps = p.to_string_lossy().into_owned();
                    let dedup = format!("FS|{}", ps.to_ascii_lowercase());
                    if seen.insert(dedup.clone()) {
                        let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                        items.push(TraceItem {
                            id: dedup,
                            kind: TraceKind::File,
                            confidence: TraceConfidence::High,
                            reason_ru: "Кэш запуска Windows Prefetch для исполняемого файла"
                                .to_string(),
                            reason_en: "Windows Prefetch trace for this executable".to_string(),
                            path: ps,
                            size_bytes: sz,
                            file_count: 1,
                            hive: None,
                            subkey: None,
                            value_name: None,
                            wow32: false,
                            reg_params: Vec::new(),
                        });
                    }
                }
            }
        }
    }

    // %LOCALAPPDATA%\CrashDumps\<exe_name>.<pid>.dmp
    if let Some(local) = local_app_data() {
        let cd_dir = local.join("CrashDumps");
        if let Ok(rd) = fs::read_dir(cd_dir) {
            for e in rd.flatten() {
                let fnm = e.file_name().to_string_lossy().to_ascii_lowercase();
                if !fnm.ends_with(".dmp") {
                    continue;
                }
                if exe_names.iter().any(|ex| fnm.starts_with(ex.as_str())) {
                    let p = e.path();
                    let ps = p.to_string_lossy().into_owned();
                    let dedup = format!("FS|{}", ps.to_ascii_lowercase());
                    if seen.insert(dedup.clone()) {
                        let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                        items.push(TraceItem {
                            id: dedup,
                            kind: TraceKind::File,
                            confidence: TraceConfidence::High,
                            reason_ru: "Дамп сбоя программы (CrashDumps)".to_string(),
                            reason_en: "Application crash dump (CrashDumps)".to_string(),
                            path: ps,
                            size_bytes: sz,
                            file_count: 1,
                            hive: None,
                            subkey: None,
                            value_name: None,
                            wow32: false,
                            reg_params: Vec::new(),
                        });
                    }
                }
            }
        }
    }
}

fn collect_game_saves_and_sidecars(
    display_name: &str,
    publisher: &str,
    items: &mut Vec<TraceItem>,
    seen: &mut HashSet<String>,
) {
    let clean_name = display_name.trim();
    if clean_name.len() < 4 {
        return;
    }
    let mut candidates = Vec::new();
    if let Ok(up) = std::env::var("USERPROFILE") {
        let base = PathBuf::from(&up);
        candidates.push((
            base.join(r"Documents\My Games").join(clean_name),
            "Сохранения/настройки игры в My Games (проверьте перед удалением!)",
            "Game saves/configs in My Games (review before removing!)",
        ));
        candidates.push((
            base.join("Saved Games").join(clean_name),
            "Сохранения в папке Saved Games (проверьте перед удалением!)",
            "Saves in Saved Games (review before removing!)",
        ));
        if !is_generic_publisher(publisher) {
            candidates.push((
                base.join(r"AppData\LocalLow")
                    .join(publisher)
                    .join(clean_name),
                "Данные игры/приложения в AppData\\LocalLow",
                "App/game data in AppData\\LocalLow",
            ));
        }
    }

    for (cand, r_ru, r_en) in candidates {
        if !cand.is_dir() || is_hard_blocked_fs_path(&cand) {
            continue;
        }
        let ps = cand.to_string_lossy().into_owned();
        let dedup = format!("FS|{}", ps.to_ascii_lowercase());
        if !seen.insert(dedup.clone()) {
            continue;
        }
        let (sz, fc) = measure_dir_bounded(&cand, 8_000, 6);
        items.push(TraceItem {
            id: dedup,
            kind: TraceKind::Folder,
            confidence: TraceConfidence::Medium, // Never auto-check user saves!
            reason_ru: r_ru.to_string(),
            reason_en: r_en.to_string(),
            path: ps,
            size_bytes: sz,
            file_count: fc,
            hive: None,
            subkey: None,
            value_name: None,
            wow32: false,
            reg_params: Vec::new(),
        });
    }
}

/// Performs deep analysis of an installed app, game, portable folder, or file for Smart Uninstall.
pub fn analyze_smart_uninstall(
    target_path: &Path,
    lang: Language,
    on_progress: &dyn Fn(String),
) -> Result<SmartUninstallPlan, String> {
    validate_smart_target(target_path, lang)?;
    if !target_path.exists() {
        return Err(tr(
            lang,
            "Указанный файл или папка уже не существует.",
            "Selected file or folder no longer exists.",
        )
        .to_string());
    }

    let is_dir = target_path.is_dir();
    let root_dir = if is_dir {
        target_path.to_path_buf()
    } else {
        target_path
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(|| target_path.to_path_buf())
    };
    let target_low = norm_path(target_path);
    let root_low = norm_path(&root_dir);

    on_progress(
        tr(
            lang,
            "Определяю программу и проверяю реестр установленного ПО...",
            "Identifying app and checking installed software registry...",
        )
        .to_string(),
    );

    let installed = scan_installed_apps();
    let matched_app = installed
        .iter()
        .find(|app| {
            if let Some(ref loc) = app.install_location {
                let loc_low = norm_path(loc);
                if !loc_low.is_empty()
                    && !is_generic_container_folder(&loc_low)
                    && (loc_low == target_low
                        || (is_dir && path_starts_with(&target_low, &loc_low))
                        || (is_dir && path_starts_with(&loc_low, &target_low)))
                {
                    return true;
                }
            }
            for cmd_opt in [&app.uninstall_string, &app.display_icon] {
                if let Some(ref c) = cmd_opt {
                    if let Some(exe) = extract_exe_path(c) {
                        let ex_low = norm_path(&exe);
                        if is_dir && path_starts_with(&ex_low, &target_low) {
                            return true;
                        }
                        if !is_dir && ex_low == target_low {
                            return true;
                        }
                    }
                }
            }
            false
        })
        .cloned();

    let steam_match = if is_dir {
        detect_steam_game(&root_dir)
    } else {
        None
    };

    let (local_uninstaller, folder_exes, pe_prod, pe_pub, pe_ver) = if is_dir {
        inspect_folder_binaries(&root_dir)
    } else {
        let pe = read_pe_version_info(target_path);
        (
            None,
            vec![target_path.to_path_buf()],
            pe.as_ref().and_then(|p| p.product.clone().or_else(|| p.description.clone())),
            pe.as_ref().and_then(|p| p.company.clone()),
            pe.as_ref().and_then(|p| p.version.clone()),
        )
    };

    let folder_fallback_name = target_path
        .file_name()
        .or_else(|| if is_dir { None } else { root_dir.file_name() })
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| target_path.to_string_lossy().into_owned());

    let display_name = matched_app
        .as_ref()
        .map(|a| a.name.clone())
        .or_else(|| steam_match.as_ref().map(|(_, nm)| nm.clone()))
        .or(pe_prod)
        .unwrap_or(folder_fallback_name);
    let publisher = matched_app
        .as_ref()
        .map(|a| a.publisher.clone())
        .or(pe_pub)
        .unwrap_or_default();
    let version = matched_app
        .as_ref()
        .map(|a| a.version.clone())
        .or(pe_ver)
        .unwrap_or_default();

    let kind = if matched_app.is_some() {
        SmartTargetKind::InstalledApp
    } else if steam_match.is_some() {
        SmartTargetKind::SteamGame
    } else if local_uninstaller.is_some() {
        SmartTargetKind::PortableWithUninstaller
    } else if is_dir {
        SmartTargetKind::PortableFolder
    } else {
        SmartTargetKind::StandaloneFile
    };

    on_progress(
        tr(
            lang,
            "Ищу активные процессы из этой папки...",
            "Checking running processes inside this path...",
        )
        .to_string(),
    );
    let running_procs = find_running_processes_in_target(target_path, is_dir);

    let mut items: Vec<TraceItem> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let (prim_sz, prim_fc) = if is_dir {
        measure_dir_bounded(target_path, 25_000, 8)
    } else {
        (fs::metadata(target_path).map(|m| m.len()).unwrap_or(0), 1usize)
    };
    let prim_path_str = target_path.to_string_lossy().into_owned();
    seen.insert(format!("FS|{}", prim_path_str.to_ascii_lowercase()));
    items.push(TraceItem {
        id: "SMART_PRIMARY".to_string(),
        kind: if is_dir {
            TraceKind::Folder
        } else {
            TraceKind::File
        },
        confidence: TraceConfidence::High,
        reason_ru: if is_dir {
            "Основная папка программы / игры".to_string()
        } else {
            "Выбранный файл для удаления".to_string()
        },
        reason_en: if is_dir {
            "Primary program / game folder".to_string()
        } else {
            "Selected target file".to_string()
        },
        path: prim_path_str,
        size_bytes: prim_sz,
        file_count: prim_fc,
        hive: None,
        subkey: None,
        value_name: None,
        wow32: false,
        reg_params: Vec::new(),
    });

    on_progress(
        tr(
            lang,
            "Сканирую реестр, AppData, ProgramData, службы и задачи...",
            "Scanning registry, AppData, ProgramData, services, and tasks...",
        )
        .to_string(),
    );

    // 1. Standard deep trace engine (either matched app or synthetic portable app)
    let app_for_scan = matched_app.clone().unwrap_or_else(|| InstalledApp {
        id: format!("SMART|{}", root_low),
        name: display_name.clone(),
        publisher: publisher.clone(),
        version: version.clone(),
        install_date_raw: String::new(),
        install_date_display: String::new(),
        size_bytes: prim_sz,
        size_estimated: true,
        install_location: if is_dir {
            Some(root_dir.clone())
        } else {
            None
        },
        display_icon: folder_exes.first().map(|p| p.to_string_lossy().into_owned()),
        url_info_about: None,
        uninstall_string: local_uninstaller
            .as_ref()
            .map(|p| format!("\"{}\"", p.display())),
        quiet_uninstall_string: None,
        registry_hive: "HKCU",
        registry_subkey: String::new(),
        regedit_path: String::new(),
        wow32: false,
        arch_label: "",
        installer_kind: if local_uninstaller.is_some() {
            InstallerKind::StandardExe
        } else {
            InstallerKind::Leftover
        },
        product_code: None,
        is_system_component: false,
        is_leftover_only: false,
        leftover_origin: None,
        extra_leftover_paths: Vec::new(),
    });

    let deep_report = scan_app_traces(&app_for_scan, &installed);
    for it in deep_report.items {
        if it.is_registry() {
            if let (Some(h), Some(ref sk)) = (it.hive, &it.subkey) {
                if is_hard_blocked_reg_path(h, sk) {
                    continue;
                }
                let dedup = format!(
                    "REG|{h}|{}|{}",
                    sk.to_ascii_lowercase(),
                    it.value_name
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                );
                if !seen.insert(dedup) {
                    continue;
                }
            }
        } else if matches!(it.kind, TraceKind::Folder | TraceKind::File | TraceKind::Shortcut) {
            if is_hard_blocked_fs_path(Path::new(&it.path)) {
                continue;
            }
            let dedup = format!("FS|{}", it.path.to_ascii_lowercase());
            if !seen.insert(dedup) {
                continue;
            }
        } else if it.kind == TraceKind::Service {
            if !seen.insert(format!("SVC|{}", it.path.to_ascii_lowercase())) {
                continue;
            }
        } else if it.kind == TraceKind::ScheduledTask
            && !seen.insert(format!("TASK|{}", it.path.to_ascii_lowercase()))
        {
            continue;
        }
        items.push(it);
    }

    // 2. Portable path-anchored Windows traces (MuiCache, AppCompat, Firewall, Run, Services, Tasks, Shortcuts, Prefetch, CrashDumps)
    #[cfg(target_os = "windows")]
    {
        collect_path_anchored_reg_values(&target_low, &mut items, &mut seen);
        collect_path_anchored_services(&target_low, &mut items, &mut seen);
    }
    collect_path_anchored_tasks(&target_low, &mut items, &mut seen);
    collect_path_anchored_shortcuts(&target_low, &mut items, &mut seen);
    collect_prefetch_and_crashdumps(&folder_exes, &mut items, &mut seen);
    collect_game_saves_and_sidecars(&display_name, &publisher, &mut items, &mut seen);

    items.sort_by(|a, b| {
        let a_prim = a.id == "SMART_PRIMARY";
        let b_prim = b.id == "SMART_PRIMARY";
        let conf_ord = |c: TraceConfidence| match c {
            TraceConfidence::High => 0u8,
            TraceConfidence::Medium => 1u8,
            TraceConfidence::Low => 2u8,
        };
        b_prim
            .cmp(&a_prim)
            .then_with(|| conf_ord(a.confidence).cmp(&conf_ord(b.confidence)))
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
    });

    let total_bytes = items.iter().map(|i| i.size_bytes).fold(0u64, u64::saturating_add);
    let registry_count = items.iter().filter(|i| i.is_registry()).count();
    let disk_count = items
        .iter()
        .filter(|i| matches!(i.kind, TraceKind::Folder | TraceKind::File | TraceKind::Shortcut))
        .count();
    let service_task_count = items
        .iter()
        .filter(|i| matches!(i.kind, TraceKind::Service | TraceKind::ScheduledTask))
        .count();

    Ok(SmartUninstallPlan {
        target_path: target_path.to_path_buf(),
        root_dir,
        is_dir,
        display_name,
        publisher,
        version,
        kind,
        matched_app,
        local_uninstaller,
        running_procs,
        items,
        total_bytes,
        registry_count,
        disk_count,
        service_task_count,
    })
}

/// Executes the chosen Smart Uninstall plan cleanly with Job Object waiting & auto registry backup.
pub fn execute_smart_uninstall(
    plan: &SmartUninstallPlan,
    checked_ids: &HashSet<String>,
    mode: SmartRemovalMode,
    kill_procs: bool,
    lang: Language,
    on_progress: &dyn Fn(String),
) -> Result<SmartExecReport, String> {
    let mut procs_terminated = 0usize;
    if kill_procs && !plan.running_procs.is_empty() && mode != SmartRemovalMode::TracesOnly {
        on_progress(
            tr(
                lang,
                "Завершаю запущенные процессы программы...",
                "Stopping running processes from this folder...",
            )
            .to_string(),
        );
        let pids: Vec<u32> = plan.running_procs.iter().map(|p| p.pid).collect();
        procs_terminated = terminate_processes(&pids);
    }

    let mut official_ran = false;
    if mode == SmartRemovalMode::OfficialThenTraces {
        if let Some(ref app) = plan.matched_app {
            if let Some(cmd) = build_uninstall_command(app, false) {
                on_progress(
                    tr(
                        lang,
                        "Запускаю штатный деинсталлятор и жду завершения...",
                        "Running official uninstaller and waiting for exit...",
                    )
                    .to_string(),
                );
                let _ = run_uninstall_command_reliable(&cmd, app.install_location.as_deref());
                official_ran = true;
            }
        } else if let Some(ref uninst) = plan.local_uninstaller {
            on_progress(
                tr(
                    lang,
                    "Запускаю встроенный деинсталлятор...",
                    "Running local uninstaller...",
                )
                .to_string(),
            );
            let cmd = format!("\"{}\"", uninst.display());
            let _ = run_command_in_job_object(&cmd, Some(&plan.root_dir));
            official_ran = true;
        }
    }

    let mut effective_ids = checked_ids.clone();
    if mode == SmartRemovalMode::TracesOnly {
        effective_ids.remove("SMART_PRIMARY");
    }

    // Re-filter primary if official uninstaller already deleted it
    if let Some(prim) = plan.items.iter().find(|i| i.id == "SMART_PRIMARY") {
        if !Path::new(&prim.path).exists() {
            effective_ids.remove("SMART_PRIMARY");
        }
    }

    on_progress(
        tr(
            lang,
            "Удаляю выбранные файлы (в Корзину), ключи реестра (с бэкапом), службы и задачи...",
            "Cleaning selected files (Recycle Bin), registry (with backup), services & tasks...",
        )
        .to_string(),
    );
    let cleanup = execute_trace_cleanup(&plan.items, &effective_ids);

    Ok(SmartExecReport {
        official_ran,
        procs_terminated,
        cleanup,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_critical_and_container_folders() {
        for bad in [
            r"C:\",
            r"D:\",
            r"C:\Windows",
            r"C:\Windows\System32",
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            r"C:\ProgramData",
            r"C:\Users\trix",
            r"C:\Users\trix\AppData",
            r"C:\Users\trix\AppData\Local",
            r"C:\Users\trix\Desktop",
            r"D:\TrixWinTweaker",
        ] {
            assert!(
                validate_smart_target(Path::new(bad), Language::Ru).is_err(),
                "expected hard block for {bad}"
            );
        }
        assert!(validate_smart_target(Path::new(r"D:\Portable-progs\MyApp"), Language::Ru).is_ok());
    }

    #[test]
    fn parses_steam_acf_manifest_name_and_appid() {
        let sample = r#"
"AppState"
{
    "appid"      "1245620"
    "name"       "ELDEN RING"
    "installdir" "ELDEN RING"
}
"#;
        let parsed = parse_steam_acf_manifest(sample).expect("parse acf");
        assert_eq!(parsed.0, "1245620");
        assert_eq!(parsed.1, "ELDEN RING");
        assert_eq!(parsed.2, "ELDEN RING");
    }

    #[test]
    fn detects_portable_app_and_finds_local_uninstaller_without_touching_system() {
        let base = std::env::temp_dir().join(format!("trix_smart_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let app_dir = base.join("MyCoolPortableZxq");
        fs::create_dir_all(&app_dir).unwrap();
        fs::write(app_dir.join("MyCoolPortableZxq.exe"), b"MZfakebinary").unwrap();
        fs::write(app_dir.join("unins000.exe"), b"MZfakeuninst").unwrap();
        fs::write(app_dir.join("readme.txt"), b"hello portable world").unwrap();

        let plan = analyze_smart_uninstall(&app_dir, Language::Ru, &|_| {}).expect("analyze");
        assert_eq!(plan.kind, SmartTargetKind::PortableWithUninstaller);
        assert!(plan.local_uninstaller.is_some());
        assert!(plan.items.iter().any(|i| i.id == "SMART_PRIMARY"));
        assert!(plan.items[0].confidence == TraceConfidence::High);
        assert!(plan.total_bytes >= 30);

        let _ = fs::remove_dir_all(&base);
    }
}
