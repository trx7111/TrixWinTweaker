use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::tweaks::cleanup::{list_fixed_drives, local_app_data, program_data, roaming_app_data};
use crate::tweaks::shortcuts::parse_lnk_local_target;
use crate::uninstaller::inventory::{
    estimate_dir_size_bounded, expand_env_simple, extract_exe_path, InstalledApp, InstallerKind,
    LeftoverOrigin,
};
use crate::uninstaller::traces::{
    compact_alnum, is_hard_blocked_fs_path, AppTracesReport, TraceKind,
};

#[cfg(target_os = "windows")]
use winreg::enums::{
    HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE,
    KEY_WOW64_32KEY, KEY_WOW64_64KEY,
};
#[cfg(target_os = "windows")]
use winreg::RegKey;

#[cfg(target_os = "windows")]
const DEFERRED_REG_SUBKEY: &str = r"Software\TrixWinTweaker\DeferredLeftovers";
#[cfg(target_os = "windows")]
const DEFERRED_REG_VALUE: &str = "Items";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeferredRegRef {
    pub hive: String,
    pub subkey: String,
    pub wow32: bool,
    pub value_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeferredLeftover {
    pub id: String,
    pub original_app_id: String,
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub install_location: Option<String>,
    pub regedit_path: String,
    pub registry_hive: String,
    pub registry_subkey: String,
    pub wow32: bool,
    pub tracked_fs_paths: Vec<String>,
    pub tracked_reg_targets: Vec<DeferredRegRef>,
}

#[cfg(target_os = "windows")]
fn load_raw_deferred() -> Vec<DeferredLeftover> {
    let Ok(key) =
        RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(DEFERRED_REG_SUBKEY, KEY_READ)
    else {
        return Vec::new();
    };
    let Ok(raw) = key.get_value::<String, _>(DEFERRED_REG_VALUE) else {
        return Vec::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

#[cfg(not(target_os = "windows"))]
fn load_raw_deferred() -> Vec<DeferredLeftover> {
    Vec::new()
}

#[cfg(target_os = "windows")]
fn write_raw_deferred(items: &[DeferredLeftover]) -> Result<(), String> {
    if items.is_empty() {
        if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(DEFERRED_REG_SUBKEY, KEY_SET_VALUE)
        {
            let _ = key.delete_value(DEFERRED_REG_VALUE);
        }
        return Ok(());
    }
    let json = serde_json::to_string(items)
        .map_err(|e| format!("Не удалось сериализовать список следов: {e}"))?;
    let (key, _) = RegKey::predef(HKEY_CURRENT_USER)
        .create_subkey(DEFERRED_REG_SUBKEY)
        .map_err(|e| format!("Не удалось открыть ключ реестра для следов: {e}"))?;
    key.set_value(DEFERRED_REG_VALUE, &json)
        .map_err(|e| format!("Не удалось сохранить отложенные следы: {e}"))?;
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn write_raw_deferred(_items: &[DeferredLeftover]) -> Result<(), String> {
    Ok(())
}

#[cfg(target_os = "windows")]
fn deferred_reg_exists(r: &DeferredRegRef) -> bool {
    let hive = match r.hive.as_str() {
        "HKCU" => HKEY_CURRENT_USER,
        "HKLM" => HKEY_LOCAL_MACHINE,
        "HKCR" => HKEY_CLASSES_ROOT,
        _ => return false,
    };
    let flags = KEY_READ | if r.wow32 { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
    let Ok(key) = RegKey::predef(hive).open_subkey_with_flags(&r.subkey, flags) else {
        return false;
    };
    if let Some(ref vname) = r.value_name {
        key.get_raw_value(vname).is_ok()
    } else {
        true
    }
}

#[cfg(not(target_os = "windows"))]
fn deferred_reg_exists(_r: &DeferredRegRef) -> bool {
    false
}

/// Saves remaining traces for an uninstalled (or deferred) app in `HKCU\Software\TrixWinTweaker\DeferredLeftovers`.
pub fn save_deferred_leftover(
    app: &InstalledApp,
    report: &AppTracesReport,
) -> Result<(), String> {
    let mut tracked_fs_paths = Vec::new();
    let mut seen_fs = HashSet::new();
    let mut tracked_reg_targets = Vec::new();
    let mut seen_reg = HashSet::new();

    for item in &report.items {
        match item.kind {
            TraceKind::Folder | TraceKind::File | TraceKind::Shortcut => {
                let p = Path::new(&item.path);
                if p.exists() && !is_hard_blocked_fs_path(p) {
                    let norm = item.path.to_ascii_lowercase();
                    if seen_fs.insert(norm) {
                        tracked_fs_paths.push(item.path.clone());
                    }
                }
            }
            TraceKind::RegistryKey | TraceKind::RegistryValue => {
                if let (Some(hive), Some(ref subkey)) = (item.hive, &item.subkey) {
                    let uniq = format!(
                        "{hive}|{}|{}|{:?}",
                        if item.wow32 { "32" } else { "64" },
                        subkey.to_ascii_lowercase(),
                        item.value_name.as_deref().map(|v| v.to_ascii_lowercase())
                    );
                    if seen_reg.insert(uniq) {
                        tracked_reg_targets.push(DeferredRegRef {
                            hive: hive.to_string(),
                            subkey: subkey.clone(),
                            wow32: item.wow32,
                            value_name: item.value_name.clone(),
                        });
                    }
                }
            }
            TraceKind::Service | TraceKind::ScheduledTask => {}
        }
    }

    if tracked_fs_paths.is_empty() && tracked_reg_targets.is_empty() {
        remove_deferred_leftover(&app.id);
        return Ok(());
    }

    let def_id = if app.id.starts_with("LEFTOVER|DEF|") {
        app.id.clone()
    } else {
        format!("LEFTOVER|DEF|{}", app.id)
    };
    let orig_id = app
        .id
        .strip_prefix("LEFTOVER|DEF|")
        .unwrap_or(&app.id)
        .to_string();

    let entry = DeferredLeftover {
        id: def_id.clone(),
        original_app_id: orig_id.clone(),
        name: app.name.clone(),
        version: app.version.clone(),
        publisher: app.publisher.clone(),
        install_location: app
            .install_location
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        regedit_path: app.regedit_path.clone(),
        registry_hive: app.registry_hive.to_string(),
        registry_subkey: app.registry_subkey.clone(),
        wow32: app.wow32,
        tracked_fs_paths,
        tracked_reg_targets,
    };

    let mut items = load_raw_deferred();
    items.retain(|e| e.id != def_id && e.original_app_id != orig_id);
    items.push(entry);
    write_raw_deferred(&items)
}

/// Removes a deferred leftover entry by its leftover ID or original app ID.
pub fn remove_deferred_leftover(app_id: &str) {
    let mut items = load_raw_deferred();
    let before = items.len();
    items.retain(|e| e.id != app_id && e.original_app_id != app_id);
    if items.len() != before {
        let _ = write_raw_deferred(&items);
    }
}

/// Returns the stored deferred leftover matching `app_id`, if any.
pub fn deferred_entry_for_app_id(app_id: &str) -> Option<DeferredLeftover> {
    load_raw_deferred()
        .into_iter()
        .find(|e| e.id == app_id || e.original_app_id == app_id)
}

/// Loads deferred leftovers, automatically pruning entries whose files and registry keys are all gone.
pub fn prune_and_load_deferred_leftovers() -> Vec<DeferredLeftover> {
    let items = load_raw_deferred();
    if items.is_empty() {
        return Vec::new();
    }
    let before = items.len();
    let kept: Vec<DeferredLeftover> = items
        .into_iter()
        .filter(|entry| {
            let has_fs = entry
                .tracked_fs_paths
                .iter()
                .any(|p| Path::new(p).exists() && !is_hard_blocked_fs_path(Path::new(p)));
            let has_reg = entry.tracked_reg_targets.iter().any(deferred_reg_exists);
            has_fs || has_reg
        })
        .collect();
    if kept.len() != before {
        let _ = write_raw_deferred(&kept);
    }
    kept
}

/// Flags live `Uninstall` registry entries whose uninstaller `.exe` and install folder are both missing.
pub fn flag_broken_uninstall_entries(apps: &mut [InstalledApp]) {
    let fixed_drives: HashSet<char> = list_fixed_drives()
        .into_iter()
        .map(|d| d.letter.to_ascii_uppercase())
        .collect();

    for app in apps.iter_mut() {
        if app.is_system_component
            || matches!(
                app.installer_kind,
                InstallerKind::Msi | InstallerKind::WixBurn | InstallerKind::Leftover
            )
        {
            continue;
        }
        let Some(ref u_str) = app.uninstall_string else {
            continue;
        };
        let u_low = u_str.to_ascii_lowercase();
        if u_low.contains("msiexec")
            || u_low.contains("rundll32")
            || u_low.contains("cmd.exe")
            || u_low.contains("powershell")
            || u_low.contains("package cache")
        {
            continue;
        }
        let Some(exe) = extract_exe_path(u_str) else {
            continue;
        };
        let exe_str = exe.to_string_lossy();
        let Some(drive) = exe_str.chars().next().map(|c| c.to_ascii_uppercase()) else {
            continue;
        };
        if !fixed_drives.is_empty() && !fixed_drives.contains(&drive) {
            continue;
        }
        let loc_exists = app
            .install_location
            .as_ref()
            .is_some_and(|p| p.is_dir());
        if !exe.exists() && !loc_exists {
            app.is_leftover_only = true;
            app.leftover_origin = Some(LeftoverOrigin::BrokenUninstallEntry);
        }
    }
}

/// Strips trailing corporate/domain suffixes and normalizes to lowercase alphanumeric.
pub fn strip_corporate_suffixes(name: &str) -> String {
    let mut s = name.trim().to_lowercase();
    for dom in [".com", ".org", ".net", ".io", ".ru"] {
        if let Some(stripped) = s.strip_suffix(dom) {
            s = stripped.to_string();
        }
    }
    const SUFFIXES: &[&str] = &[
        "software",
        "inc",
        "inc.",
        "llc",
        "llc.",
        "ltd",
        "ltd.",
        "corp",
        "corp.",
        "corporation",
        "company",
        "gmbh",
        "labs",
        "studio",
        "technologies",
        "systems",
    ];
    let mut words: Vec<&str> = s.split_whitespace().collect();
    while words.len() > 1 {
        if let Some(last) = words.last() {
            let clean = last.trim_matches(|c: char| !c.is_alphanumeric() && c != '.');
            if SUFFIXES.iter().any(|&sf| clean == sf) {
                words.pop();
                continue;
            }
        }
        break;
    }
    compact_alnum(&words.join(" "))
}

/// Hard allowlist protecting OS, vendor, driver, browser, runtime, dev-tool, gaming,
/// anti-cheat, and TrixWinTweaker folders/keys from ever being classified as orphaned leftovers.
pub fn is_protected_orphan_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.starts_with('.') || trimmed.starts_with('{') {
        return true;
    }
    let cmp = compact_alnum(trimmed);
    let stripped = strip_corporate_suffixes(trimmed);
    if cmp.len() < 3 {
        return true;
    }

    const PROTECTED: &[&str] = &[
        "microsoft",
        "windows",
        "classes",
        "policies",
        "registeredapplications",
        "clients",
        "odbc",
        "mozilla",
        "google",
        "nvidia",
        "nvidiacorporation",
        "amd",
        "ati",
        "intel",
        "realtek",
        "avolute",
        "nahimic",
        "dolby",
        "asrock",
        "asus",
        "msi",
        "gigabyte",
        "logitech",
        "razer",
        "steelseries",
        "corsair",
        "hyperx",
        "khronos",
        "khronosgroup",
        "vulkan",
        "openal",
        "opengl",
        "directx",
        "directshow",
        "dotnet",
        "python",
        "rust",
        "cargo",
        "git",
        "github",
        "docker",
        "oracle",
        "java",
        "sun",
        "adobe",
        "apple",
        "valve",
        "steam",
        "epic",
        "epicgames",
        "riot",
        "riotgames",
        "battlenet",
        "blizzard",
        "ubisoft",
        "ea",
        "electronicarts",
        "battleye",
        "easyanticheat",
        "vanguard",
        "faceit",
        "jetbrains",
        "visualstudio",
        "vscode",
        "cursor",
        "antigravity",
        "openai",
        "anthropic",
        "trixwintweaker",
        "packagecache",
        "packages",
        "temp",
        "cache",
        "crashdumps",
        "d3dscache",
        "elevateddiagnostics",
        "iconcache",
        "pip",
        "npm",
        "yarn",
        "pnpm",
        "nuget",
        "gradle",
        "maven",
        "go",
        "chocolatey",
        "scoop",
        "winget",
        "wsl",
        "squirreltemp",
        "updater",
        "common",
        "shared",
        "default",
        "public",
        "system",
        "drivers",
        "services",
        "fonts",
        "themes",
        "speech",
        "telemetry",
        "defender",
        "security",
        "onedrive",
        "edge",
        "chromium",
        "webview2",
        "ebwebview",
        "electron",
        "cef",
        "qt",
        "gtk",
        "wxwidgets",
        "lav",
        "appdatalow",
        "wow6432node",
        "environment",
        "thinapp",
        "wine",
    ];
    PROTECTED.iter().any(|&p| cmp == p || stripped == p)
}

fn is_symlink_or_reparse(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & 0x0400) != 0 {
            return true;
        }
    }
    false
}

fn dir_has_any_entry(dir: &Path) -> bool {
    fs::read_dir(dir)
        .ok()
        .and_then(|mut rd| rd.next())
        .is_some()
}

fn dir_contains_exe_shallow(dir: &Path, max_depth: usize) -> bool {
    if !dir.is_dir() || is_symlink_or_reparse(dir) {
        return false;
    }
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    while let Some((cur, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if is_symlink_or_reparse(&p) {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_file() {
                if p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
                {
                    return true;
                }
            } else if ft.is_dir() && depth < max_depth {
                stack.push((p, depth + 1));
            }
        }
    }
    false
}

fn program_files_has_live_app(key_name: &str) -> bool {
    let mut roots = Vec::new();
    if let Some(pf) = std::env::var_os("ProgramFiles").map(PathBuf::from) {
        roots.push(pf);
    }
    if let Some(pf86) = std::env::var_os("ProgramFiles(x86)").map(PathBuf::from) {
        roots.push(pf86);
    }
    for root in roots {
        let cand = root.join(key_name);
        if dir_contains_exe_shallow(&cand, 2) {
            return true;
        }
    }
    false
}

#[cfg(target_os = "windows")]
fn collect_service_image_paths_lower() -> Vec<String> {
    let mut out = Vec::new();
    let root_path = r"SYSTEM\CurrentControlSet\Services";
    let Ok(root) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(root_path, KEY_READ)
    else {
        return out;
    };
    for svc in root.enum_keys().flatten() {
        let sp = format!(r"{root_path}\{svc}");
        let Ok(sk) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(&sp, KEY_READ)
        else {
            continue;
        };
        if let Ok(img) = sk.get_value::<String, _>("ImagePath") {
            let exp = expand_env_simple(&img).replace('/', "\\").to_lowercase();
            out.push(exp);
        }
    }
    out
}

#[cfg(not(target_os = "windows"))]
fn collect_service_image_paths_lower() -> Vec<String> {
    Vec::new()
}

fn collect_valid_shortcut_targets_lower() -> Vec<String> {
    let mut roots = Vec::new();
    if let Some(profile) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
        roots.push(profile.join("Desktop"));
    }
    if let Some(public_dir) = std::env::var_os("PUBLIC").map(PathBuf::from) {
        roots.push(public_dir.join("Desktop"));
    }
    if let Some(roam) = roaming_app_data() {
        roots.push(
            roam.join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs"),
        );
    }
    roots.push(
        program_data()
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs"),
    );

    let mut targets = Vec::new();
    let mut seen_dirs = HashSet::new();
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        let mut stack = vec![(root, 0usize)];
        while let Some((cur, depth)) = stack.pop() {
            let norm = cur.to_string_lossy().to_ascii_lowercase();
            if !seen_dirs.insert(norm) {
                continue;
            }
            let Ok(entries) = fs::read_dir(&cur) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if is_symlink_or_reparse(&p) {
                    continue;
                }
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_dir() && depth < 4 {
                    stack.push((p, depth + 1));
                } else if ft.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("lnk"))
                {
                    if let Ok(bytes) = fs::read(&p) {
                        if let Some(tgt) = parse_lnk_local_target(&bytes) {
                            if Path::new(&tgt).exists() {
                                targets.push(tgt.replace('/', "\\").to_lowercase());
                            }
                        }
                    }
                }
            }
        }
    }
    targets
}

#[cfg(target_os = "windows")]
fn is_abs_drive_path(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 4 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

#[cfg(target_os = "windows")]
fn collect_active_exe_blob(shortcut_targets: &[String], service_paths: &[String]) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut seen_norm: HashSet<String> = HashSet::new();
    let mut push_path = |raw: &str| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        let cmp = compact_alnum(trimmed);
        if cmp.len() >= 4 && seen_norm.insert(cmp.clone()) {
            parts.push(cmp);
        }
    };

    // 1. AppCompatFlags\Compatibility Assistant\Store
    if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
        r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store",
        KEY_READ | KEY_WOW64_64KEY,
    ) {
        for (name, _) in key.enum_values().flatten() {
            if is_abs_drive_path(&name) && Path::new(&name).exists() {
                push_path(&name);
            }
        }
    }

    // 2. HKCR\Local Settings\Software\Microsoft\Windows\Shell\MuiCache
    if let Ok(key) = RegKey::predef(HKEY_CLASSES_ROOT).open_subkey_with_flags(
        r"Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
        KEY_READ | KEY_WOW64_64KEY,
    ) {
        for (name, _) in key.enum_values().flatten() {
            let low = name.to_ascii_lowercase();
            let exe = if let Some(idx) = low.rfind(".friendlyappname") {
                &name[..idx]
            } else if let Some(idx) = low.rfind(".applicationcompany") {
                &name[..idx]
            } else {
                name.as_str()
            };
            if is_abs_drive_path(exe) && Path::new(exe).exists() {
                push_path(exe);
            }
        }
    }

    // 3. Explorer\FeatureUsage\AppSwitched
    if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched",
        KEY_READ | KEY_WOW64_64KEY,
    ) {
        for (name, _) in key.enum_values().flatten() {
            if is_abs_drive_path(&name) && Path::new(&name).exists() {
                push_path(&name);
            }
        }
    }

    // 4. Valid .lnk targets (already verified to exist on disk)
    for tgt in shortcut_targets {
        push_path(tgt);
    }

    // 5. Windows Services ImagePath entries
    for sp in service_paths {
        push_path(sp);
    }

    parts.join("|")
}

#[cfg(target_os = "windows")]
fn key_has_live_exe_value(key: &RegKey) -> bool {
    for (vname, _) in key.enum_values().flatten().take(64) {
        if let Ok(val) = key.get_value::<String, _>(&vname) {
            if extract_exe_path(&val).is_some_and(|p| p.is_file()) {
                return true;
            }
        }
    }
    false
}

#[cfg(target_os = "windows")]
fn hkcu_key_has_live_exe_value_and_children(key_name: &str) -> (bool, Vec<String>, bool) {
    let path = format!(r"Software\{key_name}");
    let Ok(sk) = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(&path, KEY_READ | KEY_WOW64_64KEY)
    else {
        return (false, Vec::new(), false);
    };
    let mut children = Vec::new();
    let has_values = sk.enum_values().next().is_some();
    let mut has_live_exe = key_has_live_exe_value(&sk);

    for child_name in sk.enum_keys().flatten().take(16) {
        if !has_live_exe {
            if let Ok(csk) = sk.open_subkey_with_flags(&child_name, KEY_READ | KEY_WOW64_64KEY) {
                if key_has_live_exe_value(&csk) {
                    has_live_exe = true;
                }
            }
        }
        children.push(child_name);
    }
    let has_content = has_values || !children.is_empty();
    (has_content, children, has_live_exe)
}

fn collect_direct_child_dir_names(dirs: &[PathBuf]) -> Vec<String> {
    let mut out = Vec::new();
    for dir in dirs {
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if out.len() >= 16 {
                return out;
            }
            let p = entry.path();
            if is_symlink_or_reparse(&p) {
                continue;
            }
            if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                out.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
    }
    out
}

fn dirs_modified_within_days(dirs: &[PathBuf], days: u64) -> bool {
    use std::time::{Duration, SystemTime};
    let cutoff = Duration::from_secs(days.saturating_mul(86_400));
    let now = SystemTime::now();
    for root in dirs {
        let mut stack = vec![(root.clone(), 0usize)];
        let mut seen = 0usize;
        while let Some((cur, depth)) = stack.pop() {
            let Ok(rd) = fs::read_dir(&cur) else {
                continue;
            };
            for entry in rd.flatten() {
                if seen >= 200 {
                    break;
                }
                seen += 1;
                let p = entry.path();
                if is_symlink_or_reparse(&p) {
                    continue;
                }
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if meta.is_file() {
                    if let Ok(mtime) = meta.modified() {
                        if let Ok(age) = now.duration_since(mtime) {
                            if age < cutoff {
                                return true;
                            }
                        }
                    }
                } else if meta.is_dir() && depth < 2 {
                    stack.push((p, depth + 1));
                }
            }
        }
    }
    false
}

fn is_generic_child_token(token: &str) -> bool {
    const GENERIC: &[&str] = &[
        "data",
        "cache",
        "temp",
        "logs",
        "shared",
        "config",
        "settings",
        "backup",
        "updater",
        "common",
        "default",
        "current",
        "support",
        "supportinstaller",
        "installer",
        "uninstall",
    ];
    GENERIC.iter().any(|&g| token == g)
}

/// Discovers both user-deferred leftover apps and high-confidence orphaned (`HKCU\Software` ∩ `AppData/ProgramData`) apps.
pub fn scan_leftover_apps(installed: &[InstalledApp]) -> Vec<InstalledApp> {
    let mut out = Vec::new();
    let mut claimed_names_low = HashSet::new();

    let live_ids: HashSet<&str> = installed
        .iter()
        .filter(|a| !a.is_leftover_only)
        .map(|a| a.id.as_str())
        .collect();
    let live_names_cmp: HashSet<String> = installed
        .iter()
        .filter(|a| !a.is_leftover_only)
        .map(|a| compact_alnum(&a.name))
        .filter(|s| !s.is_empty())
        .collect();

    for a in installed {
        if a.is_leftover_only {
            claimed_names_low.insert(a.name.to_lowercase());
        }
    }

    // Step A: Re-hydrate persistent user-deferred leftovers
    for def in prune_and_load_deferred_leftovers() {
        let name_cmp = compact_alnum(&def.name);
        if live_ids.contains(def.original_app_id.as_str())
            || (!name_cmp.is_empty() && live_names_cmp.contains(&name_cmp))
        {
            continue;
        }
        let existing_dirs: Vec<PathBuf> = def
            .tracked_fs_paths
            .iter()
            .map(PathBuf::from)
            .filter(|p| p.is_dir() && !is_hard_blocked_fs_path(p))
            .collect();
        let size_bytes: u64 = existing_dirs
            .iter()
            .map(|d| estimate_dir_size_bounded(d, 1500, 4))
            .sum();
        let install_loc = def
            .install_location
            .as_ref()
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .or_else(|| existing_dirs.first().cloned());
        let reg_hive: &'static str = match def.registry_hive.as_str() {
            "HKLM" => "HKLM",
            _ => "HKCU",
        };
        claimed_names_low.insert(def.name.to_lowercase());
        out.push(InstalledApp {
            id: def.id,
            name: def.name,
            version: def.version,
            publisher: def.publisher,
            install_date_raw: String::new(),
            install_date_display: "—".to_string(),
            size_bytes,
            size_estimated: size_bytes > 0,
            install_location: install_loc,
            uninstall_string: None,
            quiet_uninstall_string: None,
            display_icon: None,
            url_info_about: None,
            registry_hive: reg_hive,
            registry_subkey: def.registry_subkey,
            wow32: def.wow32,
            regedit_path: def.regedit_path,
            arch_label: if reg_hive == "HKLM" {
                if def.wow32 {
                    "x86"
                } else {
                    "x64"
                }
            } else {
                "User"
            },
            installer_kind: InstallerKind::Leftover,
            product_code: None,
            is_system_component: false,
            is_leftover_only: true,
            leftover_origin: Some(LeftoverOrigin::DeferredByUser),
        });
    }

    // Step B: Dual-signal HKCU\Software ∩ (AppData / LocalAppData / ProgramData) orphan scan
    #[cfg(target_os = "windows")]
    {
        let mut installed_tokens: HashSet<String> = HashSet::new();
        let mut blob_parts: Vec<String> = Vec::new();
        for app in installed {
            if app.is_leftover_only {
                continue;
            }
            for src in [
                Some(app.name.as_str()),
                Some(app.publisher.as_str()),
                Some(app.registry_subkey.as_str()),
                app.display_icon.as_deref(),
                app.uninstall_string.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                let trimmed = src.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let c = compact_alnum(trimmed);
                if c.len() >= 3 {
                    installed_tokens.insert(c.clone());
                    blob_parts.push(c);
                }
                let st = strip_corporate_suffixes(trimmed);
                if st.len() >= 3 {
                    installed_tokens.insert(st);
                }
            }
            if let Some(ref loc) = app.install_location {
                let loc_s = loc.to_string_lossy();
                let c = compact_alnum(&loc_s);
                if c.len() >= 3 {
                    blob_parts.push(c);
                }
                if let Some(fname) = loc.file_name().and_then(|s| s.to_str()) {
                    let fc = compact_alnum(fname);
                    if fc.len() >= 3 {
                        installed_tokens.insert(fc);
                    }
                    let fs = strip_corporate_suffixes(fname);
                    if fs.len() >= 3 {
                        installed_tokens.insert(fs);
                    }
                }
            }
        }
        let installed_blob = blob_parts.join("|");

        let mut data_dirs: HashMap<String, Vec<PathBuf>> = HashMap::new();
        let mut data_roots = Vec::new();
        if let Some(r) = roaming_app_data() {
            data_roots.push(r);
        }
        if let Some(l) = local_app_data() {
            data_roots.push(l);
        }
        data_roots.push(program_data());

        for root in data_roots {
            if !root.is_dir() {
                continue;
            }
            let Ok(entries) = fs::read_dir(&root) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_dir() || is_symlink_or_reparse(&p) || is_hard_blocked_fs_path(&p) {
                    continue;
                }
                let fname = entry.file_name().to_string_lossy().into_owned();
                data_dirs.entry(fname.to_lowercase()).or_default().push(p);
            }
        }

        let service_paths = collect_service_image_paths_lower();
        let shortcut_targets = collect_valid_shortcut_targets_lower();
        let active_exe_blob = collect_active_exe_blob(&shortcut_targets, &service_paths);

        if let Ok(sw_root) = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags("Software", KEY_READ | KEY_WOW64_64KEY)
        {
            for key_name in sw_root.enum_keys().flatten() {
                let key_low = key_name.to_lowercase();
                let Some(dirs) = data_dirs.get(&key_low) else {
                    continue;
                };
                if claimed_names_low.contains(&key_low) || is_protected_orphan_name(&key_name) {
                    continue;
                }

                let (has_reg_content, child_subkeys, has_live_exe_ref) =
                    hkcu_key_has_live_exe_value_and_children(&key_name);
                if has_live_exe_ref {
                    continue;
                }

                let mut probe_tokens: Vec<String> = Vec::new();
                let mut push_probe = |raw: &str, filter_generic: bool| {
                    let c = compact_alnum(raw);
                    if c.len() >= 4 && (!filter_generic || !is_generic_child_token(&c)) {
                        probe_tokens.push(c);
                    }
                    let s = strip_corporate_suffixes(raw);
                    if s.len() >= 4 && (!filter_generic || !is_generic_child_token(&s)) {
                        probe_tokens.push(s);
                    }
                };
                push_probe(&key_name, false);
                for ck in &child_subkeys {
                    push_probe(ck, true);
                }
                for cd in collect_direct_child_dir_names(dirs) {
                    push_probe(&cd, true);
                }

                let matched_live_or_installed = probe_tokens.iter().any(|tok| {
                    installed_tokens.contains(tok)
                        || installed_blob.contains(tok.as_str())
                        || active_exe_blob.contains(tok.as_str())
                });
                if matched_live_or_installed {
                    continue;
                }

                if program_files_has_live_app(&key_name) {
                    continue;
                }

                if dirs_modified_within_days(dirs, 7) {
                    continue;
                }

                let has_dir_content = dirs.iter().any(|d| dir_has_any_entry(d));
                if !has_reg_content && !has_dir_content {
                    continue;
                }

                let size_bytes: u64 = dirs
                    .iter()
                    .map(|d| estimate_dir_size_bounded(d, 1500, 4))
                    .sum();
                claimed_names_low.insert(key_low.clone());
                out.push(InstalledApp {
                    id: format!("LEFTOVER|ORPHAN|{key_low}"),
                    name: key_name.clone(),
                    version: String::new(),
                    publisher: String::new(),
                    install_date_raw: String::new(),
                    install_date_display: "—".to_string(),
                    size_bytes,
                    size_estimated: size_bytes > 0,
                    install_location: dirs.first().cloned(),
                    uninstall_string: None,
                    quiet_uninstall_string: None,
                    display_icon: None,
                    url_info_about: None,
                    registry_hive: "HKCU",
                    registry_subkey: String::new(),
                    wow32: false,
                    regedit_path: format!(r"HKEY_CURRENT_USER\Software\{key_name}"),
                    arch_label: "User",
                    installer_kind: InstallerKind::Leftover,
                    product_code: None,
                    is_system_component: false,
                    is_leftover_only: true,
                    leftover_origin: Some(LeftoverOrigin::OrphanedDataAndRegistry),
                });
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_corporate_suffixes_and_protects_vendors() {
        assert_eq!(strip_corporate_suffixes("ChemTable Software"), "chemtable");
        assert_eq!(strip_corporate_suffixes("NVIDIA Corporation"), "nvidia");
        assert_eq!(strip_corporate_suffixes("VoiceAttack.com"), "voiceattack");
        assert_eq!(strip_corporate_suffixes("Adobe Inc."), "adobe");
        assert_eq!(strip_corporate_suffixes("Topaz Labs LLC"), "topaz");

        for protected in [
            "Microsoft",
            "NVIDIA Corporation",
            "A-Volute",
            "TrixWinTweaker",
            "Google",
            "Steam",
            "Mozilla",
            "Realtek",
            "Adobe Inc.",
            "Intel",
        ] {
            assert!(
                is_protected_orphan_name(protected),
                "expected {protected} to be protected from orphan scan"
            );
        }
        assert!(!is_protected_orphan_name("OldUnusedApp"));
        assert!(!is_protected_orphan_name("BoosterX"));
    }

    #[test]
    fn deferred_leftover_json_roundtrip() {
        let orig = vec![DeferredLeftover {
            id: "LEFTOVER|DEF|HKCU|64|Demo".to_string(),
            original_app_id: "HKCU|64|Demo".to_string(),
            name: "Demo App".to_string(),
            version: "2.1".to_string(),
            publisher: "Acme".to_string(),
            install_location: Some(r"C:\Users\demo\AppData\Local\Demo".to_string()),
            regedit_path: r"HKEY_CURRENT_USER\Software\Demo".to_string(),
            registry_hive: "HKCU".to_string(),
            registry_subkey: "Demo".to_string(),
            wow32: false,
            tracked_fs_paths: vec![r"C:\Users\demo\AppData\Local\Demo".to_string()],
            tracked_reg_targets: vec![DeferredRegRef {
                hive: "HKCU".to_string(),
                subkey: r"Software\Demo".to_string(),
                wow32: false,
                value_name: None,
            }],
        }];
        let json = serde_json::to_string(&orig).expect("serialize");
        let parsed: Vec<DeferredLeftover> = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, orig);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn scans_live_leftover_apps_without_false_positives() {
        let all = crate::uninstaller::inventory::scan_installed_apps();
        let leftovers: Vec<&InstalledApp> = all.iter().filter(|a| a.is_leftover_only).collect();
        eprintln!("Leftover scan found {} entries:", leftovers.len());
        for lo in &leftovers {
            eprintln!(
                "  - {} | origin={:?} | size={} B | loc={:?}",
                lo.name, lo.leftover_origin, lo.size_bytes, lo.install_location
            );
        }
        for forbidden in [
            "microsoft",
            "nvidia",
            "a-volute",
            "chemtable software",
            "trixwintweaker",
            "daum",
            "boosterx",
            "geek uninstaller",
            "adamx",
            "icecream",
            "movavi",
            "oneme",
        ] {
            assert!(
                !leftovers
                    .iter()
                    .any(|lo| lo.name.to_lowercase().contains(forbidden)),
                "unexpected false-positive leftover detected containing '{forbidden}'"
            );
        }
    }
}
