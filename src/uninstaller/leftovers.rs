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
    HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY,
    KEY_WOW64_64KEY,
};
#[cfg(target_os = "windows")]
use winreg::RegKey;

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

fn load_raw_deferred() -> Vec<DeferredLeftover> {
    crate::storage::load_deferred_leftovers()
}

fn write_raw_deferred(items: &[DeferredLeftover]) -> Result<(), String> {
    crate::storage::save_deferred_leftovers(items.to_vec()).map(|_| ())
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

/// Saves remaining traces for an uninstalled (or deferred) app directly inside the portable `.exe`
/// (NTFS Alternate Data Stream, or RAM fallback on non-NTFS drives).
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
        "sysinternals",
        "portableapps",
        "branchio",
        "bugsplat",
        "deviceinfo",
        "spoon",
        "turbo",
        "cygnussolutions",
        "indigorose",
        "qtproject",
        "trolltech",
        "identitynexusintegration",
        "boostinterprocess",
        "denuvostore",
        "reprise",
        "whesvc",
        "usoprivate",
        "usoshared",
        "softwaredistribution",
        "squirrelmachineinstalls",
        "windowsholographicdevices",
        "nahimicrestoretool",
        "logishrd",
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

fn is_generic_distinctive_stop_word(token: &str) -> bool {
    const STOPS: &[&str] = &[
        "setup",
        "update",
        "updater",
        "client",
        "helper",
        "player",
        "editor",
        "manager",
        "studio",
        "viewer",
        "driver",
        "server",
        "service",
        "desktop",
        "windows",
        "system",
        "common",
        "shared",
        "tools",
        "utility",
        "installer",
        "portable",
        "program",
        "programs",
        "current",
        "files",
        "games",
        "launcher",
        "browser",
        "plugin",
        "plugins",
        "runtime",
        "engine",
        "shell",
        "store",
        "agent",
        "backup",
        "cache",
        "media",
        "video",
        "audio",
        "image",
        "photo",
        "music",
        "cloud",
        "drive",
        "office",
        "share",
        "express",
        "master",
        "partition",
        "repair",
        "unlocker",
        "version",
        "release",
        "local",
        "roaming",
        "appdata",
        "users",
        "windowsapps",
        "originprogs",
        "portableprogs",
    ];
    STOPS.iter().any(|&s| token == s)
}

#[cfg(target_os = "windows")]
struct LiveAppIndex {
    installed_tokens: HashSet<String>,
    installed_blob: String,
    active_exe_blob: String,
    live_distinctive_words: Vec<String>,
}

#[cfg(target_os = "windows")]
impl LiveAppIndex {
    fn build(installed: &[InstalledApp]) -> Self {
        let mut installed_tokens: HashSet<String> = HashSet::new();
        let mut blob_parts: Vec<String> = Vec::new();
        let mut distinctive_set: HashSet<String> = HashSet::new();
        let mut distinctive_words: Vec<String> = Vec::new();

        let mut push_distinctive = |raw: &str| {
            for seg in raw.split(|c: char| !c.is_alphanumeric()) {
                let tok: String = seg.chars().flat_map(|c| c.to_lowercase()).collect();
                if tok.len() >= 5
                    && !is_generic_distinctive_stop_word(&tok)
                    && distinctive_set.insert(tok.clone())
                {
                    distinctive_words.push(tok);
                }
            }
        };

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
            push_distinctive(&app.name);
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
                    push_distinctive(fname);
                }
            }
        }

        // Also pull distinctive folder/exe stems from live AppCompatFlags\Store & MuiCache entries
        let mut add_live_exe_stems = |exe_path: &str| {
            let p = Path::new(exe_path);
            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                push_distinctive(stem);
            }
            if let Some(parent) = p.parent().and_then(|d| d.file_name()).and_then(|s| s.to_str()) {
                push_distinctive(parent);
            }
        };
        if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
            r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store",
            KEY_READ | KEY_WOW64_64KEY,
        ) {
            for (name, _) in key.enum_values().flatten() {
                if is_abs_drive_path(&name) && Path::new(&name).exists() {
                    add_live_exe_stems(&name);
                }
            }
        }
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
                    add_live_exe_stems(exe);
                }
            }
        }

        let service_paths = collect_service_image_paths_lower();
        let shortcut_targets = collect_valid_shortcut_targets_lower();
        let active_exe_blob = collect_active_exe_blob(&shortcut_targets, &service_paths);

        Self {
            installed_tokens,
            installed_blob: blob_parts.join("|"),
            active_exe_blob,
            live_distinctive_words: distinctive_words,
        }
    }

    fn is_live_token(&self, tok: &str) -> bool {
        if tok.len() >= 3 && self.installed_tokens.contains(tok) {
            return true;
        }
        if tok.len() >= 4
            && (self.installed_blob.contains(tok) || self.active_exe_blob.contains(tok))
        {
            return true;
        }
        if tok.len() >= 6
            && self
                .live_distinctive_words
                .iter()
                .any(|w| tok.contains(w.as_str()))
        {
            return true;
        }
        false
    }

    fn is_live_name(&self, raw: &str, child_names: &[String]) -> bool {
        let c = compact_alnum(raw);
        if self.is_live_token(&c) {
            return true;
        }
        let s = strip_corporate_suffixes(raw);
        if s != c && self.is_live_token(&s) {
            return true;
        }
        for child in child_names {
            let cc = compact_alnum(child);
            if cc.len() >= 4 && !is_generic_child_token(&cc) && self.is_live_token(&cc) {
                return true;
            }
            let cs = strip_corporate_suffixes(child);
            if cs.len() >= 4 && !is_generic_child_token(&cs) && self.is_live_token(&cs) {
                return true;
            }
        }
        false
    }
}

fn is_electron_profile_dir(dir: &Path) -> bool {
    const MARKERS: &[&str] = &[
        "Local Storage",
        "Code Cache",
        "GPUCache",
        "Session Storage",
        "IndexedDB",
        "DawnCache",
        "blob_storage",
        "Service Worker",
        "Network",
        "Preferences",
    ];
    let mut hits = 0usize;
    for m in MARKERS {
        if dir.join(m).exists() {
            hits += 1;
            if hits >= 2 {
                return true;
            }
        }
    }
    dir.join("Local Storage").exists() && dir.join("Cache").exists()
}

fn strip_updater_suffix(dir_name: &str) -> Option<&str> {
    let low = dir_name.to_lowercase();
    for suffix in ["-updater", "_updater"] {
        if low.ends_with(suffix) {
            return Some(&dir_name[..dir_name.len() - suffix.len()]);
        }
    }
    None
}

fn clean_updater_display_name(raw_stem: &str) -> String {
    let mut s = raw_stem.trim().trim_start_matches('@').to_string();
    for tail in ["-electron", "_electron", "-desktop", "_desktop", "-app", "_app"] {
        let low = s.to_lowercase();
        if low.ends_with(tail) && s.len() > tail.len() + 2 {
            s.truncate(s.len() - tail.len());
            break;
        }
    }
    let words: Vec<String> = s
        .split(['-', '_', ' '])
        .filter(|w| !w.is_empty())
        .map(|w| {
            if w.len() <= 2 && w.bytes().all(|b| b.is_ascii_alphabetic()) {
                w.to_ascii_uppercase()
            } else {
                let mut ch = w.chars();
                match ch.next() {
                    Some(first) => first.to_uppercase().collect::<String>() + ch.as_str(),
                    None => String::new(),
                }
            }
        })
        .collect();
    if words.is_empty() {
        raw_stem.to_string()
    } else {
        words.join(" ")
    }
}

#[cfg(target_os = "windows")]
fn is_plain_guid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 38 || b[0] != b'{' || b[37] != b'}' {
        return false;
    }
    b[1..37]
        .iter()
        .enumerate()
        .all(|(i, &ch)| if matches!(i, 8 | 13 | 18 | 23) { ch == b'-' } else { ch.is_ascii_hexdigit() })
}

#[cfg(target_os = "windows")]
fn scan_stub_uninstall_entries(
    live_index: &LiveAppIndex,
    claimed_cmp: &mut HashSet<String>,
    out: &mut Vec<InstalledApp>,
) {
    let hives: [(&'static str, winreg::HKEY, bool); 3] = [
        ("HKLM", HKEY_LOCAL_MACHINE, false),
        ("HKLM", HKEY_LOCAL_MACHINE, true),
        ("HKCU", HKEY_CURRENT_USER, false),
    ];
    let subroot = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";

    for (hive_name, hkey, wow32) in hives {
        let flags = KEY_READ | if wow32 { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
        let Ok(root) = RegKey::predef(hkey).open_subkey_with_flags(subroot, flags) else {
            continue;
        };
        for sub in root.enum_keys().flatten() {
            let Ok(sk) = root.open_subkey_with_flags(&sub, flags) else {
                continue;
            };
            let uninst = sk
                .get_value::<String, _>("UninstallString")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let quiet = sk
                .get_value::<String, _>("QuietUninstallString")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if uninst.is_some() || quiet.is_some() {
                continue;
            }
            if sk.get_value::<u32, _>("SystemComponent").unwrap_or(0) == 1 {
                continue;
            }
            let sub_low = sub.to_ascii_lowercase();
            let is_inno_stub = sub_low.ends_with("_is1") || sub_low.ends_with("_is2");
            let disp = sk
                .get_value::<String, _>("DisplayName")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            if !is_inno_stub && disp.is_none() {
                continue;
            }
            if is_plain_guid(&sub) {
                continue;
            }
            if let Some(ref loc) = sk
                .get_value::<String, _>("InstallLocation")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                if Path::new(loc).is_dir() {
                    continue;
                }
            }

            let display_name = if let Some(dn) = disp {
                let dn_up = dn.to_ascii_uppercase();
                if dn_up.contains("KB")
                    && dn_up
                        .split(|c: char| !c.is_ascii_alphanumeric())
                        .any(|t| t.starts_with("KB") && t.len() >= 8)
                {
                    continue;
                }
                dn
            } else {
                let stripped = sub
                    .strip_suffix("_is1")
                    .or_else(|| sub.strip_suffix("_is2"))
                    .or_else(|| sub.strip_suffix("_IS1"))
                    .or_else(|| sub.strip_suffix("_IS2"))
                    .unwrap_or(&sub)
                    .trim_matches(|c| c == '{' || c == '}' || c == ' ');
                if stripped.len() < 3 || is_plain_guid(&format!("{{{stripped}}}")) {
                    continue;
                }
                stripped.to_string()
            };

            let cmp = compact_alnum(&display_name);
            if cmp.len() < 3
                || is_protected_orphan_name(&display_name)
                || claimed_cmp.contains(&cmp)
                || live_index.is_live_name(&display_name, &[])
                || program_files_has_live_app(&display_name)
            {
                continue;
            }

            let regedit_path = match (hive_name, wow32) {
                ("HKLM", true) => format!(
                    r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{sub}"
                ),
                ("HKLM", false) => format!(
                    r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{sub}"
                ),
                _ => format!(
                    r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Uninstall\{sub}"
                ),
            };
            claimed_cmp.insert(cmp);
            out.push(InstalledApp {
                id: format!("LEFTOVER|STUB|{hive_name}|{}|{sub_low}", if wow32 { "32" } else { "64" }),
                name: display_name,
                version: String::new(),
                publisher: String::new(),
                install_date_raw: String::new(),
                install_date_display: "—".to_string(),
                size_bytes: 0,
                size_estimated: false,
                install_location: None,
                uninstall_string: None,
                quiet_uninstall_string: None,
                display_icon: None,
                url_info_about: None,
                registry_hive: hive_name,
                registry_subkey: sub,
                wow32,
                regedit_path,
                arch_label: match (hive_name, wow32) {
                    ("HKLM", false) => "x64",
                    ("HKLM", true) => "x86",
                    _ => "User",
                },
                installer_kind: InstallerKind::Leftover,
                product_code: None,
                is_system_component: false,
                is_leftover_only: true,
                leftover_origin: Some(LeftoverOrigin::BrokenUninstallEntry),
                extra_leftover_paths: Vec::new(),
            });
        }
    }
}

/// Discovers user-deferred leftovers, stub/broken Uninstall entries, orphaned (`HKCU\Software` ∩ `AppData/ProgramData`),
/// orphaned Electron / `*-updater` / multi-root AppData folders, and empty `HKCU\Software\<Vendor>\<Product>` shells.
pub fn scan_leftover_apps(installed: &[InstalledApp]) -> Vec<InstalledApp> {
    let mut out = Vec::new();
    let mut claimed_cmp = HashSet::new();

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
            let c = compact_alnum(&a.name);
            if !c.is_empty() {
                claimed_cmp.insert(c);
            }
        }
    }

    // Detector 1: Re-hydrate persistent user-deferred leftovers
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
        if !name_cmp.is_empty() {
            claimed_cmp.insert(name_cmp);
        }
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
            extra_leftover_paths: Vec::new(),
        });
    }

    #[cfg(target_os = "windows")]
    {
        let live_index = LiveAppIndex::build(installed);

        // Detector 2: Stub / partial Uninstall entries (e.g. `{4DDiG File Repair}_is1`)
        scan_stub_uninstall_entries(&live_index, &mut claimed_cmp, &mut out);

        // Gather AppData / LocalAppData / ProgramData directories once for Detectors 3 & 4
        let roaming_root = roaming_app_data();
        let local_root = local_app_data();
        let pd_root = program_data();

        let mut data_dirs: HashMap<String, (String, Vec<PathBuf>)> = HashMap::new();
        for root in [roaming_root.as_deref(), local_root.as_deref(), Some(pd_root.as_path())]
            .into_iter()
            .flatten()
        {
            if !root.is_dir() {
                continue;
            }
            let Ok(entries) = fs::read_dir(root) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_dir() || is_symlink_or_reparse(&p) || is_hard_blocked_fs_path(&p) {
                    continue;
                }
                let fname = entry.file_name().to_string_lossy().into_owned();
                data_dirs
                    .entry(fname.to_lowercase())
                    .or_insert_with(|| (fname, Vec::new()))
                    .1
                    .push(p);
            }
        }

        // Detector 3: Dual-signal HKCU\Software ∩ (AppData / LocalAppData / ProgramData)
        if let Ok(sw_root) = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags("Software", KEY_READ | KEY_WOW64_64KEY)
        {
            for key_name in sw_root.enum_keys().flatten() {
                let key_low = key_name.to_lowercase();
                let Some((_, dirs)) = data_dirs.get(&key_low) else {
                    continue;
                };
                let cmp = compact_alnum(&key_name);
                if claimed_cmp.contains(&cmp) || is_protected_orphan_name(&key_name) {
                    continue;
                }

                let (has_reg_content, child_subkeys, has_live_exe_ref) =
                    hkcu_key_has_live_exe_value_and_children(&key_name);
                if has_live_exe_ref {
                    continue;
                }

                let mut all_children = child_subkeys;
                all_children.extend(collect_direct_child_dir_names(dirs));
                if live_index.is_live_name(&key_name, &all_children) {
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
                claimed_cmp.insert(cmp);
                let extra_paths = if dirs.len() > 1 {
                    dirs[1..].to_vec()
                } else {
                    Vec::new()
                };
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
                    extra_leftover_paths: extra_paths,
                });
            }
        }

        // Pre-collect %LOCALAPPDATA%\*-updater directories for Detectors 4a & 4b
        let mut updater_dirs: Vec<(String, String, PathBuf)> = Vec::new();
        if let Some(ref lroot) = local_root {
            if let Ok(rd) = fs::read_dir(lroot) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if !p.is_dir() || is_symlink_or_reparse(&p) || is_hard_blocked_fs_path(&p) {
                        continue;
                    }
                    let fname = entry.file_name().to_string_lossy().into_owned();
                    if let Some(raw_stem) = strip_updater_suffix(&fname) {
                        if !raw_stem.trim().is_empty() {
                            let stem_owned = raw_stem.to_string();
                            updater_dirs.push((fname, stem_owned, p));
                        }
                    }
                }
            }
        }
        let mut consumed_updaters: HashSet<String> = HashSet::new();

        // Detector 4a: Orphaned Electron profile folders in %APPDATA% (merging matching -updater folders)
        if let Some(ref rroot) = roaming_root {
            if let Ok(rd) = fs::read_dir(rroot) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if !p.is_dir() || is_symlink_or_reparse(&p) || is_hard_blocked_fs_path(&p) {
                        continue;
                    }
                    if !is_electron_profile_dir(&p) {
                        continue;
                    }
                    let fname = entry.file_name().to_string_lossy().into_owned();
                    let cmp = compact_alnum(&fname);
                    if cmp.len() < 3
                        || claimed_cmp.contains(&cmp)
                        || is_protected_orphan_name(&fname)
                    {
                        continue;
                    }
                    let child_dirs = collect_direct_child_dir_names(std::slice::from_ref(&p));
                    if live_index.is_live_name(&fname, &child_dirs)
                        || program_files_has_live_app(&fname)
                    {
                        continue;
                    }

                    let mut all_dirs: Vec<PathBuf> = vec![p.clone()];
                    let fname_low = fname.to_lowercase();
                    if let Some(ref lroot) = local_root {
                        let sib = lroot.join(&fname);
                        if sib.is_dir() && !is_symlink_or_reparse(&sib) {
                            all_dirs.push(sib);
                        }
                    }
                    let pd_sib = pd_root.join(&fname);
                    if pd_sib.is_dir() && !is_symlink_or_reparse(&pd_sib) {
                        all_dirs.push(pd_sib);
                    }
                    let mut matched_upd_keys = Vec::new();
                    for (ufname, raw_stem, upath) in &updater_dirs {
                        if consumed_updaters.contains(ufname) {
                            continue;
                        }
                        let cleaned = clean_updater_display_name(raw_stem);
                        let upd_cmp = compact_alnum(&cleaned);
                        let raw_cmp = compact_alnum(raw_stem);
                        let matches = upd_cmp == cmp
                            || raw_cmp == cmp
                            || (cmp.len() >= 5
                                && (raw_cmp.starts_with(&cmp)
                                    || raw_cmp.ends_with(&cmp)
                                    || upd_cmp.starts_with(&cmp)));
                        if matches {
                            all_dirs.push(upath.clone());
                            matched_upd_keys.push(ufname.clone());
                        }
                    }

                    if dirs_modified_within_days(&all_dirs, 7) {
                        continue;
                    }
                    for k in matched_upd_keys {
                        consumed_updaters.insert(k);
                    }
                    let size_bytes: u64 = all_dirs
                        .iter()
                        .map(|d| estimate_dir_size_bounded(d, 1500, 4))
                        .sum();
                    let extra_paths = if all_dirs.len() > 1 {
                        all_dirs[1..].to_vec()
                    } else {
                        Vec::new()
                    };
                    claimed_cmp.insert(cmp);
                    out.push(InstalledApp {
                        id: format!("LEFTOVER|APPDATA|{fname_low}"),
                        name: fname,
                        version: String::new(),
                        publisher: String::new(),
                        install_date_raw: String::new(),
                        install_date_display: "—".to_string(),
                        size_bytes,
                        size_estimated: size_bytes > 0,
                        install_location: Some(p),
                        uninstall_string: None,
                        quiet_uninstall_string: None,
                        display_icon: None,
                        url_info_about: None,
                        registry_hive: "HKCU",
                        registry_subkey: String::new(),
                        wow32: false,
                        regedit_path: String::new(),
                        arch_label: "User",
                        installer_kind: InstallerKind::Leftover,
                        product_code: None,
                        is_system_component: false,
                        is_leftover_only: true,
                        leftover_origin: Some(LeftoverOrigin::OrphanedAppData),
                        extra_leftover_paths: extra_paths,
                    });
                }
            }
        }

        // Detector 4b: Remaining unconsumed %LOCALAPPDATA%\*-updater folders
        for (ufname, raw_stem, upath) in updater_dirs {
            if consumed_updaters.contains(&ufname) || !dir_has_any_entry(&upath) {
                continue;
            }
            let display_name = clean_updater_display_name(&raw_stem);
            let cmp = compact_alnum(&display_name);
            let raw_cmp = compact_alnum(&raw_stem);
            if cmp.len() < 3
                || claimed_cmp.contains(&cmp)
                || is_protected_orphan_name(&display_name)
                || is_protected_orphan_name(&raw_stem)
                || live_index.is_live_name(&display_name, &[])
                || live_index.is_live_token(&raw_cmp)
                || program_files_has_live_app(&display_name)
                || dirs_modified_within_days(std::slice::from_ref(&upath), 7)
            {
                continue;
            }
            let size_bytes = estimate_dir_size_bounded(&upath, 1500, 4);
            claimed_cmp.insert(cmp);
            out.push(InstalledApp {
                id: format!("LEFTOVER|UPDATER|{}", ufname.to_lowercase()),
                name: display_name,
                version: String::new(),
                publisher: String::new(),
                install_date_raw: String::new(),
                install_date_display: "—".to_string(),
                size_bytes,
                size_estimated: size_bytes > 0,
                install_location: Some(upath),
                uninstall_string: None,
                quiet_uninstall_string: None,
                display_icon: None,
                url_info_about: None,
                registry_hive: "HKCU",
                registry_subkey: String::new(),
                wow32: false,
                regedit_path: String::new(),
                arch_label: "User",
                installer_kind: InstallerKind::Leftover,
                product_code: None,
                is_system_component: false,
                is_leftover_only: true,
                leftover_origin: Some(LeftoverOrigin::OrphanedAppData),
                extra_leftover_paths: Vec::new(),
            });
        }

        // Detector 4c: Multi-root AppData/ProgramData folders (>= 2 of Roaming/Local/ProgramData)
        for (key_low, (display_name, dirs)) in &data_dirs {
            if dirs.len() < 2 {
                continue;
            }
            let cmp = compact_alnum(display_name);
            if cmp.len() < 3 || claimed_cmp.contains(&cmp) || is_protected_orphan_name(display_name) {
                continue;
            }
            let child_dirs = collect_direct_child_dir_names(dirs);
            if live_index.is_live_name(display_name, &child_dirs)
                || program_files_has_live_app(display_name)
                || dirs_modified_within_days(dirs, 7)
            {
                continue;
            }
            let size_bytes: u64 = dirs
                .iter()
                .map(|d| estimate_dir_size_bounded(d, 1500, 4))
                .sum();
            let extra_paths = dirs[1..].to_vec();
            claimed_cmp.insert(cmp);
            out.push(InstalledApp {
                id: format!("LEFTOVER|MULTIROOT|{key_low}"),
                name: display_name.clone(),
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
                regedit_path: String::new(),
                arch_label: "User",
                installer_kind: InstallerKind::Leftover,
                product_code: None,
                is_system_component: false,
                is_leftover_only: true,
                leftover_origin: Some(LeftoverOrigin::OrphanedAppData),
                extra_leftover_paths: extra_paths,
            });
        }

        // Detector 5: Empty HKCU\Software\<Vendor>\<Product> shell keys (e.g. EaseUS Partition Master)
        if let Ok(sw_root) = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags("Software", KEY_READ | KEY_WOW64_64KEY)
        {
            for vendor_name in sw_root.enum_keys().flatten() {
                let v_cmp = compact_alnum(&vendor_name);
                if v_cmp.len() < 3
                    || claimed_cmp.contains(&v_cmp)
                    || is_protected_orphan_name(&vendor_name)
                {
                    continue;
                }
                let Ok(vsk) = sw_root.open_subkey_with_flags(&vendor_name, KEY_READ | KEY_WOW64_64KEY)
                else {
                    continue;
                };
                if vsk.enum_values().next().is_some() {
                    continue;
                }
                let child_names: Vec<String> = vsk.enum_keys().flatten().take(3).collect();
                if child_names.is_empty() || child_names.len() > 2 {
                    continue;
                }
                let mut all_children_empty = true;
                for cn in &child_names {
                    let Ok(csk) = vsk.open_subkey_with_flags(cn, KEY_READ | KEY_WOW64_64KEY) else {
                        all_children_empty = false;
                        break;
                    };
                    if csk.enum_values().next().is_some() || csk.enum_keys().next().is_some() {
                        all_children_empty = false;
                        break;
                    }
                }
                if !all_children_empty {
                    continue;
                }
                if live_index.is_live_name(&vendor_name, &child_names)
                    || program_files_has_live_app(&vendor_name)
                    || child_names
                        .iter()
                        .any(|cn| is_protected_orphan_name(cn) || program_files_has_live_app(cn))
                {
                    continue;
                }

                let display_name = if child_names.len() == 1 {
                    let ch = &child_names[0];
                    if ch.to_lowercase().contains(&vendor_name.to_lowercase()) || ch.len() >= 6 {
                        ch.clone()
                    } else {
                        format!("{vendor_name} — {ch}")
                    }
                } else {
                    vendor_name.clone()
                };
                let d_cmp = compact_alnum(&display_name);
                if claimed_cmp.contains(&d_cmp) {
                    continue;
                }
                claimed_cmp.insert(v_cmp);
                claimed_cmp.insert(d_cmp);
                out.push(InstalledApp {
                    id: format!("LEFTOVER|REG|{}", v_cmp_key(&vendor_name)),
                    name: display_name,
                    version: String::new(),
                    publisher: vendor_name.clone(),
                    install_date_raw: String::new(),
                    install_date_display: "—".to_string(),
                    size_bytes: 0,
                    size_estimated: false,
                    install_location: None,
                    uninstall_string: None,
                    quiet_uninstall_string: None,
                    display_icon: None,
                    url_info_about: None,
                    registry_hive: "HKCU",
                    registry_subkey: String::new(),
                    wow32: false,
                    regedit_path: format!(r"HKEY_CURRENT_USER\Software\{vendor_name}"),
                    arch_label: "User",
                    installer_kind: InstallerKind::Leftover,
                    product_code: None,
                    is_system_component: false,
                    is_leftover_only: true,
                    leftover_origin: Some(LeftoverOrigin::OrphanedRegistryOnly),
                    extra_leftover_paths: Vec::new(),
                });
            }
        }
    }

    out
}

#[cfg(target_os = "windows")]
fn v_cmp_key(s: &str) -> String {
    s.trim().to_ascii_lowercase()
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
                "  - {} | origin={:?} | size={} B | loc={:?} | extra={:?}",
                lo.name, lo.leftover_origin, lo.size_bytes, lo.install_location, lo.extra_leftover_paths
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
            "comfyui",
            "vk",
            "pdf architect",
            "dlss",
            "discord",
            "antigravity",
            "cursor",
            "unlocker",
            "max",
            "amd",
            "mozilla",
            "nuget",
            "steelseries",
            "losslesscut",
            "ytdownloader",
        ] {
            assert!(
                !leftovers
                    .iter()
                    .any(|lo| lo.name.to_lowercase().contains(forbidden)),
                "unexpected false-positive leftover detected containing '{forbidden}'"
            );
        }

        // Positive live checks when traces exist on this PC
        if let Some(roam) = roaming_app_data() {
            if roam.join("Vortex").is_dir() {
                let vortex = leftovers
                    .iter()
                    .find(|lo| lo.name.to_lowercase().contains("vortex"))
                    .expect("expected Vortex leftover to be detected");
                let rep = crate::uninstaller::traces::scan_app_traces(vortex, &all);
                let paths_low: Vec<String> = rep
                    .items
                    .iter()
                    .map(|it| it.path.to_lowercase())
                    .collect();
                assert!(
                    paths_low.iter().any(|p| p.contains(r"appdata\roaming\vortex")),
                    "expected Vortex traces to include AppData\\Roaming\\Vortex, got {paths_low:?}"
                );
                if let Some(local) = local_app_data() {
                    if local.join("vortex-updater").is_dir() {
                        assert!(
                            paths_low.iter().any(|p| p.contains("vortex-updater")),
                            "expected Vortex traces to include vortex-updater, got {paths_low:?}"
                        );
                    }
                }
            }
        }
        if RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(r"Software\EaseUS\EaseUS Partition Master", KEY_READ)
            .is_ok()
        {
            let easeus = leftovers
                .iter()
                .find(|lo| {
                    let n = lo.name.to_lowercase();
                    n.contains("easeus") || n.contains("partition master")
                })
                .expect("expected EaseUS Partition Master leftover to be detected");
            let rep = crate::uninstaller::traces::scan_app_traces(easeus, &all);
            assert!(
                rep.items
                    .iter()
                    .any(|it| it.path.to_lowercase().contains(r"software\easeus")),
                "expected EaseUS traces to include HKEY_CURRENT_USER\\Software\\EaseUS"
            );
        }
        if RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{4DDiG File Repair}_is1",
                KEY_READ | KEY_WOW64_32KEY,
            )
            .is_ok()
        {
            assert!(
                leftovers
                    .iter()
                    .any(|lo| lo.name.to_lowercase().contains("4ddig")),
                "expected 4DDiG File Repair stub Uninstall leftover to be detected"
            );
        }
    }
}
