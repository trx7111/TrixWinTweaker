use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::i18n::Language;
use crate::tweaks::cleanup::{list_fixed_drives, local_app_data, program_data, roaming_app_data};
use crate::tweaks::registry_cleanup::extract_firewall_app_path;
use crate::tweaks::shortcuts::parse_lnk_local_target;
use crate::uninstaller::inventory::{
    expand_env_simple, extract_exe_path, InstalledApp, LeftoverOrigin,
};

#[cfg(target_os = "windows")]
use winreg::enums::{
    HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY,
    KEY_WOW64_64KEY, RegType,
};
#[cfg(target_os = "windows")]
use winreg::{RegKey, HKEY};

const MAX_FILES_COUNT_PER_DIR: usize = 25_000;
const MAX_DIR_DEPTH_COUNT: usize = 8;
const MAX_REG_SUBKEYS_PER_ROOT: usize = 250;
const MAX_REG_DEPTH: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceConfidence {
    High,
    Medium,
    #[allow(dead_code)]
    Low,
}

impl TraceConfidence {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (TraceConfidence::High, Language::Ru) => "Высокая",
            (TraceConfidence::High, Language::En) => "High",
            (TraceConfidence::Medium, Language::Ru) => "Средняя",
            (TraceConfidence::Medium, Language::En) => "Medium",
            (TraceConfidence::Low, Language::Ru) => "Низкая",
            (TraceConfidence::Low, Language::En) => "Low",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceKind {
    RegistryKey,
    RegistryValue,
    Folder,
    #[allow(dead_code)]
    File,
    Shortcut,
    Service,
    ScheduledTask,
}

#[derive(Debug, Clone)]
pub struct RegParamPreview {
    pub name: String,
    pub value: String,
    pub reg_type: String,
}

#[derive(Debug, Clone)]
pub struct TraceItem {
    pub id: String,
    pub kind: TraceKind,
    pub confidence: TraceConfidence,
    pub reason_ru: String,
    pub reason_en: String,
    pub path: String,
    pub size_bytes: u64,
    pub file_count: usize,
    pub hive: Option<&'static str>,
    pub subkey: Option<String>,
    pub value_name: Option<String>,
    pub wow32: bool,
    pub reg_params: Vec<RegParamPreview>,
}

impl TraceItem {
    pub fn reason(&self, lang: Language) -> &str {
        match lang {
            Language::Ru => &self.reason_ru,
            Language::En => &self.reason_en,
        }
    }

    pub fn is_registry(&self) -> bool {
        matches!(self.kind, TraceKind::RegistryKey | TraceKind::RegistryValue)
    }
}

#[derive(Debug, Clone)]
pub struct AppTracesReport {
    #[allow(dead_code)]
    pub app_id: String,
    #[allow(dead_code)]
    pub app_name: String,
    pub items: Vec<TraceItem>,
    pub registry_count: usize,
    pub registry_keys_count: usize,
    pub registry_values_count: usize,
    pub disk_count: usize,
    #[allow(dead_code)]
    pub total_bytes: u64,
}

pub fn is_hard_blocked_fs_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim().trim_end_matches(['\\', '/']).replace('/', "\\");
    if trimmed.is_empty() {
        return true;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() <= 3 || bytes[1] != b':' || bytes[2] != b'\\' {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = &lower[3..];
    if rest.is_empty() {
        return true;
    }
    if rest.contains("trixwintweaker") {
        return true;
    }

    const BLOCKED_EXACT: &[&str] = &[
        "windows",
        "windows\\system32",
        "windows\\syswow64",
        "windows\\winsxs",
        "windows\\servicing",
        "windows\\temp",
        "windows\\installer",
        "windows\\system32\\tasks",
        "program files",
        "program files (x86)",
        "program files\\common files",
        "program files (x86)\\common files",
        "program files\\windowsapps",
        "program files\\windows defender",
        "programdata",
        "programdata\\microsoft",
        "programdata\\microsoft\\windows",
        "programdata\\microsoft\\windows defender",
        "users",
        "users\\public",
        "users\\default",
    ];
    if BLOCKED_EXACT.iter().any(|&b| rest == b) {
        return true;
    }
    if rest.starts_with("windows\\")
        && !rest.starts_with("windows\\system32\\tasks\\")
    {
        return true;
    }
    if rest.starts_with("program files\\windowsapps\\")
        || rest.starts_with("program files\\windows defender\\")
        || rest.starts_with("programdata\\microsoft\\windows defender\\")
    {
        return true;
    }

    if let Some(after_users) = rest.strip_prefix("users\\") {
        let mut comps = after_users.split('\\').filter(|c| !c.is_empty());
        let _user = comps.next();
        match (comps.next(), comps.next(), comps.next(), comps.next()) {
            (None, _, _, _) => return true,
            (Some(sub), None, _, _)
                if matches!(
                    sub,
                    "appdata"
                        | "desktop"
                        | "documents"
                        | "downloads"
                        | "pictures"
                        | "music"
                        | "videos"
                        | "saved games"
                        | "contacts"
                        | "favorites"
                        | "links"
                        | "onedrive"
                        | "temp"
                        | ".cache"
                        | ".config"
                ) =>
            {
                return true;
            }
            (Some("appdata"), Some(bucket), None, _)
                if matches!(bucket, "local" | "roaming" | "locallow") =>
            {
                return true;
            }
            (Some("appdata"), Some("local"), Some(leaf), None)
                if matches!(leaf, "temp" | "packages" | "programs" | "microsoft") =>
            {
                return true;
            }
            (Some("appdata"), Some("local"), Some("microsoft"), Some(_)) => return true,
            (Some("appdata"), Some("roaming"), Some("microsoft"), _) => return true,
            _ => {}
        }
    }

    false
}

pub fn is_hard_blocked_reg_path(hive: &str, subkey: &str) -> bool {
    let clean = subkey.trim().trim_matches('\\').to_ascii_lowercase();
    if clean.is_empty() {
        return true;
    }
    if clean.contains("trixwintweaker") {
        return true;
    }
    const BLOCKED_EXACT: &[&str] = &[
        "software",
        "software\\microsoft",
        "software\\classes",
        "software\\policies",
        "software\\wow6432node",
        "software\\microsoft\\windows",
        "software\\microsoft\\windows\\currentversion",
        "software\\microsoft\\windows\\currentversion\\uninstall",
        "software\\microsoft\\windows\\currentversion\\run",
        "software\\microsoft\\windows\\currentversion\\runonce",
        "software\\microsoft\\windows\\currentversion\\app paths",
        "system\\currentcontrolset\\services",
        "software\\classes\\clsid",
        "software\\classes\\applications",
    ];
    if BLOCKED_EXACT.iter().any(|&b| clean == b) {
        return true;
    }
    if hive.eq_ignore_ascii_case("HKLM")
        && (clean == "system" || clean.starts_with("software\\microsoft\\windows defender"))
    {
        return true;
    }
    if clean == "software\\microsoft\\windows\\currentversion\\explorer"
        || clean == "software\\policies\\microsoft"
    {
        return true;
    }
    false
}

fn is_stop_word(token: &str) -> bool {
    const STOPS: &[&str] = &[
        "common", "tools", "tool", "update", "updater", "setup", "app", "apps", "data", "bin",
        "cache", "temp", "logs", "log", "microsoft", "windows", "system", "installer", "client",
        "launcher", "runtime", "driver", "drivers", "shared", "public", "default", "steam",
        "program", "programs", "software", "files", "local", "roaming", "package", "packages",
        "config", "settings", "desktop", "user", "users", "portable", "games", "game", "windowsapps",
        "version", "ver", "release", "edition", "free", "pro", "plus", "studio", "inc", "llc",
        "ltd", "corp", "corporation", "company", "software", "technologies", "labs", "google",
        "adobe", "valve", "mozilla", "nvidia", "amd", "intel", "realtek", "oracle", "apple",
        "jetbrains", "autodesk", "riot", "epic", "discord",
    ];
    STOPS.iter().any(|&s| token == s)
}

fn extract_major_minor_versions(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            if i < chars.len() && chars[i] == '.' {
                let dot = i;
                i += 1;
                let m_start = i;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
                if i > m_start {
                    let prev_ok = start == 0 || !chars[start - 1].is_ascii_alphanumeric();
                    if prev_ok {
                        let maj: String = chars[start..dot].iter().collect();
                        let min: String = chars[m_start..i].iter().collect();
                        out.push(format!("{maj}.{min}"));
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

fn normalize_display_base(raw: &str) -> String {
    let mut s = raw.trim().to_lowercase();
    for tag in [
        "(x64)", "(x86)", "(64-bit)", "(32-bit)", "64-bit", "32-bit", "win64", "win32",
    ] {
        s = s.replace(tag, " ");
    }
    // Strip trailing version words like "version 1.2.3" / "версия 1.2.3" / "v1.2.3"
    let tokens: Vec<&str> = s
        .split(|c: char| !c.is_alphanumeric() && c != '.' && c != '-' && c != '_')
        .filter(|t| !t.is_empty())
        .collect();
    let mut kept = Vec::new();
    let mut skip_next = false;
    for tok in tokens {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(tok, "version" | "ver" | "версия" | "release" | "build") {
            skip_next = true;
            continue;
        }
        let stripped_v = tok.strip_prefix('v').unwrap_or(tok);
        let looks_like_ver = !stripped_v.is_empty()
            && stripped_v.contains('.')
            && stripped_v
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'.' || b == b'-');
        if looks_like_ver && !kept.is_empty() {
            continue;
        }
        kept.push(tok);
    }
    kept.join(" ").trim().to_string()
}

pub(crate) fn compact_alnum(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

fn vendor_claimed_by_other_app(vendor_norm: &str, app: &InstalledApp, all_apps: &[InstalledApp]) -> bool {
    let v_cmp = compact_alnum(vendor_norm);
    if v_cmp.len() < 3 {
        return true;
    }
    for other in all_apps {
        if other.id == app.id {
            continue;
        }
        let other_pub = compact_alnum(&other.publisher);
        let other_name = compact_alnum(&other.name);
        if (!other_pub.is_empty() && (other_pub == v_cmp || other_pub.starts_with(&v_cmp)))
            || (!other_name.is_empty() && (other_name == v_cmp || other_name.starts_with(&v_cmp)))
        {
            return true;
        }
        if let Some(ref loc) = other.install_location {
            let loc_low = loc.to_string_lossy().to_lowercase();
            if loc_low.contains(&format!("\\{vendor_norm}\\"))
                || loc_low.ends_with(&format!("\\{vendor_norm}"))
            {
                return true;
            }
        }
    }
    false
}

/// Strict BHUninstaller + DeepUninstall matching rule:
/// - Rejects generic stop-words and too-short names
/// - Enforces version awareness (`Python 3.13` never matches `Python 3.14`)
/// - Never matches arbitrary substrings (`Fire` never matches `Firefox`)
/// - Protects folders/keys claimed by another installed app of the same vendor
pub fn strict_name_matches(
    candidate: &str,
    app: &InstalledApp,
    all_apps: &[InstalledApp],
    under_publisher_dir: bool,
) -> Option<(TraceConfidence, &'static str, &'static str)> {
    let cand_clean = candidate.trim();
    if cand_clean.is_empty() {
        return None;
    }
    let cand_base = normalize_display_base(cand_clean);
    let cand_cmp = compact_alnum(&cand_base);
    if cand_cmp.len() < 3 || is_stop_word(&cand_cmp) {
        return None;
    }

    let app_base = normalize_display_base(&app.name);
    let app_cmp = compact_alnum(&app_base);
    if app_cmp.len() < 3 {
        return None;
    }

    // Version guard: if app name has explicit major.minor and candidate has a DIFFERENT one, reject!
    let app_vers = extract_major_minor_versions(&app.name);
    let cand_vers = extract_major_minor_versions(cand_clean);
    if !app_vers.is_empty() && !cand_vers.is_empty() && !cand_vers.iter().any(|v| app_vers.contains(v)) {
        return None;
    }

    // Exact match against another installed app (respecting version tags!) -> never touch it!
    for other in all_apps {
        if other.id == app.id {
            continue;
        }
        let o_base = normalize_display_base(&other.name);
        if compact_alnum(&o_base) == cand_cmp {
            let other_vers = extract_major_minor_versions(&other.name);
            let same_or_unversioned = other_vers.is_empty()
                || cand_vers.is_empty()
                || cand_vers.iter().any(|v| other_vers.contains(v));
            if same_or_unversioned {
                return None;
            }
        }
    }

    // 1. Exact compact name match (e.g. "Cent Browser" == "CentBrowser")
    if cand_cmp == app_cmp {
        if under_publisher_dir {
            return Some((
                TraceConfidence::High,
                "Точное совпадение имени программы внутри папки издателя",
                "Exact app name match inside publisher folder",
            ));
        }
        return Some((
            TraceConfidence::High,
            "Точное совпадение имени программы",
            "Exact application name match",
        ));
    }

    // 2. Also match exact directory name of InstallLocation (e.g. `Discord`, `7-Zip`, `Antigravity`)
    if let Some(ref loc) = app.install_location {
        if let Some(fname) = loc.file_name().and_then(|s| s.to_str()) {
            let dir_cmp = compact_alnum(fname);
            if dir_cmp.len() >= 4 && !is_stop_word(&dir_cmp) && cand_cmp == dir_cmp {
                // Ensure no other app lives in a sibling with same folder name
                let shared_by_other = all_apps.iter().any(|o| {
                    o.id != app.id
                        && o.install_location
                            .as_ref()
                            .and_then(|p| p.file_name())
                            .and_then(|s| s.to_str())
                            .map(|s| compact_alnum(s) == dir_cmp)
                            .unwrap_or(false)
                });
                if !shared_by_other {
                    return Some((
                        TraceConfidence::High,
                        "Совпадает с именем папки установки программы",
                        "Matches the application install folder name",
                    ));
                }
            }
        }
    }

    // 3. Exact first distinctive word match (e.g. "7-Zip" or "Kimi" when candidate is exact word)
    let first_word = app_base.split_whitespace().next().unwrap_or("");
    let first_cmp = compact_alnum(first_word);
    if first_cmp.len() >= 4
        && !is_stop_word(&first_cmp)
        && cand_cmp == first_cmp
        && !vendor_claimed_by_other_app(first_word, app, all_apps)
    {
        // Only Medium unless directly inside publisher folder
        return Some((
            if under_publisher_dir {
                TraceConfidence::High
            } else {
                TraceConfidence::Medium
            },
            "Совпадает с основным словом названия программы (нет других программ с этим именем)",
            "Matches the primary word of the app name (unique among installed apps)",
        ));
    }

    // 4. Whole-word match inside publisher folder (e.g. publisher="Google", app="Google Chrome", folder="Chrome")
    if under_publisher_dir && !app.publisher.is_empty() {
        let pub_cmp = compact_alnum(&app.publisher);
        if !pub_cmp.is_empty() && app_cmp.starts_with(&pub_cmp) {
            let trimmed_product = app_cmp[pub_cmp.len()..].trim();
            if trimmed_product.len() >= 4
                && !is_stop_word(trimmed_product)
                && cand_cmp == trimmed_product
            {
                return Some((
                    TraceConfidence::High,
                    "Имя продукта внутри общей папки издателя",
                    "Product name inside the shared publisher folder",
                ));
            }
        }
    }

    // 5. Delimiter-safe app-data / updater suffix (e.g. "kimi-desktop", "kimi-desktop-updater")
    if app_cmp.len() >= 4 && !is_stop_word(&app_cmp) {
        let cand_low = cand_clean.to_lowercase();
        if let Some(rest) = cand_low.strip_prefix(&app_base) {
            if let Some(after_delim) = rest
                .strip_prefix('-')
                .or_else(|| rest.strip_prefix('_'))
                .or_else(|| rest.strip_prefix(' '))
            {
                const DATA_SUFFIXES: &[&str] = &[
                    "desktop",
                    "updater",
                    "desktop-updater",
                    "client",
                    "app",
                    "launcher",
                    "cache",
                    "helper",
                    "agent",
                    "service",
                ];
                let after_trim = after_delim.trim();
                if DATA_SUFFIXES.iter().any(|&s| after_trim == s) {
                    return Some((
                        TraceConfidence::Medium,
                        "Папка данных или обновления программы",
                        "Application data or updater folder",
                    ));
                }
            }
        }
    }

    None
}

fn path_starts_with_ci(candidate: &str, dir_prefix_lower: &str) -> bool {
    let low = candidate.trim().replace('/', "\\").to_ascii_lowercase();
    if low == dir_prefix_lower {
        return true;
    }
    if let Some(rest) = low.strip_prefix(dir_prefix_lower) {
        return rest.starts_with('\\');
    }
    false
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

fn count_dir_stats_bounded(dir: &Path, max_files: usize, max_depth: usize) -> (u64, usize) {
    if !dir.is_dir() || is_symlink_or_reparse(dir) {
        return (0, 0);
    }
    let mut bytes = 0u64;
    let mut files = 0usize;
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
            if ft.is_dir() {
                if depth < max_depth {
                    stack.push((p, depth + 1));
                }
            } else if ft.is_file() {
                if let Ok(m) = entry.metadata() {
                    bytes = bytes.saturating_add(m.len());
                }
                files += 1;
                if files >= max_files {
                    return (bytes, files);
                }
            }
        }
    }
    (bytes, files)
}

#[cfg(target_os = "windows")]
fn hive_handle(name: &str) -> Option<HKEY> {
    match name {
        "HKCU" => Some(HKEY_CURRENT_USER),
        "HKLM" => Some(HKEY_LOCAL_MACHINE),
        "HKCR" => Some(HKEY_CLASSES_ROOT),
        _ => None,
    }
}

#[cfg(target_os = "windows")]
fn hive_display_name(name: &str) -> &'static str {
    match name {
        "HKCU" => "HKEY_CURRENT_USER",
        "HKLM" => "HKEY_LOCAL_MACHINE",
        "HKCR" => "HKEY_CLASSES_ROOT",
        _ => "HKEY_UNKNOWN",
    }
}

#[cfg(target_os = "windows")]
fn format_reg_value_preview(key: &RegKey, name: &str, vtype: &RegType, raw: &[u8]) -> (String, &'static str) {
    match vtype {
        RegType::REG_SZ | RegType::REG_EXPAND_SZ => {
            let s = key.get_value::<String, _>(name).unwrap_or_default();
            let t = if matches!(vtype, RegType::REG_EXPAND_SZ) {
                "REG_EXPAND_SZ"
            } else {
                "REG_SZ"
            };
            (s, t)
        }
        RegType::REG_DWORD => {
            let v = key.get_value::<u32, _>(name).unwrap_or(0);
            (format!("{v} (0x{v:X})"), "REG_DWORD")
        }
        RegType::REG_QWORD => {
            let v = key.get_value::<u64, _>(name).unwrap_or(0);
            (format!("{v} (0x{v:X})"), "REG_QWORD")
        }
        RegType::REG_MULTI_SZ => {
            let v = key
                .get_value::<Vec<String>, _>(name)
                .map(|l| l.join("; "))
                .unwrap_or_default();
            (v, "REG_MULTI_SZ")
        }
        RegType::REG_BINARY => {
            let hex: String = raw
                .iter()
                .take(16)
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(" ");
            let suffix = if raw.len() > 16 { " ..." } else { "" };
            (format!("{hex}{suffix}"), "REG_BINARY")
        }
        _ => (format!("({} B)", raw.len()), "REG_OTHER"),
    }
}

#[cfg(target_os = "windows")]
fn read_key_params(hive: &str, subkey: &str, wow32: bool) -> (Vec<RegParamPreview>, u64) {
    let Some(h) = hive_handle(hive) else {
        return (Vec::new(), 0);
    };
    let flags = KEY_READ | if wow32 { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
    let Ok(key) = RegKey::predef(h).open_subkey_with_flags(subkey, flags) else {
        return (Vec::new(), 0);
    };
    let mut params = Vec::new();
    let mut bytes = 0u64;
    for (name, val) in key.enum_values().flatten().take(100) {
        let (preview, tname) = format_reg_value_preview(&key, &name, &val.vtype, &val.bytes);
        bytes = bytes.saturating_add((name.len() + val.bytes.len()) as u64);
        params.push(RegParamPreview {
            name: if name.is_empty() {
                "(По умолчанию)".to_string()
            } else {
                name
            },
            value: preview,
            reg_type: tname.to_string(),
        });
    }
    (params, bytes)
}

#[cfg(target_os = "windows")]
fn push_reg_key_tree(
    hive: &'static str,
    subkey: &str,
    wow32: bool,
    confidence: TraceConfidence,
    reason_ru: &str,
    reason_en: &str,
    depth: usize,
    budget: &mut usize,
    seen: &mut HashSet<String>,
    out: &mut Vec<TraceItem>,
) {
    if *budget == 0 || depth > MAX_REG_DEPTH || is_hard_blocked_reg_path(hive, subkey) {
        return;
    }
    let id = format!(
        "RK|{hive}|{}|{}",
        if wow32 { "32" } else { "64" },
        subkey.to_ascii_lowercase()
    );
    if !seen.insert(id.clone()) {
        return;
    }
    let Some(h) = hive_handle(hive) else {
        return;
    };
    let flags = KEY_READ | if wow32 { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
    let Ok(key) = RegKey::predef(h).open_subkey_with_flags(subkey, flags) else {
        return;
    };
    *budget = budget.saturating_sub(1);
    let (params, bytes) = read_key_params(hive, subkey, wow32);
    let full_path = format!("{}\\{subkey}", hive_display_name(hive));
    out.push(TraceItem {
        id,
        kind: TraceKind::RegistryKey,
        confidence,
        reason_ru: reason_ru.to_string(),
        reason_en: reason_en.to_string(),
        path: full_path,
        size_bytes: bytes.max(64),
        file_count: 1,
        hive: Some(hive),
        subkey: Some(subkey.to_string()),
        value_name: None,
        wow32,
        reg_params: params,
    });
    if depth < MAX_REG_DEPTH {
        for child in key.enum_keys().flatten() {
            if *budget == 0 {
                break;
            }
            let child_path = format!("{subkey}\\{child}");
            push_reg_key_tree(
                hive,
                &child_path,
                wow32,
                confidence,
                reason_ru,
                reason_en,
                depth + 1,
                budget,
                seen,
                out,
            );
        }
    }
}

#[cfg(target_os = "windows")]
fn push_reg_value_trace(
    hive: &'static str,
    subkey: &str,
    wow32: bool,
    value_name: &str,
    confidence: TraceConfidence,
    reason_ru: &str,
    reason_en: &str,
    seen: &mut HashSet<String>,
    out: &mut Vec<TraceItem>,
) {
    if is_hard_blocked_reg_path(hive, subkey) {
        return;
    }
    let id = format!(
        "RV|{hive}|{}|{}|{}",
        if wow32 { "32" } else { "64" },
        subkey.to_ascii_lowercase(),
        value_name.to_ascii_lowercase()
    );
    if !seen.insert(id.clone()) {
        return;
    }
    let Some(h) = hive_handle(hive) else {
        return;
    };
    let flags = KEY_READ | if wow32 { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
    let Ok(key) = RegKey::predef(h).open_subkey_with_flags(subkey, flags) else {
        return;
    };
    let Ok(raw) = key.get_raw_value(value_name) else {
        return;
    };
    let (val_preview, tname) = format_reg_value_preview(&key, value_name, &raw.vtype, &raw.bytes);
    let est = (value_name.len() + raw.bytes.len()) as u64;
    let full_path = format!("{}\\{subkey}", hive_display_name(hive));
    out.push(TraceItem {
        id,
        kind: TraceKind::RegistryValue,
        confidence,
        reason_ru: reason_ru.to_string(),
        reason_en: reason_en.to_string(),
        path: full_path,
        size_bytes: est.max(16),
        file_count: 1,
        hive: Some(hive),
        subkey: Some(subkey.to_string()),
        value_name: Some(value_name.to_string()),
        wow32,
        reg_params: vec![RegParamPreview {
            name: value_name.to_string(),
            value: val_preview,
            reg_type: tname.to_string(),
        }],
    });
}

fn push_fs_folder_trace(
    dir: &Path,
    confidence: TraceConfidence,
    reason_ru: &str,
    reason_en: &str,
    seen: &mut HashSet<String>,
    out: &mut Vec<TraceItem>,
) {
    if !dir.is_dir() || is_hard_blocked_fs_path(dir) || is_symlink_or_reparse(dir) {
        return;
    }
    let norm = dir.to_string_lossy().to_ascii_lowercase();
    let id = format!("FS|{norm}");
    if !seen.insert(id.clone()) {
        return;
    }
    let (bytes, files) = count_dir_stats_bounded(dir, MAX_FILES_COUNT_PER_DIR, MAX_DIR_DEPTH_COUNT);
    out.push(TraceItem {
        id,
        kind: TraceKind::Folder,
        confidence,
        reason_ru: reason_ru.to_string(),
        reason_en: reason_en.to_string(),
        path: dir.to_string_lossy().into_owned(),
        size_bytes: bytes,
        file_count: files.max(1),
        hive: None,
        subkey: None,
        value_name: None,
        wow32: false,
        reg_params: Vec::new(),
    });
}

fn scan_data_roots_for_app(
    app: &InstalledApp,
    all_apps: &[InstalledApp],
    seen: &mut HashSet<String>,
    out: &mut Vec<TraceItem>,
) {
    let mut bases = Vec::new();
    if let Some(r) = roaming_app_data() {
        bases.push(r);
    }
    if let Some(l) = local_app_data() {
        bases.push(l);
    }
    if let Some(profile) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
        bases.push(profile.join("AppData").join("LocalLow"));
    }
    bases.push(program_data());

    let pub_cmp = compact_alnum(&app.publisher);

    for base in bases {
        if !base.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&base) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_dir() || is_symlink_or_reparse(&p) {
                continue;
            }
            let dir_name = entry.file_name().to_string_lossy().into_owned();
            let dir_cmp = compact_alnum(&dir_name);

            // Direct match under AppData / ProgramData
            if let Some((conf, ru, en)) = strict_name_matches(&dir_name, app, all_apps, false) {
                // Double-check vendor safety: never grab a shared publisher root like AppData\Local\Google
                if !(pub_cmp.len() >= 3
                    && dir_cmp == pub_cmp
                    && vendor_claimed_by_other_app(&dir_name, app, all_apps))
                {
                    push_fs_folder_trace(&p, conf, ru, en, seen, out);
                    continue;
                }
            }

            // One level deeper inside a matching publisher folder (e.g. AppData\Local\Google\Chrome)
            if pub_cmp.len() >= 3
                && (dir_cmp == pub_cmp
                    || (dir_cmp.len() >= 4 && pub_cmp.starts_with(&dir_cmp)))
            {
                if let Ok(sub_entries) = fs::read_dir(&p) {
                    for sub in sub_entries.flatten() {
                        let sp = sub.path();
                        if !sp.is_dir() || is_symlink_or_reparse(&sp) {
                            continue;
                        }
                        let sub_name = sub.file_name().to_string_lossy().into_owned();
                        if let Some((conf, ru, en)) =
                            strict_name_matches(&sub_name, app, all_apps, true)
                        {
                            push_fs_folder_trace(&sp, conf, ru, en, seen, out);
                        }
                    }
                }
            }
        }
    }
}

fn scan_shortcuts_for_app(
    app: &InstalledApp,
    all_apps: &[InstalledApp],
    install_loc_lower: Option<&str>,
    seen: &mut HashSet<String>,
    out: &mut Vec<TraceItem>,
) {
    let mut roots = Vec::new();
    if let Some(profile) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
        roots.push(profile.join("Desktop"));
    }
    if let Some(public_dir) = std::env::var_os("PUBLIC").map(PathBuf::from) {
        roots.push(public_dir.join("Desktop"));
    }
    if let Some(roaming) = roaming_app_data() {
        roots.push(
            roaming
                .join("Microsoft")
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

    for root in roots {
        if !root.is_dir() {
            continue;
        }
        let mut stack = vec![root];
        while let Some(cur) = stack.pop() {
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
                if ft.is_dir() {
                    stack.push(p);
                } else if ft.is_file() {
                    let is_lnk = p
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case("lnk"))
                        .unwrap_or(false);
                    if !is_lnk {
                        continue;
                    }
                    let mut matched: Option<(TraceConfidence, &'static str, &'static str)> = None;
                    if let Some(loc_low) = install_loc_lower {
                        if let Ok(bytes) = fs::read(&p) {
                            if let Some(target) = parse_lnk_local_target(&bytes) {
                                if path_starts_with_ci(&target, loc_low) {
                                    matched = Some((
                                        TraceConfidence::High,
                                        "Ярлык ведёт в папку установки программы",
                                        "Shortcut points into the application install folder",
                                    ));
                                }
                            }
                        }
                    }
                    if matched.is_none() {
                        if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                            if let Some((_, ru, en)) =
                                strict_name_matches(stem, app, all_apps, false)
                            {
                                matched = Some((TraceConfidence::Medium, ru, en));
                            }
                        }
                    }
                    if let Some((conf, ru, en)) = matched {
                        let norm = p.to_string_lossy().to_ascii_lowercase();
                        let id = format!("LNK|{norm}");
                        if seen.insert(id.clone()) {
                            let bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
                            out.push(TraceItem {
                                id,
                                kind: TraceKind::Shortcut,
                                confidence: conf,
                                reason_ru: ru.to_string(),
                                reason_en: en.to_string(),
                                path: p.to_string_lossy().into_owned(),
                                size_bytes: bytes,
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

#[cfg(target_os = "windows")]
fn scan_software_reg_for_app(
    hive: &'static str,
    parent: &str,
    wow32: bool,
    app: &InstalledApp,
    all_apps: &[InstalledApp],
    seen: &mut HashSet<String>,
    out: &mut Vec<TraceItem>,
) {
    let Some(h) = hive_handle(hive) else {
        return;
    };
    let flags = KEY_READ | if wow32 { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
    let Ok(root) = RegKey::predef(h).open_subkey_with_flags(parent, flags) else {
        return;
    };
    let pub_cmp = compact_alnum(&app.publisher);
    let mut budget = MAX_REG_SUBKEYS_PER_ROOT;

    for sub in root.enum_keys().flatten() {
        if budget == 0 {
            break;
        }
        let full_sub = format!("{parent}\\{sub}");
        if is_hard_blocked_reg_path(hive, &full_sub) {
            continue;
        }
        let sub_cmp = compact_alnum(&sub);
        if let Some((conf, ru, en)) = strict_name_matches(&sub, app, all_apps, false) {
            if !(pub_cmp.len() >= 3
                && sub_cmp == pub_cmp
                && vendor_claimed_by_other_app(&sub, app, all_apps))
            {
                push_reg_key_tree(
                    hive, &full_sub, wow32, conf, ru, en, 0, &mut budget, seen, out,
                );
                continue;
            }
        }
        if pub_cmp.len() >= 3
            && (sub_cmp == pub_cmp || (sub_cmp.len() >= 4 && pub_cmp.starts_with(&sub_cmp)))
        {
            if let Ok(vendor_key) = root.open_subkey_with_flags(&sub, flags) {
                for child in vendor_key.enum_keys().flatten() {
                    if budget == 0 {
                        break;
                    }
                    let child_sub = format!("{full_sub}\\{child}");
                    if let Some((conf, ru, en)) =
                        strict_name_matches(&child, app, all_apps, true)
                    {
                        push_reg_key_tree(
                            hive, &child_sub, wow32, conf, ru, en, 0, &mut budget, seen, out,
                        );
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn scan_install_loc_reg_refs(
    app: &InstalledApp,
    all_apps: &[InstalledApp],
    loc_low: &str,
    seen: &mut HashSet<String>,
    out: &mut Vec<TraceItem>,
) {
    // 1. Run / RunOnce
    for (hive, wow32) in [("HKCU", false), ("HKLM", false), ("HKLM", true)] {
        let Some(h) = hive_handle(hive) else {
            continue;
        };
        let flags = KEY_READ | if wow32 { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
        for rk in [
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ] {
            if let Ok(key) = RegKey::predef(h).open_subkey_with_flags(rk, flags) {
                for (name, _) in key.enum_values().flatten() {
                    if let Ok(val) = key.get_value::<String, _>(&name) {
                        if let Some(exe) = extract_exe_path(&val) {
                            if path_starts_with_ci(&exe.to_string_lossy(), loc_low) {
                                push_reg_value_trace(
                                    hive,
                                    rk,
                                    wow32,
                                    &name,
                                    TraceConfidence::High,
                                    "Запись автозапуска ссылается на папку программы",
                                    "Startup entry points to the app folder",
                                    seen,
                                    out,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. App Paths
    for (hive, wow32) in [("HKCU", false), ("HKLM", false)] {
        let Some(h) = hive_handle(hive) else {
            continue;
        };
        let flags = KEY_READ | if wow32 { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
        let parent = r"Software\Microsoft\Windows\CurrentVersion\App Paths";
        if let Ok(root) = RegKey::predef(h).open_subkey_with_flags(parent, flags) {
            let mut budget = 32usize;
            for sub in root.enum_keys().flatten() {
                if let Ok(sk) = root.open_subkey_with_flags(&sub, flags) {
                    if let Ok(def_val) = sk.get_value::<String, _>("") {
                        if let Some(exe) = extract_exe_path(&def_val) {
                            if path_starts_with_ci(&exe.to_string_lossy(), loc_low) {
                                push_reg_key_tree(
                                    hive,
                                    &format!("{parent}\\{sub}"),
                                    wow32,
                                    TraceConfidence::High,
                                    "Запись App Paths ссылается на папку программы",
                                    "App Paths entry points to the app folder",
                                    0,
                                    &mut budget,
                                    seen,
                                    out,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. FirewallRules
    let fw_path = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
    if let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(fw_path, KEY_READ) {
        for (name, _) in key.enum_values().flatten() {
            if let Ok(rule) = key.get_value::<String, _>(&name) {
                if let Some(app_exe) = extract_firewall_app_path(&rule) {
                    let expanded = expand_env_simple(app_exe);
                    if path_starts_with_ci(&expanded, loc_low) {
                        push_reg_value_trace(
                            "HKLM",
                            fw_path,
                            false,
                            &name,
                            TraceConfidence::High,
                            "Правило Брандмауэра Windows для файла из папки программы",
                            "Windows Firewall rule for a file in the app folder",
                            seen,
                            out,
                        );
                    }
                }
            }
        }
    }

    // 4. Shell MuiCache
    let mui_path = r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache";
    if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(mui_path, KEY_READ) {
        for (name, _) in key.enum_values().flatten() {
            let clean = name
                .strip_suffix(".FriendlyAppName")
                .or_else(|| name.strip_suffix(".ApplicationCompany"))
                .unwrap_or(&name);
            if path_starts_with_ci(clean, loc_low) {
                push_reg_value_trace(
                    "HKCU",
                    mui_path,
                    false,
                    &name,
                    TraceConfidence::High,
                    "Запись кэша названий (MuiCache) для файла программы",
                    "MuiCache entry referencing the app executable",
                    seen,
                    out,
                );
            }
        }
    }

    // 5. Classes\Applications & Classes\CLSID
    for (hive, base) in [
        ("HKCU", r"Software\Classes"),
        ("HKLM", r"SOFTWARE\Classes"),
    ] {
        let Some(h) = hive_handle(hive) else {
            continue;
        };
        let apps_root = format!(r"{base}\Applications");
        if let Ok(root) = RegKey::predef(h).open_subkey_with_flags(&apps_root, KEY_READ | KEY_WOW64_64KEY) {
            let mut budget = 64usize;
            for sub in root.enum_keys().flatten() {
                let cmd_path = format!(r"{apps_root}\{sub}\shell\open\command");
                if let Ok(ck) = RegKey::predef(h).open_subkey_with_flags(&cmd_path, KEY_READ | KEY_WOW64_64KEY) {
                    if let Ok(val) = ck.get_value::<String, _>("") {
                        if let Some(exe) = extract_exe_path(&val) {
                            if path_starts_with_ci(&exe.to_string_lossy(), loc_low) {
                                push_reg_key_tree(
                                    hive,
                                    &format!(r"{apps_root}\{sub}"),
                                    false,
                                    TraceConfidence::High,
                                    "Запись меню «Открыть с помощью» ссылается на программу",
                                    "Open With entry points to the app executable",
                                    0,
                                    &mut budget,
                                    seen,
                                    out,
                                );
                            }
                        }
                    }
                }
            }
        }

        let mut matched_clsids: HashSet<String> = HashSet::new();
        let clsid_root = format!(r"{base}\CLSID");
        for wow32 in [false, true] {
            if hive == "HKCU" && wow32 {
                continue;
            }
            let view_flags = KEY_READ | if wow32 { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
            if let Ok(root) = RegKey::predef(h).open_subkey_with_flags(&clsid_root, view_flags) {
                let mut budget = 64usize;
                for clsid in root.enum_keys().flatten() {
                    if !clsid.starts_with('{') {
                        continue;
                    }
                    for srv in ["InprocServer32", "LocalServer32"] {
                        let sp = format!(r"{clsid_root}\{clsid}\{srv}");
                        if let Ok(sk) = RegKey::predef(h).open_subkey_with_flags(&sp, view_flags) {
                            if let Ok(val) = sk.get_value::<String, _>("") {
                                let exp = expand_env_simple(val.trim().trim_matches('"'));
                                if path_starts_with_ci(&exp, loc_low) {
                                    matched_clsids.insert(clsid.to_ascii_uppercase());
                                    push_reg_key_tree(
                                        hive,
                                        &format!(r"{clsid_root}\{clsid}"),
                                        wow32,
                                        TraceConfidence::High,
                                        "COM-объект ссылается на файл из папки программы",
                                        "COM object points to a binary inside the app folder",
                                        0,
                                        &mut budget,
                                        seen,
                                        out,
                                    );
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        // ProgId associations pointing inside InstallLocation
        if let Ok(root) = RegKey::predef(h).open_subkey_with_flags(base, KEY_READ | KEY_WOW64_64KEY) {
            let mut budget = 80usize;
            for prog_id in root.enum_keys().flatten() {
                if budget == 0 {
                    break;
                }
                if prog_id.starts_with('.')
                    || prog_id.starts_with('*')
                    || prog_id.eq_ignore_ascii_case("CLSID")
                    || prog_id.eq_ignore_ascii_case("Interface")
                    || prog_id.eq_ignore_ascii_case("TypeLib")
                    || prog_id.eq_ignore_ascii_case("AppID")
                    || prog_id.eq_ignore_ascii_case("Applications")
                    || prog_id.eq_ignore_ascii_case("Directory")
                    || prog_id.eq_ignore_ascii_case("Drive")
                    || prog_id.eq_ignore_ascii_case("Folder")
                    || prog_id.eq_ignore_ascii_case("Local Settings")
                    || prog_id.starts_with("AppX")
                    || prog_id.starts_with("ms-")
                {
                    continue;
                }
                let mut hit = false;
                for rel in [r"shell\open\command", "DefaultIcon"] {
                    let check_path = format!(r"{base}\{prog_id}\{rel}");
                    if let Ok(ck) = RegKey::predef(h).open_subkey_with_flags(&check_path, KEY_READ | KEY_WOW64_64KEY) {
                        if let Ok(val) = ck.get_value::<String, _>("") {
                            let exp = expand_env_simple(val.trim().trim_matches('"'));
                            if let Some(exe) = extract_exe_path(&exp) {
                                if path_starts_with_ci(&exe.to_string_lossy(), loc_low) {
                                    hit = true;
                                    break;
                                }
                            } else if exp.to_ascii_lowercase().contains(loc_low) {
                                hit = true;
                                break;
                            }
                        }
                    }
                }
                if hit {
                    push_reg_key_tree(
                        hive,
                        &format!(r"{base}\{prog_id}"),
                        false,
                        TraceConfidence::High,
                        "Ассоциация типа файлов ссылается на программу",
                        "File type association points to the application",
                        0,
                        &mut budget,
                        seen,
                        out,
                    );
                }
            }
        }

        // Shell Extensions (ContextMenuHandlers / DragDropHandlers)
        for sx_rel in [
            r"*\shellex\ContextMenuHandlers",
            r"Directory\shellex\ContextMenuHandlers",
            r"Directory\shellex\DragDropHandlers",
            r"Directory\Background\shellex\ContextMenuHandlers",
            r"Drive\shellex\DragDropHandlers",
            r"Folder\shellex\ContextMenuHandlers",
            r"Folder\shellex\DragDropHandlers",
        ] {
            let sx_path = format!(r"{base}\{sx_rel}");
            if let Ok(root) = RegKey::predef(h).open_subkey_with_flags(&sx_path, KEY_READ | KEY_WOW64_64KEY) {
                let mut budget = 32usize;
                for sub in root.enum_keys().flatten() {
                    let full_sx = format!(r"{sx_path}\{sub}");
                    let def_matches_clsid = RegKey::predef(h)
                        .open_subkey_with_flags(&full_sx, KEY_READ | KEY_WOW64_64KEY)
                        .ok()
                        .and_then(|sk| sk.get_value::<String, _>("").ok())
                        .map(|v| matched_clsids.contains(&v.trim().to_ascii_uppercase()))
                        .unwrap_or(false);
                    let name_matches = strict_name_matches(&sub, app, all_apps, false).is_some();
                    if def_matches_clsid || name_matches {
                        push_reg_key_tree(
                            hive,
                            &full_sx,
                            false,
                            TraceConfidence::High,
                            "Расширение контекстного меню Проводника",
                            "Explorer context menu shell extension",
                            0,
                            &mut budget,
                            seen,
                            out,
                        );
                    }
                }
            }
        }

        // Shell Extensions\Approved matching our CLSIDs
        if hive == "HKLM" && !matched_clsids.is_empty() {
            let appv_path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved";
            if let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(appv_path, KEY_READ | KEY_WOW64_64KEY) {
                for (name, _) in key.enum_values().flatten() {
                    if matched_clsids.contains(&name.trim().to_ascii_uppercase()) {
                        push_reg_value_trace(
                            "HKLM",
                            appv_path,
                            false,
                            &name,
                            TraceConfidence::High,
                            "Одобренное расширение оболочки Windows для программы",
                            "Approved Windows shell extension for this app",
                            seen,
                            out,
                        );
                    }
                }
            }
        }
    }

    // 5b. AppCompatFlags, FeatureUsage, and SharedDLLs value names referencing InstallLocation
    let extra_val_keys: [(&'static str, &str, &str, &str); 4] = [
        (
            "HKCU",
            r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store",
            "История запуска программы (AppCompat Store)",
            "Execution history entry (AppCompat Store)",
        ),
        (
            "HKCU",
            r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
            "Параметр совместимости Windows для программы",
            "Windows compatibility layer entry for the app",
        ),
        (
            "HKCU",
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched",
            "Счётчик запусков и переключений (FeatureUsage)",
            "App switch usage counter (FeatureUsage)",
        ),
        (
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs",
            "Ссылка на общую библиотеку в папке программы (SharedDLLs)",
            "SharedDLLs reference inside the app folder",
        ),
    ];
    for (hive, path, ru, en) in extra_val_keys {
        if let Some(h) = hive_handle(hive) {
            if let Ok(key) = RegKey::predef(h).open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY) {
                for (name, _) in key.enum_values().flatten() {
                    if path_starts_with_ci(&name, loc_low) {
                        push_reg_value_trace(
                            hive,
                            path,
                            false,
                            &name,
                            TraceConfidence::High,
                            ru,
                            en,
                            seen,
                            out,
                        );
                    }
                }
            }
        }
    }

    // 6. Windows Services referencing InstallLocation
    let svc_root_path = r"SYSTEM\CurrentControlSet\Services";
    if let Ok(root) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(svc_root_path, KEY_READ) {
        for svc_name in root.enum_keys().flatten() {
            let sp = format!(r"{svc_root_path}\{svc_name}");
            let Ok(sk) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(&sp, KEY_READ) else {
                continue;
            };
            let Ok(img) = sk.get_value::<String, _>("ImagePath") else {
                continue;
            };
            let exp = expand_env_simple(&img);
            let low_img = exp.to_ascii_lowercase();
            if low_img.contains(r"\windows\system32\") || low_img.contains("svchost.exe") {
                continue;
            }
            let exe_opt = extract_exe_path(&exp);
            let matches_loc = exe_opt
                .as_ref()
                .map(|p| path_starts_with_ci(&p.to_string_lossy(), loc_low))
                .unwrap_or_else(|| low_img.contains(loc_low));
            if matches_loc {
                let id = format!("SVC|{}", svc_name.to_ascii_lowercase());
                if seen.insert(id.clone()) {
                    out.push(TraceItem {
                        id,
                        kind: TraceKind::Service,
                        confidence: TraceConfidence::High,
                        reason_ru: format!("Служба Windows, запускаемая из папки {}", app.name),
                        reason_en: format!("Windows service launched from {} folder", app.name),
                        path: svc_name,
                        size_bytes: 0,
                        file_count: 1,
                        hive: Some("HKLM"),
                        subkey: Some(sp),
                        value_name: None,
                        wow32: false,
                        reg_params: Vec::new(),
                    });
                }
            }
        }
    }

    // 7. Scheduled Tasks XML files (skip \Microsoft\Windows\*)
    let tasks_root = Path::new(r"C:\Windows\System32\Tasks");
    if tasks_root.is_dir() {
        let mut stack = vec![tasks_root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                let rel_low = p
                    .strip_prefix(tasks_root)
                    .map(|r| r.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_default();
                if rel_low == "microsoft\\windows" || rel_low.starts_with("microsoft\\windows\\") {
                    continue;
                }
                if p.is_dir() {
                    stack.push(p);
                } else if p.is_file() {
                    if let Ok(bytes) = fs::read(&p) {
                        let text = if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
                            let units: Vec<u16> = bytes[2..]
                                .chunks_exact(2)
                                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                                .collect();
                            String::from_utf16_lossy(&units)
                        } else {
                            String::from_utf8_lossy(&bytes).into_owned()
                        };
                        let low = text.to_ascii_lowercase();
                        if low.contains("<command>") && low.contains(loc_low) {
                            let task_name = p
                                .strip_prefix(tasks_root)
                                .map(|r| format!("\\{}", r.to_string_lossy()))
                                .unwrap_or_else(|_| p.to_string_lossy().into_owned());
                            let id = format!("TASK|{}", task_name.to_ascii_lowercase());
                            if seen.insert(id.clone()) {
                                out.push(TraceItem {
                                    id,
                                    kind: TraceKind::ScheduledTask,
                                    confidence: TraceConfidence::High,
                                    reason_ru: "Задача планировщика, запускающая файл из папки программы".to_string(),
                                    reason_en: "Scheduled task executing a file inside the app folder".to_string(),
                                    path: task_name,
                                    size_bytes: bytes.len() as u64,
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

/// Strictly read-only deep trace scanner across registry, disk, shortcuts, services, and tasks.
pub fn scan_app_traces(app: &InstalledApp, all_apps: &[InstalledApp]) -> AppTracesReport {
    let mut items = Vec::new();
    let mut seen = HashSet::new();

    // 1. Uninstall registry key itself (High)
    #[cfg(target_os = "windows")]
    if !app.registry_subkey.is_empty() {
        let uninstall_subkey = format!(
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{}",
            app.registry_subkey
        );
        let mut budget = 16usize;
        push_reg_key_tree(
            app.registry_hive,
            &uninstall_subkey,
            app.wow32,
            TraceConfidence::High,
            "Основная запись программы в разделе Uninstall",
            "Primary Uninstall registry entry for this application",
            0,
            &mut budget,
            &mut seen,
            &mut items,
        );
    }

    // 1b. Stored deferred leftover paths or orphaned data/registry probes
    if app.leftover_origin == Some(LeftoverOrigin::DeferredByUser) {
        if let Some(def) = crate::uninstaller::leftovers::deferred_entry_for_app_id(&app.id) {
            for p_str in &def.tracked_fs_paths {
                let p = Path::new(p_str);
                if !p.exists() || is_hard_blocked_fs_path(p) {
                    continue;
                }
                if p.is_dir() {
                    push_fs_folder_trace(
                        p,
                        TraceConfidence::High,
                        "Сохранённый след удалённой программы",
                        "Saved trace of uninstalled app",
                        &mut seen,
                        &mut items,
                    );
                } else {
                    let norm = p_str.to_ascii_lowercase();
                    let id = format!("FS|{norm}");
                    if seen.insert(id.clone()) {
                        let size_bytes = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                        let is_lnk = p
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("lnk"));
                        items.push(TraceItem {
                            id,
                            kind: if is_lnk {
                                TraceKind::Shortcut
                            } else {
                                TraceKind::File
                            },
                            confidence: TraceConfidence::High,
                            reason_ru: "Сохранённый след удалённой программы".to_string(),
                            reason_en: "Saved trace of uninstalled app".to_string(),
                            path: p_str.clone(),
                            size_bytes,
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
            #[cfg(target_os = "windows")]
            for r in &def.tracked_reg_targets {
                let hive: &'static str = match r.hive.as_str() {
                    "HKCU" => "HKCU",
                    "HKLM" => "HKLM",
                    "HKCR" => "HKCR",
                    _ => continue,
                };
                if is_hard_blocked_reg_path(hive, &r.subkey) {
                    continue;
                }
                if let Some(ref vname) = r.value_name {
                    push_reg_value_trace(
                        hive,
                        &r.subkey,
                        r.wow32,
                        vname,
                        TraceConfidence::High,
                        "Сохранённый след удалённой программы",
                        "Saved trace of uninstalled app",
                        &mut seen,
                        &mut items,
                    );
                } else {
                    let mut budget = 32usize;
                    push_reg_key_tree(
                        hive,
                        &r.subkey,
                        r.wow32,
                        TraceConfidence::High,
                        "Сохранённый след удалённой программы",
                        "Saved trace of uninstalled app",
                        0,
                        &mut budget,
                        &mut seen,
                        &mut items,
                    );
                }
            }
        }
    } else if app.leftover_origin == Some(LeftoverOrigin::OrphanedDataAndRegistry) {
        let mut bases = Vec::new();
        if let Some(r) = roaming_app_data() {
            bases.push(r);
        }
        if let Some(l) = local_app_data() {
            bases.push(l);
        }
        bases.push(program_data());
        for base in bases {
            let cand = base.join(&app.name);
            if cand.is_dir() && !is_hard_blocked_fs_path(&cand) {
                push_fs_folder_trace(
                    &cand,
                    TraceConfidence::High,
                    "Остаточная папка удалённой программы",
                    "Leftover folder of uninstalled app",
                    &mut seen,
                    &mut items,
                );
            }
        }
        #[cfg(target_os = "windows")]
        {
            let mut b1 = MAX_REG_SUBKEYS_PER_ROOT;
            push_reg_key_tree(
                "HKCU",
                &format!(r"Software\{}", app.name),
                false,
                TraceConfidence::High,
                "Остаточный раздел реестра удалённой программы",
                "Leftover registry key of uninstalled app",
                0,
                &mut b1,
                &mut seen,
                &mut items,
            );
            let mut b2 = MAX_REG_SUBKEYS_PER_ROOT;
            push_reg_key_tree(
                "HKLM",
                &format!(r"SOFTWARE\{}", app.name),
                false,
                TraceConfidence::High,
                "Остаточный раздел реестра удалённой программы",
                "Leftover registry key of uninstalled app",
                0,
                &mut b2,
                &mut seen,
                &mut items,
            );
        }
    } else if app.leftover_origin == Some(LeftoverOrigin::OrphanedAppData) {
        let mut bases = Vec::new();
        if let Some(r) = roaming_app_data() {
            bases.push(r);
        }
        if let Some(l) = local_app_data() {
            bases.push(l);
        }
        bases.push(program_data());
        for base in bases {
            let cand = base.join(&app.name);
            if cand.is_dir() && !is_hard_blocked_fs_path(&cand) {
                push_fs_folder_trace(
                    &cand,
                    TraceConfidence::High,
                    "Остаточная папка удалённой программы",
                    "Leftover folder of uninstalled app",
                    &mut seen,
                    &mut items,
                );
            }
        }
        #[cfg(target_os = "windows")]
        {
            let mut b1 = MAX_REG_SUBKEYS_PER_ROOT;
            push_reg_key_tree(
                "HKCU",
                &format!(r"Software\{}", app.name),
                false,
                TraceConfidence::High,
                "Остаточный раздел реестра удалённой программы",
                "Leftover registry key of uninstalled app",
                0,
                &mut b1,
                &mut seen,
                &mut items,
            );
            let app_tok = compact_alnum(&app.name);
            if app_tok.len() >= 5 {
                let fu_path =
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched";
                if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER)
                    .open_subkey_with_flags(fu_path, KEY_READ | KEY_WOW64_64KEY)
                {
                    for (val_name, _) in key.enum_values().flatten() {
                        let low = val_name.to_lowercase();
                        let matched_delim = low
                            .split(|c: char| !c.is_alphanumeric())
                            .any(|seg| seg == app_tok);
                        if matched_delim {
                            push_reg_value_trace(
                                "HKCU",
                                fu_path,
                                false,
                                &val_name,
                                TraceConfidence::High,
                                "Остаточная запись истории запусков (FeatureUsage)",
                                "Leftover launch history entry (FeatureUsage)",
                                &mut seen,
                                &mut items,
                            );
                        }
                    }
                }
            }
        }
    } else if app.leftover_origin == Some(LeftoverOrigin::OrphanedRegistryOnly) {
        #[cfg(target_os = "windows")]
        if let Some(subkey) = app.regedit_path.strip_prefix(r"HKEY_CURRENT_USER\") {
            if !subkey.is_empty() && !is_hard_blocked_reg_path("HKCU", subkey) {
                let mut budget = MAX_REG_SUBKEYS_PER_ROOT;
                push_reg_key_tree(
                    "HKCU",
                    subkey,
                    false,
                    TraceConfidence::High,
                    "Пустая остаточная ветка реестра удалённой программы",
                    "Empty leftover registry branch of uninstalled app",
                    0,
                    &mut budget,
                    &mut seen,
                    &mut items,
                );
            }
        }
    }

    for extra_path in &app.extra_leftover_paths {
        if extra_path.is_dir() && !is_hard_blocked_fs_path(extra_path) {
            push_fs_folder_trace(
                extra_path,
                TraceConfidence::High,
                "Остаточная папка удалённой программы",
                "Leftover folder of uninstalled app",
                &mut seen,
                &mut items,
            );
        }
    }

    // 2. InstallLocation folder (High)
    let fixed_drives: HashSet<char> = list_fixed_drives()
        .into_iter()
        .map(|d| d.letter.to_ascii_uppercase())
        .collect();
    let install_loc_lower: Option<String> = app.install_location.as_ref().and_then(|p| {
        if is_hard_blocked_fs_path(p) {
            return None;
        }
        let s = p.to_string_lossy().trim_end_matches(['\\', '/']).replace('/', "\\");
        let drive = s.as_bytes().first().map(|b| (*b as char).to_ascii_uppercase())?;
        if !fixed_drives.is_empty() && !fixed_drives.contains(&drive) {
            return None;
        }
        if p.is_dir() {
            push_fs_folder_trace(
                p,
                TraceConfidence::High,
                "Основная папка установки программы",
                "Primary installation folder of the application",
                &mut seen,
                &mut items,
            );
        }
        Some(s.to_ascii_lowercase())
    });

    // 3. AppData / ProgramData folders
    scan_data_roots_for_app(app, all_apps, &mut seen, &mut items);

    // 3b. Known extra caches/data paths from embedded Winapp2 database
    // (shared vendor caches stay Medium so they are never auto-checked!)
    for extra in crate::tweaks::winapp2::match_known_app_paths(&app.name, &app.publisher) {
        if !is_hard_blocked_fs_path(&extra.path) {
            let confidence = if extra.shared_vendor_cache {
                TraceConfidence::Medium
            } else {
                TraceConfidence::High
            };
            let reason_ru = format!("Известный кэш/данные из базы Winapp2 ({})", extra.label);
            let reason_en = format!("Known cache/data from Winapp2 database ({})", extra.label);
            push_fs_folder_trace(&extra.path, confidence, &reason_ru, &reason_en, &mut seen, &mut items);
        }
    }

    // 4. Shortcuts
    scan_shortcuts_for_app(
        app,
        all_apps,
        install_loc_lower.as_deref(),
        &mut seen,
        &mut items,
    );

    // 5. Software registry trees & references
    #[cfg(target_os = "windows")]
    {
        scan_software_reg_for_app("HKCU", "Software", false, app, all_apps, &mut seen, &mut items);
        scan_software_reg_for_app("HKLM", "SOFTWARE", false, app, all_apps, &mut seen, &mut items);
        scan_software_reg_for_app("HKLM", "SOFTWARE", true, app, all_apps, &mut seen, &mut items);
        if let Some(ref loc_low) = install_loc_lower {
            scan_install_loc_reg_refs(app, all_apps, loc_low, &mut seen, &mut items);
        }
    }

    let registry_keys_count = items
        .iter()
        .filter(|i| i.kind == TraceKind::RegistryKey)
        .count();
    let registry_values_count: usize = items
        .iter()
        .map(|i| match i.kind {
            TraceKind::RegistryKey => i.reg_params.len(),
            TraceKind::RegistryValue => 1,
            _ => 0,
        })
        .sum();
    let registry_count = registry_keys_count + registry_values_count;
    let disk_count: usize = items
        .iter()
        .filter(|i| matches!(i.kind, TraceKind::Folder | TraceKind::File | TraceKind::Shortcut))
        .map(|i| i.file_count.max(1))
        .sum();
    let total_bytes: u64 = items
        .iter()
        .filter(|i| matches!(i.kind, TraceKind::Folder | TraceKind::File | TraceKind::Shortcut))
        .map(|i| i.size_bytes)
        .sum();

    AppTracesReport {
        app_id: app.id.clone(),
        app_name: app.name.clone(),
        items,
        registry_count,
        registry_keys_count,
        registry_values_count,
        disk_count,
        total_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uninstaller::inventory::InstallerKind;

    fn sample_app(id: &str, name: &str, publisher: &str, loc: &str) -> InstalledApp {
        InstalledApp {
            id: id.to_string(),
            name: name.to_string(),
            version: "1.0".to_string(),
            publisher: publisher.to_string(),
            install_date_raw: String::new(),
            install_date_display: "—".to_string(),
            size_bytes: 0,
            size_estimated: false,
            install_location: Some(PathBuf::from(loc)),
            uninstall_string: None,
            quiet_uninstall_string: None,
            display_icon: None,
            url_info_about: None,
            registry_hive: "HKCU",
            registry_subkey: id.to_string(),
            wow32: false,
            regedit_path: format!(
                r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Uninstall\{id}"
            ),
            arch_label: "User",
            installer_kind: InstallerKind::StandardExe,
            product_code: None,
            is_system_component: false,
            is_leftover_only: false,
            leftover_origin: None,
            extra_leftover_paths: Vec::new(),
        }
    }

    #[test]
    fn enforces_blocklist_version_matching_and_vendor_protection() {
        assert!(is_hard_blocked_fs_path(Path::new(r"C:\")));
        assert!(is_hard_blocked_fs_path(Path::new(r"C:\Program Files")));
        assert!(is_hard_blocked_fs_path(Path::new(r"C:\Windows\System32")));
        assert!(is_hard_blocked_fs_path(Path::new(r"C:\Users\trix\Desktop")));
        assert!(is_hard_blocked_fs_path(Path::new(r"C:\Users\trix\AppData\Local\Google".replace("Google", "Microsoft").as_str())));
        assert!(!is_hard_blocked_fs_path(Path::new(r"C:\Users\trix\AppData\Local\Discord")));

        assert!(is_hard_blocked_reg_path("HKLM", r"SOFTWARE\Microsoft"));
        assert!(is_hard_blocked_reg_path("HKCU", r"Software\Classes"));
        assert!(is_hard_blocked_reg_path("HKCU", r"Software\TrixWinTweaker\LastRegistryBackup"));
        assert!(!is_hard_blocked_reg_path("HKCU", r"Software\Discord"));

        let py313 = sample_app("py313", "Python 3.13", "Python Software Foundation", r"C:\Python313");
        let py314 = sample_app("py314", "Python 3.14", "Python Software Foundation", r"C:\Python314");
        assert!(strict_name_matches("Python 3.14", &py313, &[py313.clone(), py314.clone()], false).is_none());
        assert!(strict_name_matches("Python 3.13", &py313, &[py313.clone(), py314], false).is_some());

        let fire = sample_app("fire", "Fire", "Demo", r"C:\Apps\Fire");
        let firefox = sample_app("ff", "Firefox", "Mozilla", r"C:\Program Files\Mozilla Firefox");
        assert!(strict_name_matches("Firefox", &fire, &[fire.clone(), firefox], false).is_none());

        let chrome = sample_app("chrome", "Google Chrome", "Google", r"C:\Program Files\Google\Chrome");
        let gdrive = sample_app("gdrive", "Google Drive", "Google", r"C:\Program Files\Google\Drive");
        let both = vec![chrome.clone(), gdrive];
        assert!(strict_name_matches("Google", &chrome, &both, false).is_none());
        assert!(vendor_claimed_by_other_app("Google", &chrome, &both));
        assert!(strict_name_matches("Chrome", &chrome, &both, true).is_some());

        let kimi = sample_app("kimi", "Kimi", "", r"D:\Origin-progs\Kimi");
        let kd = strict_name_matches("kimi-desktop", &kimi, &[kimi.clone()], false);
        assert_eq!(kd.map(|x| x.0), Some(TraceConfidence::Medium));
        let kdu = strict_name_matches("kimi-desktop-updater", &kimi, &[kimi.clone()], false);
        assert_eq!(kdu.map(|x| x.0), Some(TraceConfidence::Medium));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn scans_live_7zip_and_kimi_traces_thoroughly() {
        let apps = crate::uninstaller::inventory::scan_installed_apps();
        if let Some(seven) = apps.iter().find(|a| a.name.to_lowercase().contains("7-zip")) {
            let rep = scan_app_traces(seven, &apps);
            eprintln!(
                "7-Zip trace audit: registry_total={} (keys={}, values={}), disk={}, bytes={}",
                rep.registry_count,
                rep.registry_keys_count,
                rep.registry_values_count,
                rep.disk_count,
                rep.total_bytes
            );
            assert!(
                rep.registry_count >= 50,
                "expected 7-Zip registry traces >= 50 (keys + values), got {}",
                rep.registry_count
            );
        }
        if let Some(kimi) = apps.iter().find(|a| a.name.eq_ignore_ascii_case("Kimi")) {
            let rep = scan_app_traces(kimi, &apps);
            let fs_paths: Vec<&str> = rep
                .items
                .iter()
                .filter(|i| !i.is_registry())
                .map(|i| i.path.as_str())
                .collect();
            eprintln!(
                "Kimi trace audit: registry_total={} (keys={}, values={}), disk={}, fs_paths={:?}",
                rep.registry_count,
                rep.registry_keys_count,
                rep.registry_values_count,
                rep.disk_count,
                fs_paths
            );
            if let Some(roam) = roaming_app_data() {
                if roam.join("kimi-desktop").is_dir() {
                    assert!(
                        fs_paths.iter().any(|p| p.to_ascii_lowercase().contains("kimi-desktop")),
                        "expected Kimi traces to include AppData\\Roaming\\kimi-desktop"
                    );
                }
            }
        }
    }
}
