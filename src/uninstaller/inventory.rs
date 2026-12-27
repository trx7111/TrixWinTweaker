use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::i18n::Language;

#[cfg(target_os = "windows")]
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY};
#[cfg(target_os = "windows")]
use winreg::{RegKey, HKEY};

const UNINSTALL_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftoverOrigin {
    DeferredByUser,
    BrokenUninstallEntry,
    OrphanedDataAndRegistry,
    OrphanedAppData,
    OrphanedRegistryOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallerKind {
    Msi,
    InnoSetup,
    Nsis,
    Squirrel,
    WixBurn,
    StandardExe,
    Leftover,
}

impl InstallerKind {
    pub fn badge_label(self) -> &'static str {
        match self {
            InstallerKind::Msi => "MSI",
            InstallerKind::InnoSetup => "Inno",
            InstallerKind::Nsis => "NSIS",
            InstallerKind::Squirrel => "Squirrel",
            InstallerKind::WixBurn => "Burn",
            InstallerKind::StandardExe => "EXE",
            InstallerKind::Leftover => "Traces",
        }
    }

    pub fn badge_label_for(self, lang: Language) -> &'static str {
        match (self, lang) {
            (InstallerKind::Leftover, Language::Ru) => "Следы",
            (InstallerKind::Leftover, Language::En) => "Traces",
            _ => self.badge_label(),
        }
    }

    pub fn sort_rank(self) -> u8 {
        match self {
            InstallerKind::Msi => 0,
            InstallerKind::InnoSetup => 1,
            InstallerKind::Nsis => 2,
            InstallerKind::Squirrel => 3,
            InstallerKind::WixBurn => 4,
            InstallerKind::StandardExe => 5,
            InstallerKind::Leftover => 6,
        }
    }

    pub fn description(self, lang: Language) -> &'static str {
        match (self, lang) {
            (InstallerKind::Msi, Language::Ru) => {
                "Windows Installer (MSI) — стандартный системный пакет, поддерживает точное тихое удаление (/X /qn)."
            }
            (InstallerKind::Msi, Language::En) => {
                "Windows Installer (MSI) — standard Windows package supporting reliable quiet removal (/X /qn)."
            }
            (InstallerKind::InnoSetup, Language::Ru) => {
                "Inno Setup — популярный установщик (unins000.exe), поддерживает тихий режим /VERYSILENT."
            }
            (InstallerKind::InnoSetup, Language::En) => {
                "Inno Setup — common installer (unins000.exe) supporting /VERYSILENT quiet removal."
            }
            (InstallerKind::Nsis, Language::Ru) => {
                "NSIS (Nullsoft) — установщик с поддержкой тихого ключа /S."
            }
            (InstallerKind::Nsis, Language::En) => {
                "NSIS (Nullsoft) — installer supporting the /S quiet switch."
            }
            (InstallerKind::Squirrel, Language::Ru) => {
                "Squirrel (Update.exe) — пользовательский установщик (часто у Discord/Electron), поддерживает --uninstall -s."
            }
            (InstallerKind::Squirrel, Language::En) => {
                "Squirrel (Update.exe) — per-user installer (used by Electron apps) supporting --uninstall -s."
            }
            (InstallerKind::WixBurn, Language::Ru) => {
                "WiX Burn — пакет-оболочка, объединяющий несколько установщиков; поддерживает /uninstall /quiet."
            }
            (InstallerKind::WixBurn, Language::En) => {
                "WiX Burn — bootstrapper bundle chaining multiple packages; supports /uninstall /quiet."
            }
            (InstallerKind::StandardExe, Language::Ru) => {
                "Пользовательский деинсталлятор (.exe) — запускается со штатными параметрами программы."
            }
            (InstallerKind::StandardExe, Language::En) => {
                "Custom executable uninstaller (.exe) — runs with the program's native command."
            }
            (InstallerKind::Leftover, Language::Ru) => {
                "Остаточные следы уже удалённой программы — файлы в AppData/ProgramData или ветки реестра."
            }
            (InstallerKind::Leftover, Language::En) => {
                "Leftover traces of an already uninstalled application — files in AppData/ProgramData or registry keys."
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct InstalledApp {
    pub id: String,
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub install_date_raw: String,
    pub install_date_display: String,
    pub size_bytes: u64,
    pub size_estimated: bool,
    pub install_location: Option<PathBuf>,
    pub uninstall_string: Option<String>,
    pub quiet_uninstall_string: Option<String>,
    #[allow(dead_code)]
    pub display_icon: Option<String>,
    #[allow(dead_code)]
    pub url_info_about: Option<String>,
    #[allow(dead_code)]
    pub registry_hive: &'static str,
    #[allow(dead_code)]
    pub registry_subkey: String,
    #[allow(dead_code)]
    pub wow32: bool,
    pub regedit_path: String,
    pub arch_label: &'static str,
    pub installer_kind: InstallerKind,
    #[allow(dead_code)]
    pub product_code: Option<String>,
    pub is_system_component: bool,
    pub is_leftover_only: bool,
    pub leftover_origin: Option<LeftoverOrigin>,
    pub extra_leftover_paths: Vec<PathBuf>,
}

impl InstalledApp {
    pub fn dedup_key(&self) -> String {
        let u = self
            .uninstall_string
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        format!(
            "{}|{}|{}",
            self.name.trim().to_ascii_lowercase(),
            self.version.trim().to_ascii_lowercase(),
            u
        )
    }

    pub fn hive_priority(&self) -> u8 {
        match (self.registry_hive, self.wow32) {
            ("HKLM", false) => 0,
            ("HKLM", true) => 1,
            _ => 2,
        }
    }
}

/// Converts registry `InstallDate` into `(sortable_yyyymmdd, display_ddmmyyyy)`.
pub fn format_install_date(raw: &str) -> (String, String) {
    let t = raw.trim();
    if t.is_empty() {
        return (String::new(), "—".to_string());
    }

    // YYYYMMDD
    if t.len() == 8 && t.bytes().all(|b| b.is_ascii_digit()) {
        let y: u32 = t[0..4].parse().unwrap_or(0);
        let m: u32 = t[4..6].parse().unwrap_or(0);
        let d: u32 = t[6..8].parse().unwrap_or(0);
        if (1990..=2100).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d) {
            return (format!("{y:04}{m:02}{d:02}"), format!("{d:02}.{m:02}.{y:04}"));
        }
    }

    // YYYY-MM-DD or YYYY/MM/DD
    let parts_dash: Vec<&str> = t.split(['-', '/']).collect();
    if parts_dash.len() == 3 && parts_dash.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit())) {
        let p0: u32 = parts_dash[0].parse().unwrap_or(0);
        let p1: u32 = parts_dash[1].parse().unwrap_or(0);
        let p2: u32 = parts_dash[2].parse().unwrap_or(0);
        if parts_dash[0].len() == 4
            && (1990..=2100).contains(&p0)
            && (1..=12).contains(&p1)
            && (1..=31).contains(&p2)
        {
            return (format!("{p0:04}{p1:02}{p2:02}"), format!("{p2:02}.{p1:02}.{p0:04}"));
        }
        // MM/DD/YYYY
        if parts_dash[2].len() == 4
            && (1..=12).contains(&p0)
            && (1..=31).contains(&p1)
            && (1990..=2100).contains(&p2)
        {
            return (format!("{p2:04}{p0:02}{p1:02}"), format!("{p1:02}.{p0:02}.{p2:04}"));
        }
    }

    (String::new(), "—".to_string())
}

/// Strictly rejects OS roots, shared folders, and personal user directories so directory
/// size estimation and folder inference never walk `C:\Program Files`, `C:\Windows`, etc.
pub fn is_safe_dedicated_app_dir(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim().trim_end_matches(['\\', '/']).replace('/', "\\");
    if trimmed.is_empty() {
        return false;
    }

    // Reject drive roots like "C:" or "C:\"
    let bytes = trimmed.as_bytes();
    if bytes.len() <= 3 {
        return false;
    }
    if bytes[1] != b':' || bytes[2] != b'\\' {
        return false;
    }

    let lower = trimmed.to_ascii_lowercase();
    let rest = &lower[3..];
    if rest.is_empty() {
        return false;
    }

    const BLOCKED_EXACT: &[&str] = &[
        "windows",
        "windows\\system32",
        "windows\\syswow64",
        "windows\\winsxs",
        "windows\\temp",
        "windows\\installer",
        "program files",
        "program files (x86)",
        "program files\\common files",
        "program files (x86)\\common files",
        "program files\\windowsapps",
        "program files\\windows defender",
        "programdata",
        "programdata\\microsoft",
        "users",
        "users\\public",
        "users\\default",
    ];
    if BLOCKED_EXACT.iter().any(|&b| rest == b) {
        return false;
    }
    if rest.starts_with("windows\\") || rest.starts_with("program files\\windowsapps\\") {
        return false;
    }

    // Reject exact user profile roots and well-known base dirs: C:\Users\<name>[...]
    if let Some(after_users) = rest.strip_prefix("users\\") {
        let mut comps = after_users.split('\\').filter(|c| !c.is_empty());
        let _user = comps.next();
        match (comps.next(), comps.next(), comps.next()) {
            // C:\Users\<name>
            (None, _, _) => return false,
            // C:\Users\<name>\Desktop, Documents, Downloads, Pictures, Music, Videos, AppData, Temp
            (Some(sub), None, _)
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
                return false;
            }
            // C:\Users\<name>\AppData\Local|Roaming|LocalLow
            (Some("appdata"), Some(bucket), None)
                if matches!(bucket, "local" | "roaming" | "locallow") =>
            {
                return false;
            }
            // C:\Users\<name>\AppData\Local\Temp|Packages|Programs|Microsoft
            (Some("appdata"), Some("local"), Some(leaf))
                if matches!(leaf, "temp" | "packages" | "programs" | "microsoft") =>
            {
                return false;
            }
            _ => {}
        }
    }

    true
}

fn contains_kb_id(name_upper: &str) -> bool {
    let bytes = name_upper.as_bytes();
    let mut i = 0usize;
    while i + 8 <= bytes.len() {
        if bytes[i] == b'K' && bytes[i + 1] == b'B' {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let digits = bytes[i + 2..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
            if prev_ok && digits >= 6 {
                return true;
            }
        }
        i += 1;
    }
    false
}

pub fn is_system_or_update_entry(
    name: &str,
    system_component: u32,
    parent_key_name: Option<&str>,
    release_type: Option<&str>,
) -> bool {
    if system_component == 1 {
        return true;
    }
    if parent_key_name.map(|s| !s.trim().is_empty()).unwrap_or(false) {
        return true;
    }
    if let Some(rt) = release_type {
        let rt_low = rt.to_ascii_lowercase();
        if rt_low.contains("update")
            || rt_low.contains("hotfix")
            || rt_low.contains("service pack")
            || rt_low.contains("patch")
        {
            return true;
        }
    }
    let lower = name.to_lowercase();
    if lower.starts_with("security update for")
        || lower.starts_with("update for microsoft windows")
        || lower.starts_with("hotfix for ")
        || lower.starts_with("обновление для ")
        || lower.starts_with("обновление безопасности для ")
    {
        return true;
    }
    contains_kb_id(&name.to_ascii_uppercase())
}

fn is_guid_str(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 38 || b[0] != b'{' || b[37] != b'}' {
        return false;
    }
    for (i, &ch) in b[1..37].iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn find_first_guid(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'{' && i + 38 <= bytes.len() {
            let slice = &text[i..i + 38];
            if is_guid_str(slice) {
                return Some(slice.to_ascii_uppercase());
            }
        }
    }
    None
}

pub fn extract_msi_product_code(key_name: &str, uninstall: &str, quiet: &str) -> Option<String> {
    if is_guid_str(key_name) {
        return Some(key_name.to_ascii_uppercase());
    }
    find_first_guid(uninstall).or_else(|| find_first_guid(quiet))
}

fn has_inno_unins_exe(cmd_lower: &str) -> bool {
    let bytes = cmd_lower.as_bytes();
    let needle = b"unins";
    let mut i = 0usize;
    while i + 12 <= bytes.len() {
        if &bytes[i..i + 5] == needle
            && bytes[i + 5].is_ascii_digit()
            && bytes[i + 6].is_ascii_digit()
            && bytes[i + 7].is_ascii_digit()
            && &bytes[i + 8..i + 12] == b".exe"
        {
            return true;
        }
        i += 1;
    }
    false
}

fn file_contains_nsis_marker(path: &Path) -> bool {
    let fname = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if !fname.contains("uninst") {
        return false;
    }
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut buf = vec![0u8; 131_072];
    let Ok(n) = file.read(&mut buf) else {
        return false;
    };
    let slice = &buf[..n];
    slice.windows(12).any(|w| w == b"NullsoftInst")
}

#[allow(clippy::too_many_arguments)]
pub fn detect_installer_kind(
    key_name: &str,
    uninstall: &str,
    quiet: &str,
    windows_installer: u32,
    has_inno_values: bool,
    has_burn_values: bool,
    has_nsis_values: bool,
    exe_path_for_nsis_probe: Option<&Path>,
) -> InstallerKind {
    let u_low = uninstall.to_ascii_lowercase();
    let q_low = quiet.to_ascii_lowercase();
    let k_low = key_name.to_ascii_lowercase();

    // 1. WiX Burn bootstrapper bundles
    if has_burn_values
        || u_low.contains("package cache\\{")
        || q_low.contains("package cache\\{")
        || (q_low.contains("/uninstall") && q_low.contains("/quiet") && !u_low.contains("msiexec"))
    {
        return InstallerKind::WixBurn;
    }

    // 2. MSI (Windows Installer)
    if windows_installer == 1
        || u_low.contains("msiexec")
        || q_low.contains("msiexec")
        || (is_guid_str(key_name) && (u_low.is_empty() || u_low.contains("/i") || u_low.contains("/x")))
    {
        return InstallerKind::Msi;
    }

    // 3. Inno Setup
    if has_inno_values
        || k_low.ends_with("_is1")
        || has_inno_unins_exe(&u_low)
        || has_inno_unins_exe(&q_low)
    {
        return InstallerKind::InnoSetup;
    }

    // 4. Squirrel
    if (u_low.contains("update.exe") && u_low.contains("--uninstall"))
        || (q_low.contains("update.exe") && q_low.contains("--uninstall"))
    {
        return InstallerKind::Squirrel;
    }

    // 5. NSIS
    if has_nsis_values
        || u_low.contains(" /s")
        || q_low.ends_with(" /s")
        || exe_path_for_nsis_probe
            .map(file_contains_nsis_marker)
            .unwrap_or(false)
    {
        return InstallerKind::Nsis;
    }

    InstallerKind::StandardExe
}

pub(crate) fn expand_env_simple(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        if let Some(end) = after.find('%') {
            let var_name = &after[..end];
            if !var_name.is_empty() && !var_name.contains(' ') {
                if let Ok(val) = std::env::var(var_name) {
                    out.push_str(&val);
                } else {
                    out.push('%');
                    out.push_str(var_name);
                    out.push('%');
                }
            } else {
                out.push('%');
                out.push_str(var_name);
                out.push('%');
            }
            rest = &after[end + 1..];
        } else {
            out.push('%');
            rest = after;
            break;
        }
    }
    out.push_str(rest);
    out
}

pub(crate) fn extract_exe_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let expanded = expand_env_simple(trimmed);
    let s = expanded.trim();
    let cand = if let Some(after_q) = s.strip_prefix('"') {
        after_q.split('"').next().unwrap_or("").trim()
    } else {
        // Strip ",icon_index" suffix if present
        let before_comma = match s.rfind(',') {
            Some(pos)
                if s[pos + 1..]
                    .trim()
                    .chars()
                    .all(|c| c.is_ascii_digit() || c == '-') =>
            {
                &s[..pos]
            }
            _ => s,
        };
        let low = before_comma.to_ascii_lowercase();
        let mut cut = before_comma;
        if let Some(idx) = low.find(".exe") {
            let end = idx + 4;
            if matches!(
                before_comma[end..].chars().next(),
                None | Some(' ') | Some('\t') | Some('/') | Some('-')
            ) {
                cut = &before_comma[..end];
            }
        }
        cut.trim()
    };

    let p = PathBuf::from(cand);
    let bytes = cand.as_bytes();
    if bytes.len() >= 4 && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/') {
        Some(p)
    } else {
        None
    }
}

fn infer_install_location(
    raw_loc: Option<&str>,
    display_icon: Option<&str>,
    uninstall_str: Option<&str>,
) -> Option<PathBuf> {
    if let Some(loc) = raw_loc {
        let exp = expand_env_simple(loc.trim().trim_matches('"'));
        let cleaned = exp.trim().trim_end_matches(['\\', '/']);
        if !cleaned.is_empty() {
            let p = PathBuf::from(cleaned);
            if p.is_dir() && is_safe_dedicated_app_dir(&p) {
                return Some(p);
            }
        }
    }

    for src in [display_icon, uninstall_str].into_iter().flatten() {
        let low = src.to_ascii_lowercase();
        if low.contains("msiexec") || low.contains("package cache") || low.contains("rundll32") {
            continue;
        }
        if let Some(exe) = extract_exe_path(src) {
            if let Some(parent) = exe.parent() {
                if parent.is_dir() && is_safe_dedicated_app_dir(parent) {
                    return Some(parent.to_path_buf());
                }
            }
        }
    }

    None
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

/// Fast, symlink-safe bounded folder size estimate used only when `EstimatedSize == 0`
/// and the path passes `is_safe_dedicated_app_dir`.
pub(crate) fn estimate_dir_size_bounded(dir: &Path, max_files: usize, max_depth: usize) -> u64 {
    if !dir.is_dir() || is_symlink_or_reparse(dir) || !is_safe_dedicated_app_dir(dir) {
        return 0;
    }
    let mut total_bytes = 0u64;
    let mut seen_files = 0usize;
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
                if let Ok(meta) = entry.metadata() {
                    total_bytes = total_bytes.saturating_add(meta.len());
                }
                seen_files += 1;
                if seen_files >= max_files {
                    return total_bytes;
                }
            }
        }
    }
    total_bytes
}

#[cfg(target_os = "windows")]
fn hive_handle(name: &str) -> Option<HKEY> {
    match name {
        "HKLM" => Some(HKEY_LOCAL_MACHINE),
        "HKCU" => Some(HKEY_CURRENT_USER),
        _ => None,
    }
}

#[cfg(target_os = "windows")]
fn read_nonempty_str(key: &RegKey, name: &str) -> Option<String> {
    key.get_value::<String, _>(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(target_os = "windows")]
fn scan_hive_uninstall(hive: &'static str, wow32: bool, out: &mut Vec<InstalledApp>) {
    let Some(h) = hive_handle(hive) else {
        return;
    };
    let flags = KEY_READ | if wow32 { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
    let Ok(root) = RegKey::predef(h).open_subkey_with_flags(UNINSTALL_SUBKEY, flags) else {
        return;
    };

    for sub in root.enum_keys().flatten() {
        let Ok(sk) = root.open_subkey_with_flags(&sub, flags) else {
            continue;
        };
        let Some(name) = read_nonempty_str(&sk, "DisplayName") else {
            continue;
        };

        let uninstall_string = read_nonempty_str(&sk, "UninstallString");
        let quiet_uninstall_string = read_nonempty_str(&sk, "QuietUninstallString");
        let system_component = sk.get_value::<u32, _>("SystemComponent").unwrap_or(0);

        if uninstall_string.is_none() && quiet_uninstall_string.is_none() {
            continue;
        }

        let version = read_nonempty_str(&sk, "DisplayVersion").unwrap_or_default();
        let publisher = read_nonempty_str(&sk, "Publisher").unwrap_or_default();
        let parent_key = read_nonempty_str(&sk, "ParentKeyName");
        let release_type = read_nonempty_str(&sk, "ReleaseType");
        let is_system_component = is_system_or_update_entry(
            &name,
            system_component,
            parent_key.as_deref(),
            release_type.as_deref(),
        );

        let raw_date = read_nonempty_str(&sk, "InstallDate").unwrap_or_default();
        let (install_date_raw, install_date_display) = format_install_date(&raw_date);

        let display_icon = read_nonempty_str(&sk, "DisplayIcon");
        let url_info_about = read_nonempty_str(&sk, "URLInfoAbout")
            .or_else(|| read_nonempty_str(&sk, "HelpLink"));
        let raw_loc = read_nonempty_str(&sk, "InstallLocation");
        let install_location = infer_install_location(
            raw_loc.as_deref(),
            display_icon.as_deref(),
            uninstall_string.as_deref(),
        );

        let est_kb = sk.get_value::<u32, _>("EstimatedSize").unwrap_or(0) as u64;
        let (size_bytes, size_estimated) = if est_kb > 0 {
            (est_kb.saturating_mul(1024), false)
        } else if let Some(ref dir) = install_location {
            (estimate_dir_size_bounded(dir, 2500, 4), true)
        } else {
            (0, false)
        };

        let windows_installer = sk.get_value::<u32, _>("WindowsInstaller").unwrap_or(0);
        let has_inno_values = sk.get_value::<String, _>("Inno Setup: App Path").is_ok()
            || sk.get_value::<String, _>("Inno Setup: Setup Version").is_ok();
        let has_burn_values = sk.get_value::<u32, _>("BundleCachePath").is_ok()
            || sk.get_value::<String, _>("BundleCachePath").is_ok()
            || sk.get_value::<String, _>("BundleVersion").is_ok();
        let has_nsis_values = sk.get_value::<u32, _>("NSIS:Language").is_ok()
            || sk.get_value::<String, _>("NSIS:StartMenuDir").is_ok();

        let u_ref = uninstall_string.as_deref().unwrap_or("");
        let q_ref = quiet_uninstall_string.as_deref().unwrap_or("");
        let exe_probe = extract_exe_path(u_ref);
        let installer_kind = detect_installer_kind(
            &sub,
            u_ref,
            q_ref,
            windows_installer,
            has_inno_values,
            has_burn_values,
            has_nsis_values,
            exe_probe.as_deref(),
        );
        let product_code = extract_msi_product_code(&sub, u_ref, q_ref);

        let regedit_path = match (hive, wow32) {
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
        let arch_label = match (hive, wow32) {
            ("HKLM", false) => "x64",
            ("HKLM", true) => "x86",
            _ => "User",
        };
        let id = format!("{hive}|{}|{sub}", if wow32 { "32" } else { "64" });

        out.push(InstalledApp {
            id,
            name,
            version,
            publisher,
            install_date_raw,
            install_date_display,
            size_bytes,
            size_estimated,
            install_location,
            uninstall_string,
            quiet_uninstall_string,
            display_icon,
            url_info_about,
            registry_hive: hive,
            registry_subkey: sub,
            wow32,
            regedit_path,
            arch_label,
            installer_kind,
            product_code,
            is_system_component,
            is_leftover_only: false,
            leftover_origin: None,
            extra_leftover_paths: Vec::new(),
        });
    }
}

pub fn scan_installed_apps() -> Vec<InstalledApp> {
    let mut raw = Vec::new();
    #[cfg(target_os = "windows")]
    {
        scan_hive_uninstall("HKLM", false, &mut raw);
        scan_hive_uninstall("HKLM", true, &mut raw);
        scan_hive_uninstall("HKCU", false, &mut raw);
    }

    // Deduplicate identical (name, version, uninstall_string) preferring HKLM x64 > x86 > HKCU
    let mut best_by_key: HashMap<String, InstalledApp> = HashMap::with_capacity(raw.len());
    for app in raw {
        let key = app.dedup_key();
        match best_by_key.get(&key) {
            Some(existing) if existing.hive_priority() <= app.hive_priority() => {}
            _ => {
                best_by_key.insert(key, app);
            }
        }
    }

    let mut seen_ids = HashSet::new();
    let mut out: Vec<InstalledApp> = best_by_key
        .into_values()
        .filter(|a| seen_ids.insert(a.id.clone()))
        .collect();

    crate::uninstaller::leftovers::flag_broken_uninstall_entries(&mut out);
    let leftovers = crate::uninstaller::leftovers::scan_leftover_apps(&out);
    for lo in leftovers {
        if seen_ids.insert(lo.id.clone()) {
            out.push(lo);
        }
    }

    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    out
}

/// Jumps directly to the app's Uninstall key in Windows Registry Editor (`regedit.exe -m`).
pub fn open_in_regedit(regedit_path: &str) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let full = if regedit_path.starts_with("Computer\\") {
            regedit_path.to_string()
        } else {
            format!("Computer\\{regedit_path}")
        };
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu
            .create_subkey(r"Software\Microsoft\Windows\CurrentVersion\Applets\Regedit")
            .map_err(|e| format!("Не удалось записать LastKey для Regedit: {e}"))?;
        key.set_value("LastKey", &full)
            .map_err(|e| format!("Не удалось задать LastKey для Regedit: {e}"))?;
        std::process::Command::new("regedit.exe")
            .arg("-m")
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Не удалось запустить regedit.exe: {e}"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = regedit_path;
        Err("Доступно только в Windows".to_string())
    }
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

/// Opens a safe percent-encoded Google search URL directly via Win32 `ShellExecuteW`
/// (no shell / `cmd.exe` interpolation).
pub fn open_web_search(app_name: &str, publisher: &str) -> Result<(), String> {
    let query = if publisher.trim().is_empty() {
        app_name.trim().to_string()
    } else {
        format!("{} {}", app_name.trim(), publisher.trim())
    };
    let url = format!(
        "https://www.google.com/search?q={}",
        percent_encode_query(&query)
    );

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::ptr;

        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteW(
                hwnd: *mut core::ffi::c_void,
                lp_operation: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show_cmd: i32,
            ) -> isize;
        }

        let op: Vec<u16> = "open\0".encode_utf16().collect();
        let target: Vec<u16> = std::ffi::OsStr::new(&url)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let res = unsafe {
            ShellExecuteW(
                ptr::null_mut(),
                op.as_ptr(),
                target.as_ptr(),
                ptr::null(),
                ptr::null(),
                1, // SW_SHOWNORMAL
            )
        };
        if res <= 32 {
            return Err(format!("Не удалось открыть браузер (код {res})"));
        }
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = url;
        Err("Доступно только в Windows".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_installer_kinds_accurately() {
        assert_eq!(
            detect_installer_kind(
                "{12345678-1234-1234-1234-1234567890AB}",
                r#""C:\ProgramData\Package Cache\{12345678-1234-1234-1234-1234567890AB}\setup.exe" /uninstall"#,
                r#""C:\ProgramData\Package Cache\{12345678-1234-1234-1234-1234567890AB}\setup.exe" /uninstall /quiet"#,
                0,
                false,
                true,
                false,
                None
            ),
            InstallerKind::WixBurn
        );
        assert_eq!(
            detect_installer_kind(
                "{12345678-1234-1234-1234-1234567890AB}",
                "MsiExec.exe /I{12345678-1234-1234-1234-1234567890AB}",
                "",
                1,
                false,
                false,
                false,
                None
            ),
            InstallerKind::Msi
        );
        assert_eq!(
            detect_installer_kind(
                "MyApp_is1",
                r#""C:\Program Files\MyApp\unins000.exe""#,
                r#""C:\Program Files\MyApp\unins000.exe" /SILENT"#,
                0,
                false,
                false,
                false,
                None
            ),
            InstallerKind::InnoSetup
        );
        assert_eq!(
            detect_installer_kind(
                "Discord",
                r"C:\Users\demo\AppData\Local\Discord\Update.exe --uninstall",
                r"C:\Users\demo\AppData\Local\Discord\Update.exe --uninstall -s",
                0,
                false,
                false,
                false,
                None
            ),
            InstallerKind::Squirrel
        );
        assert_eq!(
            detect_installer_kind(
                "OldTool",
                r"C:\Tools\OldTool\uninstall.exe",
                r"C:\Tools\OldTool\uninstall.exe /S",
                0,
                false,
                false,
                true,
                None
            ),
            InstallerKind::Nsis
        );
        assert_eq!(
            detect_installer_kind(
                "CustomApp",
                r"C:\Apps\CustomApp\Remove.exe",
                "",
                0,
                false,
                false,
                false,
                None
            ),
            InstallerKind::StandardExe
        );
    }

    #[test]
    fn formats_install_dates_and_guards_system_dirs() {
        assert_eq!(
            format_install_date("20261224"),
            ("20261224".to_string(), "24.12.2026".to_string())
        );
        assert_eq!(
            format_install_date("2025-01-09"),
            ("20250109".to_string(), "09.01.2025".to_string())
        );
        assert_eq!(
            format_install_date("03/15/2024"),
            ("20240315".to_string(), "15.03.2024".to_string())
        );
        assert_eq!(format_install_date(""), (String::new(), "—".to_string()));
        assert_eq!(format_install_date("bad"), (String::new(), "—".to_string()));

        assert!(!is_safe_dedicated_app_dir(Path::new(r"C:\")));
        assert!(!is_safe_dedicated_app_dir(Path::new(r"C:\Windows")));
        assert!(!is_safe_dedicated_app_dir(Path::new(r"C:\Windows\System32")));
        assert!(!is_safe_dedicated_app_dir(Path::new(r"C:\Program Files")));
        assert!(!is_safe_dedicated_app_dir(Path::new(r"C:\Program Files (x86)")));
        assert!(!is_safe_dedicated_app_dir(Path::new(r"C:\ProgramData")));
        assert!(!is_safe_dedicated_app_dir(Path::new(r"C:\Users\trix")));
        assert!(!is_safe_dedicated_app_dir(Path::new(r"C:\Users\trix\Desktop")));
        assert!(!is_safe_dedicated_app_dir(Path::new(r"C:\Users\trix\AppData\Local")));
        assert!(!is_safe_dedicated_app_dir(Path::new(r"C:\Users\trix\AppData\Local\Temp")));
        assert!(is_safe_dedicated_app_dir(Path::new(r"C:\Program Files\7-Zip")));
        assert!(is_safe_dedicated_app_dir(Path::new(r"C:\Users\trix\AppData\Local\Discord")));
        assert!(is_safe_dedicated_app_dir(Path::new(r"D:\Games\MyGame")));
    }

    #[test]
    fn classifies_system_components_and_updates() {
        assert!(is_system_or_update_entry("Some Library", 1, None, None));
        assert!(is_system_or_update_entry("Sub Update", 0, Some("ParentApp"), None));
        assert!(is_system_or_update_entry("Foo", 0, None, Some("Security Update")));
        assert!(is_system_or_update_entry(
            "Security Update for Windows (KB5034441)",
            0,
            None,
            None
        ));
        assert!(!is_system_or_update_entry("7-Zip 24.09 (x64)", 0, None, None));
        assert!(!is_system_or_update_entry("Discord", 0, None, None));
        assert_eq!(
            percent_encode_query("Foo & Bar 2.0"),
            "Foo+%26+Bar+2.0"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn scans_live_installed_apps_safely() {
        let apps = scan_installed_apps();
        assert!(!apps.is_empty(), "expected installed Win32 apps on Windows");

        let mut seen = HashSet::new();
        let mut by_kind: std::collections::BTreeMap<&'static str, usize> =
            std::collections::BTreeMap::new();
        let mut sys_count = 0usize;
        for a in &apps {
            assert!(seen.insert(a.id.clone()), "duplicate app id: {}", a.id);
            assert!(
                a.regedit_path.is_empty()
                    || a.regedit_path.starts_with("HKEY_LOCAL_MACHINE\\")
                    || a.regedit_path.starts_with("HKEY_CURRENT_USER\\"),
                "unexpected regedit_path: {}",
                a.regedit_path
            );
            if a.is_system_component {
                sys_count += 1;
            }
            *by_kind.entry(a.installer_kind.badge_label()).or_insert(0) += 1;
        }
        eprintln!(
            "InstalledApps live scan: total={}, visible={}, system={}, kinds={:?}",
            apps.len(),
            apps.len() - sys_count,
            sys_count,
            by_kind
        );
    }
}
