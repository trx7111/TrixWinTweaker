use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::i18n::Language;
use crate::tweaks::cleanup::list_fixed_drives;
use crate::tweaks::{
    format_bytes, ApplyReport, CleanupPreset, CleanupSection, RiskLevel, Tweak, TweakCategory,
    TweakMetadata, TweakStatus,
};

#[cfg(target_os = "windows")]
use winreg::enums::{
    DELETE, HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_ENUMERATE_SUB_KEYS,
    KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_32KEY, KEY_WOW64_64KEY, KEY_WRITE,
    RegType,
};
#[cfg(target_os = "windows")]
use winreg::{RegKey, RegValue, HKEY};

const MAX_SAMPLES: usize = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedRegValue {
    pub name: String,
    pub vtype: u32,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedRegKey {
    pub hive: String,
    pub path: String,
    pub wow32: bool,
    pub values: Vec<SavedRegValue>,
    pub subkeys: Vec<SavedRegKey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum BackupEntry {
    Value {
        hive: String,
        key_path: String,
        wow32: bool,
        value: SavedRegValue,
    },
    KeyTree(SavedRegKey),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryBackup {
    pub timestamp: String,
    pub entry_count: usize,
    #[serde(default)]
    pub operation_id: String,
    #[serde(default)]
    pub operation_label: String,
    pub entries: Vec<BackupEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupSummary {
    pub timestamp: String,
    pub entry_count: usize,
    pub operation_label: Option<String>,
    pub memory_only: bool,
}

#[derive(Debug, Clone)]
pub struct RestoreReport {
    pub total_entries: usize,
    pub restored_entries: usize,
    pub restored_values: usize,
    pub restored_keys: usize,
    pub failed_items: Vec<String>,
    pub backup_retained: bool,
    pub operation_label: Option<String>,
    pub backup_timestamp: String,
}

impl RestoreReport {
    pub fn is_complete_success(&self) -> bool {
        self.total_entries > 0
            && self.restored_entries == self.total_entries
            && self.failed_items.is_empty()
    }

    pub fn format_summary(&self, lang: Language) -> String {
        let op_suffix = match &self.operation_label {
            Some(lbl) if !lbl.trim().is_empty() => format!(" [{lbl} · {}]", self.backup_timestamp),
            _ if !self.backup_timestamp.trim().is_empty() => format!(" [{}]", self.backup_timestamp),
            _ => String::new(),
        };
        if self.is_complete_success() {
            match lang {
                Language::Ru => format!(
                    "Успешно восстановлено{op_suffix}: записей {} из {} (ключей: {}, значений: {}). Резервная копия очищена.",
                    self.restored_entries,
                    self.total_entries,
                    self.restored_keys,
                    self.restored_values
                ),
                Language::En => format!(
                    "Successfully restored{op_suffix}: {} of {} entries (keys: {}, values: {}). Backup cleared.",
                    self.restored_entries,
                    self.total_entries,
                    self.restored_keys,
                    self.restored_values
                ),
            }
        } else {
            let preview: Vec<&str> = self
                .failed_items
                .iter()
                .take(2)
                .map(String::as_str)
                .collect();
            let detail = if preview.is_empty() {
                String::new()
            } else {
                format!(" ({})", preview.join("; "))
            };
            let retained_note = if self.backup_retained {
                match lang {
                    Language::Ru => " Резервная копия сохранена.",
                    Language::En => " Backup has been retained.",
                }
            } else {
                ""
            };
            match lang {
                Language::Ru => format!(
                    "Восстановление выполнено частично/с ошибками{op_suffix}: {} из {} (ошибок: {}){detail}.{retained_note}",
                    self.restored_entries,
                    self.total_entries,
                    self.failed_items.len()
                ),
                Language::En => format!(
                    "Restore incomplete/failed{op_suffix}: {} of {} (errors: {}){detail}.{retained_note}",
                    self.restored_entries,
                    self.total_entries,
                    self.failed_items.len()
                ),
            }
        }
    }
}

#[derive(Debug, Clone)]
pub enum RegTarget {
    DeleteValue {
        hive: &'static str,
        key_path: String,
        wow32: bool,
        value_name: String,
        est_bytes: u64,
        preview: String,
    },
    DeleteKey {
        hive: &'static str,
        parent_path: String,
        subkey_name: String,
        wow32: bool,
        est_bytes: u64,
        preview: String,
    },
}

impl RegTarget {
    pub fn est_bytes(&self) -> u64 {
        match self {
            RegTarget::DeleteValue { est_bytes, .. } | RegTarget::DeleteKey { est_bytes, .. } => {
                *est_bytes
            }
        }
    }

    pub fn preview(&self) -> &str {
        match self {
            RegTarget::DeleteValue { preview, .. } | RegTarget::DeleteKey { preview, .. } => {
                preview
            }
        }
    }

    pub fn unique_key(&self) -> String {
        match self {
            RegTarget::DeleteValue {
                hive,
                key_path,
                wow32,
                value_name,
                ..
            } => format!(
                "V|{hive}|{}|{key_path}|{value_name}",
                if *wow32 { "32" } else { "64" }
            ),
            RegTarget::DeleteKey {
                hive,
                parent_path,
                subkey_name,
                wow32,
                ..
            } => format!(
                "K|{hive}|{}|{parent_path}\\{subkey_name}",
                if *wow32 { "32" } else { "64" }
            ),
        }
    }

    pub fn section_label(&self, lang: Language) -> &'static str {
        let loc_lower = match self {
            RegTarget::DeleteValue { key_path, .. } => key_path.to_ascii_lowercase(),
            RegTarget::DeleteKey {
                parent_path,
                subkey_name,
                ..
            } => format!("{parent_path}\\{subkey_name}").to_ascii_lowercase(),
        };
        let (ru, en) = if loc_lower.contains("openwithlist") || loc_lower.contains("fileexts") {
            ("Ассоциации типов файлов", "File type associations")
        } else if loc_lower.contains("runmru")
            || loc_lower.contains("typedpaths")
            || loc_lower.contains("wordwheelquery")
            || loc_lower.contains("lastvisitedpidlmru")
            || loc_lower.contains("recent file list")
            || loc_lower.contains("archistory")
            || loc_lower.contains("dialogedithistory")
            || loc_lower.contains("applets\\regedit")
            || loc_lower.contains("direct3d\\mostrecentapplication")
            || loc_lower.contains("7-zip\\fm")
        {
            ("История MRU", "MRU history")
        } else if loc_lower.contains("windows nt\\currentversion\\fonts")
            || loc_lower.contains("appevents\\schemes\\apps")
            || loc_lower.contains("contextmenuhandlers")
        {
            ("Шрифты / Звуки / ShellEx", "Fonts / Sounds / ShellEx")
        } else if loc_lower.contains("opensavepidlmru") {
            ("Ранее открытые файлы", "Recently opened files")
        } else if loc_lower.contains("muicache") {
            ("Кэш MUI", "MUI Cache")
        } else if loc_lower.contains("appcompatflags") {
            ("Совместимость (AppCompat)", "AppCompat cache")
        } else if loc_lower.contains("featureusage") {
            ("История запусков", "Launch history")
        } else if loc_lower.contains("shareddlls") {
            ("Общие библиотеки (DLL)", "Shared DLLs")
        } else if loc_lower.contains("app paths") {
            ("Пути приложений", "App Paths")
        } else if loc_lower.contains("\\run") {
            ("Автозапуск (Run)", "Startup (Run)")
        } else if loc_lower.contains("uninstall") {
            ("Удаление программ", "Uninstall entries")
        } else if loc_lower.contains("firewallrules") {
            ("Правила Брандмауэра", "Firewall rules")
        } else if loc_lower.contains("clsid") {
            ("COM / ActiveX", "COM / ActiveX")
        } else if loc_lower.starts_with("applications\\")
            || loc_lower.contains("\\classes\\applications\\")
        {
            ("Открыть с помощью", "Open With")
        } else if loc_lower.contains("defaulticon") {
            ("Иконки документов", "Document icons")
        } else if loc_lower.contains("\\shell\\") || loc_lower.starts_with("software\\classes\\") {
            ("Типы документов", "Document types")
        } else if loc_lower.starts_with("software\\") {
            ("Записи программ", "Software entries")
        } else {
            ("Реестр", "Registry")
        };
        match lang {
            Language::Ru => ru,
            Language::En => en,
        }
    }

    pub fn location(&self) -> String {
        match self {
            RegTarget::DeleteValue {
                hive,
                key_path,
                value_name,
                preview,
                ..
            } => {
                if value_name.eq_ignore_ascii_case(preview) {
                    format!("{hive}\\{key_path}")
                } else {
                    format!("{hive}\\{key_path} → {value_name}")
                }
            }
            RegTarget::DeleteKey {
                hive,
                parent_path,
                subkey_name,
                ..
            } => {
                if parent_path.is_empty() {
                    format!("{hive}\\{subkey_name}")
                } else {
                    format!("{hive}\\{parent_path}\\{subkey_name}")
                }
            }
        }
    }
}

pub fn extract_firewall_app_path(rule_value: &str) -> Option<&str> {
    for part in rule_value.split('|') {
        if part.len() > 4 && part[..4].eq_ignore_ascii_case("app=") {
            let val = part[4..].trim();
            if !val.is_empty() {
                return Some(val);
            }
        }
    }
    None
}

fn expand_env_vars_for_view(input: &str, wow32: bool) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        if let Some(end) = after.find('%') {
            let var_name = &after[..end];
            if !var_name.is_empty() && !var_name.contains(' ') {
                let resolved = if wow32 && var_name.eq_ignore_ascii_case("ProgramFiles") {
                    std::env::var("ProgramFiles(x86)").or_else(|_| std::env::var(var_name))
                } else if wow32 && var_name.eq_ignore_ascii_case("CommonProgramFiles") {
                    std::env::var("CommonProgramFiles(x86)").or_else(|_| std::env::var(var_name))
                } else {
                    std::env::var(var_name)
                };
                if let Ok(val) = resolved {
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

fn is_protected_system_path(lower_path: &str) -> bool {
    const PROTECTED: &[&str] = &[
        r"\windows\system32\",
        r"\windows\syswow64\",
        r"\windows\winsxs\",
        r"\windows\servicing\",
        r"\windows\systemapps\",
        r"\windows\immersivecontrolpanel\",
        r"\program files\windowsapps\",
        r"\program files\windows defender",
        r"\program files\common files\microsoft shared\",
        r"\program files (x86)\common files\microsoft shared\",
        r"\program files\common files\system\",
        r"\program files (x86)\common files\system\",
        r"\programdata\microsoft\windows defender",
    ];
    PROTECTED.iter().any(|p| lower_path.contains(p))
}

fn has_known_file_extension(lower_path: &str) -> bool {
    const EXTS: &[&str] = &[
        ".exe", ".dll", ".ocx", ".cpl", ".scr", ".msi", ".bat", ".cmd", ".ico", ".ax", ".tlb",
        ".olb", ".chm", ".hlp", ".ps1", ".vbs", ".jar",
    ];
    EXTS.iter().any(|ext| lower_path.ends_with(ext))
}

/// Extracts a clean local Windows file path (`X:\...`) from a registry command/icon/cache string.
/// Returns `None` for URLs, UWP/MSIX URIs, system wrappers (`rundll32`, `msiexec`, `cmd`),
/// network shares, or non-mounted drives.
#[cfg(test)]
pub fn extract_candidate_local_path(raw: &str, fixed_drives: &HashSet<char>) -> Option<String> {
    extract_candidate_local_path_for_view(raw, false, fixed_drives)
}

/// View-aware variant of [`extract_candidate_local_path`]: when `wow32` is true,
/// `%ProgramFiles%` and `%CommonProgramFiles%` expand to their `(x86)` equivalents.
pub fn extract_candidate_local_path_for_view(
    raw: &str,
    wow32: bool,
    fixed_drives: &HashSet<char>,
) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let lower_raw = trimmed.to_ascii_lowercase();
    if lower_raw.starts_with("http://")
        || lower_raw.starts_with("https://")
        || lower_raw.starts_with("ms-")
        || lower_raw.starts_with("@{")
        || lower_raw.starts_with("shell:")
        || lower_raw.starts_with(r"\\")
        || lower_raw.contains("rundll32")
        || lower_raw.contains("msiexec")
        || lower_raw.contains("explorer.exe")
        || lower_raw.contains("regsvr32")
        || lower_raw.contains("svchost.exe")
        || lower_raw.contains("dllhost.exe")
        || lower_raw.contains("cmd.exe")
        || lower_raw.contains("powershell")
    {
        return None;
    }

    let expanded = expand_env_vars_for_view(trimmed, wow32);
    let mut s = expanded.trim();

    if let Some(stripped) = s.strip_prefix('@') {
        s = stripped.trim();
    }
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        s = stripped;
    }

    let candidate = if let Some(after_quote) = s.strip_prefix('"') {
        after_quote.split('"').next().unwrap_or("").trim()
    } else {
        // Strip icon resource suffix like ",0" or ",-101"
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

        // Strip trailing CLI flags after a known file extension (e.g. `C:\App\foo.exe /arg`)
        let lower_bc = before_comma.to_ascii_lowercase();
        let mut cut = before_comma;
        for ext in [
            ".exe", ".dll", ".ocx", ".cpl", ".scr", ".msi", ".bat", ".cmd", ".ico", ".ax", ".tlb",
        ] {
            if let Some(idx) = lower_bc.find(ext) {
                let end = idx + ext.len();
                let next_char = before_comma[end..].chars().next();
                if matches!(next_char, None | Some(' ') | Some('\t') | Some('/') | Some('-')) {
                    cut = &before_comma[..end];
                    break;
                }
            }
        }
        cut.trim()
    };

    // Strip MuiCache trailing suffixes like `.FriendlyAppName` / `.ApplicationCompany`
    let candidate = candidate
        .strip_suffix(".FriendlyAppName")
        .or_else(|| candidate.strip_suffix(".ApplicationCompany"))
        .unwrap_or(candidate)
        .trim();

    let bytes = candidate.as_bytes();
    if bytes.len() < 4 || bytes[1] != b':' || (bytes[2] != b'\\' && bytes[2] != b'/') {
        return None;
    }
    let drive_letter = (bytes[0] as char).to_ascii_uppercase();
    if !fixed_drives.contains(&drive_letter) {
        return None;
    }

    let normalized = candidate.replace('/', "\\");
    let lower_norm = normalized.to_ascii_lowercase();
    if !has_known_file_extension(&lower_norm) {
        return None;
    }
    if is_protected_system_path(&lower_norm) {
        return None;
    }

    Some(normalized)
}

fn mounted_fixed_drive_set() -> HashSet<char> {
    list_fixed_drives()
        .into_iter()
        .map(|d| d.letter.to_ascii_uppercase())
        .collect()
}

fn is_missing_local_file_for_view(
    raw: &str,
    wow32: bool,
    fixed_drives: &HashSet<char>,
) -> Option<String> {
    let path_str = extract_candidate_local_path_for_view(raw, wow32, fixed_drives)?;
    if Path::new(&path_str).exists() {
        return None;
    }
    if wow32 {
        let lower = path_str.to_ascii_lowercase();
        let pairs = [
            (r"\program files (x86)\", r"\Program Files\"),
            (r"\program files\", r"\Program Files (x86)\"),
            (r"\windows\system32\", r"\Windows\SysWOW64\"),
            (r"\windows\syswow64\", r"\Windows\System32\"),
        ];
        for (needle, replacement) in pairs {
            if let Some(pos) = lower.find(needle) {
                let mut alt = String::with_capacity(path_str.len() + 8);
                alt.push_str(&path_str[..pos]);
                alt.push_str(replacement);
                alt.push_str(&path_str[pos + needle.len()..]);
                if Path::new(&alt).exists() {
                    return None;
                }
            }
        }
    }
    Some(path_str)
}

fn is_missing_local_file(raw: &str, fixed_drives: &HashSet<char>) -> Option<String> {
    is_missing_local_file_for_view(raw, false, fixed_drives)
}

fn is_missing_any_local_file(raw_path: &str, fixed_drives: &HashSet<char>) -> Option<String> {
    let normalized = raw_path.trim().replace('/', "\\");
    let bytes = normalized.as_bytes();
    if bytes.len() < 4 || bytes[1] != b':' || bytes[2] != b'\\' {
        return None;
    }
    let drive = (bytes[0] as char).to_ascii_uppercase();
    if !fixed_drives.contains(&drive) {
        return None;
    }
    let lower = normalized.to_ascii_lowercase();
    if is_protected_system_path(&lower) {
        return None;
    }
    if Path::new(&normalized).exists() {
        return None;
    }
    Some(normalized)
}

pub(crate) fn is_valid_pidl(bytes: &[u8]) -> bool {
    if bytes.len() < 4 || bytes.len() > 8192 {
        return false;
    }
    let mut off = 0usize;
    let mut items = 0usize;
    while off + 2 <= bytes.len() {
        let cb = u16::from_le_bytes([bytes[off], bytes[off + 1]]) as usize;
        if cb == 0 {
            return items > 0;
        }
        if cb < 2 || off + cb > bytes.len() {
            return false;
        }
        off += cb;
        items += 1;
        if items > 128 {
            return false;
        }
    }
    false
}

#[cfg(target_os = "windows")]
fn decode_pidl_to_path(bytes: &[u8]) -> Option<String> {
    if !is_valid_pidl(bytes) {
        return None;
    }
    #[link(name = "shell32")]
    extern "system" {
        fn SHGetPathFromIDListW(pidl: *const u8, psz_path: *mut u16) -> i32;
    }
    let mut buf = [0u16; 1024];
    let ok = unsafe { SHGetPathFromIDListW(bytes.as_ptr(), buf.as_mut_ptr()) };
    if ok == 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(0);
    if len == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len]))
}

pub(crate) fn is_protected_software_key(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.starts_with('.') || trimmed.starts_with('{') {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    const PROTECTED: &[&str] = &[
        "microsoft",
        "windows",
        "classes",
        "policies",
        "clients",
        "odbc",
        "registeredapplications",
        "wow6432node",
        "partners",
        "default",
        "appdatalow",
        "mozilla",
        "google",
        "chromium",
        "edge",
        "intel",
        "amd",
        "ati",
        "ati technologies",
        "nvidia corporation",
        "realtek",
        "khronos",
        "vulkan",
        "directx",
        "openal",
        "dotnet",
        "javasoft",
        "oracle",
        "python",
        "adobe",
        "valve",
        "steam",
        "riot games",
        "vanguard",
        "battleye",
        "easyanticheat",
        "epicgames",
        "blizzard entertainment",
        "ubisoft",
        "electronic arts",
        "faceit",
        "kaspersky",
        "kasperskylab",
        "eset",
        "drweb",
        "malwarebytes",
        "avast",
        "bitdefender",
        "trixwintweaker",
        "gnu",
        "git",
        "openssh",
        "wsl",
        "vmware",
        "virtualbox",
        "docker",
    ];
    PROTECTED.iter().any(|&p| lower == p)
}

#[cfg(target_os = "windows")]
fn hive_from_name(name: &str) -> Option<HKEY> {
    match name {
        "HKCU" => Some(HKEY_CURRENT_USER),
        "HKLM" => Some(HKEY_LOCAL_MACHINE),
        "HKCR" => Some(HKEY_CLASSES_ROOT),
        _ => None,
    }
}

#[cfg(target_os = "windows")]
fn access_flags(base: u32, wow32: bool) -> u32 {
    if wow32 {
        base | KEY_WOW64_32KEY
    } else {
        base | KEY_WOW64_64KEY
    }
}

#[cfg(target_os = "windows")]
fn reg_type_to_u32(vtype: &RegType) -> u32 {
    match vtype {
        RegType::REG_NONE => 0,
        RegType::REG_SZ => 1,
        RegType::REG_EXPAND_SZ => 2,
        RegType::REG_BINARY => 3,
        RegType::REG_DWORD => 4,
        RegType::REG_DWORD_BIG_ENDIAN => 5,
        RegType::REG_LINK => 6,
        RegType::REG_MULTI_SZ => 7,
        RegType::REG_RESOURCE_LIST => 8,
        RegType::REG_FULL_RESOURCE_DESCRIPTOR => 9,
        RegType::REG_RESOURCE_REQUIREMENTS_LIST => 10,
        RegType::REG_QWORD => 11,
    }
}

#[cfg(target_os = "windows")]
fn u32_to_reg_type(code: u32) -> RegType {
    match code {
        0 => RegType::REG_NONE,
        1 => RegType::REG_SZ,
        2 => RegType::REG_EXPAND_SZ,
        3 => RegType::REG_BINARY,
        4 => RegType::REG_DWORD,
        5 => RegType::REG_DWORD_BIG_ENDIAN,
        6 => RegType::REG_LINK,
        7 => RegType::REG_MULTI_SZ,
        8 => RegType::REG_RESOURCE_LIST,
        9 => RegType::REG_FULL_RESOURCE_DESCRIPTOR,
        10 => RegType::REG_RESOURCE_REQUIREMENTS_LIST,
        11 => RegType::REG_QWORD,
        _ => RegType::REG_BINARY,
    }
}

#[cfg(target_os = "windows")]
fn open_key_ro(hive: &str, path: &str, wow32: bool) -> Option<RegKey> {
    let h = hive_from_name(hive)?;
    RegKey::predef(h)
        .open_subkey_with_flags(path, access_flags(KEY_READ, wow32))
        .ok()
}

#[cfg(target_os = "windows")]
fn can_delete_key_tree(hive: &str, full_path: &str, wow32: bool, depth: usize) -> bool {
    if depth > 10 {
        return false;
    }
    let Some(h) = hive_from_name(hive) else {
        return false;
    };
    let Ok(key) = RegKey::predef(h).open_subkey_with_flags(
        full_path,
        access_flags(DELETE | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, wow32),
    ) else {
        return false;
    };
    for sub in key.enum_keys() {
        let Ok(sub_name) = sub else {
            return false;
        };
        let child = format!("{full_path}\\{sub_name}");
        if !can_delete_key_tree(hive, &child, wow32, depth + 1) {
            return false;
        }
    }
    true
}

#[cfg(target_os = "windows")]
pub(crate) fn can_delete_reg_target(target: &RegTarget) -> bool {
    match target {
        RegTarget::DeleteValue {
            hive,
            key_path,
            wow32,
            ..
        } => {
            let Some(h) = hive_from_name(hive) else {
                return false;
            };
            RegKey::predef(h)
                .open_subkey_with_flags(key_path, access_flags(KEY_SET_VALUE, *wow32))
                .is_ok()
        }
        RegTarget::DeleteKey {
            hive,
            parent_path,
            subkey_name,
            wow32,
            ..
        } => {
            let full_path = if parent_path.is_empty() {
                subkey_name.clone()
            } else {
                format!("{parent_path}\\{subkey_name}")
            };
            can_delete_key_tree(hive, &full_path, *wow32, 0)
        }
    }
}

#[cfg(target_os = "windows")]
fn delete_key_tree_reliable(
    hive: &str,
    parent_path: &str,
    subkey_name: &str,
    wow32: bool,
) -> bool {
    let Some(h) = hive_from_name(hive) else {
        return false;
    };
    let parent_stage1 = if parent_path.is_empty() {
        Ok(RegKey::predef(h))
    } else {
        RegKey::predef(h)
            .open_subkey_with_flags(parent_path, access_flags(KEY_READ | DELETE, wow32))
    };
    if let Ok(parent) = parent_stage1 {
        if parent.delete_subkey_all(subkey_name).is_ok() {
            return true;
        }
    }

    let full_path = if parent_path.is_empty() {
        subkey_name.to_string()
    } else {
        format!("{parent_path}\\{subkey_name}")
    };
    if let Ok(target) = RegKey::predef(h).open_subkey_with_flags(
        &full_path,
        access_flags(DELETE | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, wow32),
    ) {
        let _ = target.delete_subkey_all("");
    }
    let parent_stage2 = if parent_path.is_empty() {
        Ok(RegKey::predef(h))
    } else {
        RegKey::predef(h).open_subkey_with_flags(parent_path, access_flags(KEY_READ, wow32))
    };
    if let Ok(parent) = parent_stage2 {
        return parent
            .delete_subkey_with_flags(subkey_name, access_flags(0, wow32))
            .is_ok();
    }
    false
}

#[cfg(target_os = "windows")]
fn snapshot_key_tree(
    hive: &str,
    path: &str,
    wow32: bool,
    depth: usize,
) -> Option<SavedRegKey> {
    if depth > 8 {
        return None;
    }
    let key = open_key_ro(hive, path, wow32)?;
    let mut values = Vec::new();
    for (name, val) in key.enum_values().flatten() {
        values.push(SavedRegValue {
            name,
            vtype: reg_type_to_u32(&val.vtype),
            bytes: val.bytes.into_owned(),
        });
    }
    let mut subkeys = Vec::new();
    for sub in key.enum_keys().flatten() {
        let child_path = format!("{path}\\{sub}");
        if let Some(child_snap) = snapshot_key_tree(hive, &child_path, wow32, depth + 1) {
            subkeys.push(child_snap);
        }
    }
    Some(SavedRegKey {
        hive: hive.to_string(),
        path: path.to_string(),
        wow32,
        values,
        subkeys,
    })
}

#[cfg(target_os = "windows")]
pub fn capture_backup_entries(targets: &[RegTarget]) -> Vec<BackupEntry> {
    let mut out = Vec::with_capacity(targets.len());
    for target in targets {
        match target {
            RegTarget::DeleteValue {
                hive,
                key_path,
                wow32,
                value_name,
                ..
            } => {
                if let Some(key) = open_key_ro(hive, key_path, *wow32) {
                    if let Ok(raw) = key.get_raw_value(value_name) {
                        out.push(BackupEntry::Value {
                            hive: (*hive).to_string(),
                            key_path: key_path.clone(),
                            wow32: *wow32,
                            value: SavedRegValue {
                                name: value_name.clone(),
                                vtype: reg_type_to_u32(&raw.vtype),
                                bytes: raw.bytes.into_owned(),
                            },
                        });
                    }
                }
            }
            RegTarget::DeleteKey {
                hive,
                parent_path,
                subkey_name,
                wow32,
                ..
            } => {
                let full_path = if parent_path.is_empty() {
                    subkey_name.clone()
                } else {
                    format!("{parent_path}\\{subkey_name}")
                };
                if let Some(tree) = snapshot_key_tree(hive, &full_path, *wow32, 0) {
                    out.push(BackupEntry::KeyTree(tree));
                }
            }
        }
    }
    out
}

#[cfg(not(target_os = "windows"))]
pub fn capture_backup_entries(_targets: &[RegTarget]) -> Vec<BackupEntry> {
    Vec::new()
}

fn current_timestamp_label() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Use Windows local time via small formatting or fallback UTC
    #[cfg(target_os = "windows")]
    {
        #[repr(C)]
        struct SystemTimeWin {
            year: u16,
            month: u16,
            day_of_week: u16,
            day: u16,
            hour: u16,
            minute: u16,
            second: u16,
            milliseconds: u16,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetLocalTime(lp_system_time: *mut SystemTimeWin);
        }
        let mut st = SystemTimeWin {
            year: 0,
            month: 0,
            day_of_week: 0,
            day: 0,
            hour: 0,
            minute: 0,
            second: 0,
            milliseconds: 0,
        };
        unsafe { GetLocalTime(&mut st) };
        if st.year > 2000 {
            return format!(
                "{:02}.{:02}.{} {:02}:{:02}",
                st.day, st.month, st.year, st.hour, st.minute
            );
        }
    }
    format!("ts-{secs}")
}

/// Saves the single latest registry backup directly inside the portable `.exe`
/// (NTFS Alternate Data Stream, or RAM fallback on non-NTFS drives) — zero registry keys or extra files.
pub fn save_last_backup_for_operation(
    entries: Vec<BackupEntry>,
    operation_id: impl Into<String>,
    operation_label: impl Into<String>,
) -> Result<BackupSummary, String> {
    if entries.is_empty() {
        return Err("Нет записей для сохранения в резервную копию реестра".to_string());
    }
    let op_id = operation_id.into();
    let op_label = operation_label.into();
    let timestamp = current_timestamp_label();
    let entry_count = entries.len();
    let backup = RegistryBackup {
        timestamp: timestamp.clone(),
        entry_count,
        operation_id: op_id,
        operation_label: op_label.clone(),
        entries,
    };
    let status = crate::storage::save_registry_backup(Some(backup))?;
    Ok(BackupSummary {
        timestamp,
        entry_count,
        operation_label: if op_label.trim().is_empty() {
            None
        } else {
            Some(op_label)
        },
        memory_only: status == crate::storage::PersistStatus::MemoryOnlyNonNtfs,
    })
}

#[allow(dead_code)]
pub fn save_last_backup(entries: Vec<BackupEntry>) -> Result<BackupSummary, String> {
    save_last_backup_for_operation(entries, "registry_cleanup", "Очистка реестра")
}

pub fn load_backup_summary() -> Option<BackupSummary> {
    let backup = crate::storage::load_registry_backup()?;
    if backup.entry_count == 0 || backup.entries.is_empty() {
        return None;
    }
    Some(BackupSummary {
        timestamp: backup.timestamp,
        entry_count: backup.entries.len(),
        operation_label: if backup.operation_label.trim().is_empty() {
            None
        } else {
            Some(backup.operation_label)
        },
        memory_only: crate::storage::storage_backend() == crate::storage::StorageBackend::MemoryOnly,
    })
}

#[cfg(target_os = "windows")]
fn restore_key_tree(
    tree: &SavedRegKey,
    restored_keys: &mut usize,
    restored_values: &mut usize,
    failed: &mut Vec<String>,
) -> bool {
    let view = if tree.wow32 { "WOW32" } else { "64" };
    let Some(h) = hive_from_name(&tree.hive) else {
        failed.push(format!(
            "Неизвестный раздел {}\\{} ({view})",
            tree.hive, tree.path
        ));
        return false;
    };
    let key = match RegKey::predef(h)
        .create_subkey_with_flags(&tree.path, access_flags(KEY_READ | KEY_WRITE, tree.wow32))
    {
        Ok((k, _)) => {
            *restored_keys += 1;
            k
        }
        Err(e) => {
            failed.push(format!(
                "Не удалось создать ключ {}\\{} ({view}): {e}",
                tree.hive, tree.path
            ));
            return false;
        }
    };

    let mut all_ok = true;
    for v in &tree.values {
        let raw = RegValue {
            bytes: v.bytes.clone().into(),
            vtype: u32_to_reg_type(v.vtype),
        };
        match key.set_raw_value(&v.name, &raw) {
            Ok(()) => *restored_values += 1,
            Err(e) => {
                all_ok = false;
                let vlabel = if v.name.is_empty() {
                    "(Default)"
                } else {
                    v.name.as_str()
                };
                failed.push(format!(
                    "Не удалось записать {}\\{} → {vlabel} ({view}): {e}",
                    tree.hive, tree.path
                ));
            }
        }
    }
    for sub in &tree.subkeys {
        if !restore_key_tree(sub, restored_keys, restored_values, failed) {
            all_ok = false;
        }
    }
    all_ok
}

#[cfg(target_os = "windows")]
pub(crate) fn restore_backup_data(backup: &RegistryBackup) -> Result<RestoreReport, String> {
    if backup.entries.is_empty() {
        return Err("Резервная копия реестра пуста — восстановление невозможно.".to_string());
    }

    let mut restored_entries = 0usize;
    let mut restored_values = 0usize;
    let mut restored_keys = 0usize;
    let mut failed_items = Vec::new();

    for entry in &backup.entries {
        match entry {
            BackupEntry::Value {
                hive,
                key_path,
                wow32,
                value,
            } => {
                let view = if *wow32 { "WOW32" } else { "64" };
                let Some(h) = hive_from_name(hive) else {
                    failed_items.push(format!("Неизвестный раздел {hive}\\{key_path} ({view})"));
                    continue;
                };
                let key = match RegKey::predef(h)
                    .create_subkey_with_flags(key_path, access_flags(KEY_READ | KEY_WRITE, *wow32))
                {
                    Ok((k, _)) => k,
                    Err(e) => {
                        failed_items.push(format!(
                            "Не удалось открыть/создать {hive}\\{key_path} ({view}): {e}"
                        ));
                        continue;
                    }
                };
                let raw = RegValue {
                    bytes: value.bytes.clone().into(),
                    vtype: u32_to_reg_type(value.vtype),
                };
                match key.set_raw_value(&value.name, &raw) {
                    Ok(()) => {
                        restored_entries += 1;
                        restored_values += 1;
                    }
                    Err(e) => {
                        let vlabel = if value.name.is_empty() {
                            "(Default)"
                        } else {
                            value.name.as_str()
                        };
                        failed_items.push(format!(
                            "Не удалось записать {hive}\\{key_path} → {vlabel} ({view}): {e}"
                        ));
                    }
                }
            }
            BackupEntry::KeyTree(tree) => {
                if restore_key_tree(tree, &mut restored_keys, &mut restored_values, &mut failed_items)
                {
                    restored_entries += 1;
                }
            }
        }
    }

    let total_entries = backup.entries.len();
    let complete = restored_entries == total_entries && failed_items.is_empty() && total_entries > 0;
    Ok(RestoreReport {
        total_entries,
        restored_entries,
        restored_values,
        restored_keys,
        failed_items,
        backup_retained: !complete,
        operation_label: if backup.operation_label.trim().is_empty() {
            None
        } else {
            Some(backup.operation_label.clone())
        },
        backup_timestamp: backup.timestamp.clone(),
    })
}

#[cfg(target_os = "windows")]
fn restore_backup_with_clear<F>(backup: &RegistryBackup, clear_fn: F) -> Result<RestoreReport, String>
where
    F: FnOnce() -> Result<(), String>,
{
    let mut report = restore_backup_data(backup)?;
    if report.is_complete_success() {
        if let Err(err) = clear_fn() {
            report.backup_retained = true;
            report
                .failed_items
                .push(format!("Не удалось очистить слот бэкапа: {err}"));
        } else {
            report.backup_retained = false;
        }
    } else {
        // Strictly retain the backup when restoration is partial or completely failed.
        report.backup_retained = true;
    }
    Ok(report)
}

pub fn restore_last_backup() -> Result<RestoreReport, String> {
    #[cfg(target_os = "windows")]
    {
        let backup = crate::storage::load_registry_backup()
            .ok_or_else(|| "Сохранённый бэкап реестра не найден.".to_string())?;
        restore_backup_with_clear(&backup, || {
            crate::storage::save_registry_backup(None).map(|_| ())
        })
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("Доступно только в Windows".to_string())
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn execute_targets(targets: &[RegTarget]) -> (usize, u64, usize) {
    let mut deleted = 0usize;
    let mut freed = 0u64;
    let mut skipped = 0usize;

    for target in targets {
        match target {
            RegTarget::DeleteValue {
                hive,
                key_path,
                wow32,
                value_name,
                est_bytes,
                ..
            } => {
                if let Some(h) = hive_from_name(hive) {
                    if let Ok(key) = RegKey::predef(h)
                        .open_subkey_with_flags(key_path, access_flags(KEY_SET_VALUE, *wow32))
                    {
                        if key.delete_value(value_name).is_ok() {
                            deleted += 1;
                            freed = freed.saturating_add(*est_bytes);
                        } else {
                            skipped += 1;
                        }
                    } else {
                        skipped += 1;
                    }
                } else {
                    skipped += 1;
                }
            }
            RegTarget::DeleteKey {
                hive,
                parent_path,
                subkey_name,
                wow32,
                est_bytes,
                ..
            } => {
                if delete_key_tree_reliable(hive, parent_path, subkey_name, *wow32) {
                    deleted += 1;
                    freed = freed.saturating_add(*est_bytes);
                } else {
                    skipped += 1;
                }
            }
        }
    }

    (deleted, freed, skipped)
}

#[cfg(not(target_os = "windows"))]
pub(crate) fn execute_targets(_targets: &[RegTarget]) -> (usize, u64, usize) {
    (0, 0, 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryScanKind {
    InvalidPathsUser,
    DeepPathsCache,
    InvalidObjects,
    InvalidPathsAllUsers,
    FirewallRules,
    InvalidComActiveX,
    InvalidDocTypes,
    ExplorerAppMru,
    FontsSoundsShellEx,
}

#[cfg(target_os = "windows")]
fn scan_app_paths(
    hive: &'static str,
    wow32: bool,
    fixed: &HashSet<char>,
    out: &mut Vec<RegTarget>,
) {
    let parent = r"Software\Microsoft\Windows\CurrentVersion\App Paths";
    let Some(root) = open_key_ro(hive, parent, wow32) else {
        return;
    };
    for sub in root.enum_keys().flatten() {
        let full = format!("{parent}\\{sub}");
        let Some(sub_key) = open_key_ro(hive, &full, wow32) else {
            continue;
        };
        let Ok(def_val) = sub_key.get_value::<String, _>("") else {
            continue;
        };
        if let Some(missing) = is_missing_local_file_for_view(&def_val, wow32, fixed) {
            let est = (sub.len() + def_val.len() + 32) as u64;
            out.push(RegTarget::DeleteKey {
                hive,
                parent_path: parent.to_string(),
                subkey_name: sub,
                wow32,
                est_bytes: est,
                preview: missing,
            });
        }
    }
}

#[cfg(target_os = "windows")]
fn scan_run_keys(
    hive: &'static str,
    wow32: bool,
    fixed: &HashSet<char>,
    out: &mut Vec<RegTarget>,
) {
    for path in [
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    ] {
        let Some(key) = open_key_ro(hive, path, wow32) else {
            continue;
        };
        for (name, val) in key.enum_values().flatten() {
            if !matches!(val.vtype, RegType::REG_SZ | RegType::REG_EXPAND_SZ) {
                continue;
            }
            let Ok(text) = key.get_value::<String, _>(&name) else {
                continue;
            };
            if let Some(missing) = is_missing_local_file_for_view(&text, wow32, fixed) {
                out.push(RegTarget::DeleteValue {
                    hive,
                    key_path: path.to_string(),
                    wow32,
                    est_bytes: (name.len() + val.bytes.len()) as u64,
                    value_name: name,
                    preview: missing,
                });
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn scan_uninstall_entries(
    hive: &'static str,
    wow32: bool,
    fixed: &HashSet<char>,
    out: &mut Vec<RegTarget>,
) {
    let parent = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
    let Some(root) = open_key_ro(hive, parent, wow32) else {
        return;
    };
    for sub in root.enum_keys().flatten() {
        // Never touch MSI GUID entries (could belong to Windows/Office/VC++)
        if sub.starts_with('{') && sub.ends_with('}') {
            continue;
        }
        let full = format!("{parent}\\{sub}");
        let Some(sub_key) = open_key_ro(hive, &full, wow32) else {
            continue;
        };
        if sub_key.get_value::<u32, _>("SystemComponent").unwrap_or(0) == 1 {
            continue;
        }
        let Ok(uninst) = sub_key.get_value::<String, _>("UninstallString") else {
            continue;
        };
        let Some(missing_uninst) = is_missing_local_file_for_view(&uninst, wow32, fixed) else {
            continue;
        };
        // Extra guard: if InstallLocation is present and still exists on disk, do NOT remove!
        if let Ok(loc) = sub_key.get_value::<String, _>("InstallLocation") {
            let loc_exp = expand_env_vars_for_view(loc.trim().trim_matches('"'), wow32);
            if !loc_exp.is_empty() && Path::new(&loc_exp).exists() {
                continue;
            }
        }
        let display_name = sub_key
            .get_value::<String, _>("DisplayName")
            .unwrap_or_else(|_| sub.clone());
        let est = (sub.len() + uninst.len() + display_name.len() + 64) as u64;
        out.push(RegTarget::DeleteKey {
            hive,
            parent_path: parent.to_string(),
            subkey_name: sub,
            wow32,
            est_bytes: est,
            preview: format!("{display_name} → {missing_uninst}"),
        });
    }
}

#[cfg(target_os = "windows")]
fn scan_value_name_paths(
    hive: &'static str,
    key_path: &str,
    wow32: bool,
    fixed: &HashSet<char>,
    out: &mut Vec<RegTarget>,
) {
    let Some(key) = open_key_ro(hive, key_path, wow32) else {
        return;
    };
    for (name, val) in key.enum_values().flatten() {
        if let Some(missing) = is_missing_local_file_for_view(&name, wow32, fixed) {
            out.push(RegTarget::DeleteValue {
                hive,
                key_path: key_path.to_string(),
                wow32,
                est_bytes: (name.len() * 2 + val.bytes.len()) as u64,
                value_name: name,
                preview: missing,
            });
        }
    }
}

#[cfg(target_os = "windows")]
fn scan_empty_open_with_list(out: &mut Vec<RegTarget>) {
    let parent = r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts";
    let Some(root) = open_key_ro("HKCU", parent, false) else {
        return;
    };
    for ext in root.enum_keys().flatten() {
        if !ext.starts_with('.') {
            continue;
        }
        let ext_path = format!("{parent}\\{ext}");
        let owl_path = format!("{ext_path}\\OpenWithList");
        let Some(owl) = open_key_ro("HKCU", &owl_path, false) else {
            continue;
        };
        let has_subkeys = owl.enum_keys().next().is_some();
        let has_values = owl.enum_values().next().is_some();
        if !has_subkeys && !has_values {
            out.push(RegTarget::DeleteKey {
                hive: "HKCU",
                parent_path: ext_path,
                subkey_name: "OpenWithList".to_string(),
                wow32: false,
                est_bytes: 100,
                preview: format!("{ext}\\OpenWithList (пустой ключ)"),
            });
        }
    }
}

#[cfg(target_os = "windows")]
fn scan_comdlg_open_save_mru(fixed: &HashSet<char>, out: &mut Vec<RegTarget>) {
    let base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU";
    let Some(root) = open_key_ro("HKCU", base, false) else {
        return;
    };
    for sub in root.enum_keys().flatten() {
        let key_path = format!("{base}\\{sub}");
        let Some(key) = open_key_ro("HKCU", &key_path, false) else {
            continue;
        };
        for (name, val) in key.enum_values().flatten() {
            if name.eq_ignore_ascii_case("MRUListEx") || !matches!(val.vtype, RegType::REG_BINARY)
            {
                continue;
            }
            let Some(decoded) = decode_pidl_to_path(&val.bytes) else {
                continue;
            };
            if let Some(missing) = is_missing_any_local_file(&decoded, fixed) {
                out.push(RegTarget::DeleteValue {
                    hive: "HKCU",
                    key_path: key_path.clone(),
                    wow32: false,
                    est_bytes: (name.len() + val.bytes.len()) as u64,
                    value_name: name,
                    preview: missing,
                });
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn scan_empty_software_keys(hive: &'static str, wow32: bool, out: &mut Vec<RegTarget>) {
    let parent = if hive == "HKLM" { "SOFTWARE" } else { "Software" };
    let Some(root) = open_key_ro(hive, parent, wow32) else {
        return;
    };
    for sub in root.enum_keys().flatten() {
        if is_protected_software_key(&sub) {
            continue;
        }
        let full = format!("{parent}\\{sub}");
        let Some(key) = open_key_ro(hive, &full, wow32) else {
            continue;
        };
        let has_subkeys = key.enum_keys().next().is_some();
        let has_values = key.enum_values().next().is_some();
        if !has_subkeys && !has_values {
            out.push(RegTarget::DeleteKey {
                hive,
                parent_path: parent.to_string(),
                subkey_name: sub.clone(),
                wow32,
                est_bytes: (sub.len() + 64) as u64,
                preview: format!("{sub} (пустой раздел программы)"),
            });
        }
    }
}

#[cfg(target_os = "windows")]
fn scan_firewall_rules(fixed: &HashSet<char>, out: &mut Vec<RegTarget>) {
    let path = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
    let Some(key) = open_key_ro("HKLM", path, false) else {
        return;
    };
    for (name, val) in key.enum_values().flatten() {
        if !matches!(val.vtype, RegType::REG_SZ | RegType::REG_EXPAND_SZ) {
            continue;
        }
        let Ok(rule_str) = key.get_value::<String, _>(&name) else {
            continue;
        };
        let Some(app_path) = extract_firewall_app_path(&rule_str) else {
            continue;
        };
        if let Some(missing) = is_missing_local_file(app_path, fixed) {
            out.push(RegTarget::DeleteValue {
                hive: "HKLM",
                key_path: path.to_string(),
                wow32: false,
                est_bytes: (name.len() + val.bytes.len()) as u64,
                value_name: name,
                preview: missing,
            });
        }
    }
}

#[cfg(target_os = "windows")]
fn scan_com_clsid_root(
    hive: &'static str,
    root_path: &str,
    wow32: bool,
    fixed: &HashSet<char>,
    seen: &mut HashSet<String>,
    out: &mut Vec<RegTarget>,
) {
    let Some(root) = open_key_ro(hive, root_path, wow32) else {
        return;
    };
    for clsid in root.enum_keys().flatten() {
        if !clsid.starts_with('{') {
            continue;
        }
        for server in ["InprocServer32", "LocalServer32"] {
            let srv_path = format!("{root_path}\\{clsid}\\{server}");
            let Some(srv_key) = open_key_ro(hive, &srv_path, wow32) else {
                continue;
            };
            let Ok(val) = srv_key.get_value::<String, _>("") else {
                continue;
            };
            if let Some(missing) = is_missing_local_file_for_view(&val, wow32, fixed) {
                let target = RegTarget::DeleteKey {
                    hive,
                    parent_path: root_path.to_string(),
                    subkey_name: clsid.clone(),
                    wow32,
                    est_bytes: (clsid.len() + val.len() + 64) as u64,
                    preview: missing,
                };
                if seen.insert(target.unique_key()) {
                    out.push(target);
                }
                break;
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn scan_progid_root(
    hive: &'static str,
    prefix_path: &str,
    fixed: &HashSet<char>,
    seen: &mut HashSet<String>,
    out: &mut Vec<RegTarget>,
) {
    let root_opt = if prefix_path.is_empty() {
        hive_from_name(hive).map(RegKey::predef)
    } else {
        open_key_ro(hive, prefix_path, false)
    };
    let Some(root) = root_opt else {
        return;
    };

    for prog_id in root.enum_keys().flatten() {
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

        let prog_full = if prefix_path.is_empty() {
            prog_id.clone()
        } else {
            format!("{prefix_path}\\{prog_id}")
        };

        // 1. Check primary shell\open\command
        let open_cmd_path = format!("{prog_full}\\shell\\open\\command");
        let mut whole_prog_flagged = false;
        if let Some(cmd_key) = open_key_ro(hive, &open_cmd_path, false) {
            if cmd_key.get_value::<String, _>("DelegateExecute").is_err() {
                if let Ok(cmd_val) = cmd_key.get_value::<String, _>("") {
                    if let Some(missing) = is_missing_local_file(&cmd_val, fixed) {
                        let target = RegTarget::DeleteKey {
                            hive,
                            parent_path: prefix_path.to_string(),
                            subkey_name: prog_id.clone(),
                            wow32: false,
                            est_bytes: (open_cmd_path.len() + cmd_val.len() + 48) as u64,
                            preview: missing,
                        };
                        if seen.insert(target.unique_key()) {
                            out.push(target);
                        }
                        whole_prog_flagged = true;
                    }
                }
            }
        }
        if whole_prog_flagged {
            continue;
        }

        // 2. Check secondary verbs (edit, play, print) — delete only the broken verb subkey
        let shell_parent = format!("{prog_full}\\shell");
        for verb in ["edit", "play", "print"] {
            let v_cmd_path = format!("{shell_parent}\\{verb}\\command");
            let Some(cmd_key) = open_key_ro(hive, &v_cmd_path, false) else {
                continue;
            };
            if cmd_key.get_value::<String, _>("DelegateExecute").is_ok() {
                continue;
            }
            if let Ok(cmd_val) = cmd_key.get_value::<String, _>("") {
                if let Some(missing) = is_missing_local_file(&cmd_val, fixed) {
                    let target = RegTarget::DeleteKey {
                        hive,
                        parent_path: shell_parent.clone(),
                        subkey_name: verb.to_string(),
                        wow32: false,
                        est_bytes: (v_cmd_path.len() + cmd_val.len() + 40) as u64,
                        preview: missing,
                    };
                    if seen.insert(target.unique_key()) {
                        out.push(target);
                    }
                }
            }
        }

        // 3. Check broken DefaultIcon (only delete DefaultIcon subkey, preserving the ProgId)
        let icon_path = format!("{prog_full}\\DefaultIcon");
        if let Some(icon_key) = open_key_ro(hive, &icon_path, false) {
            if let Ok(icon_val) = icon_key.get_value::<String, _>("") {
                if let Some(missing) = is_missing_local_file(&icon_val, fixed) {
                    let target = RegTarget::DeleteKey {
                        hive,
                        parent_path: prog_full.clone(),
                        subkey_name: "DefaultIcon".to_string(),
                        wow32: false,
                        est_bytes: (icon_path.len() + icon_val.len() + 32) as u64,
                        preview: missing,
                    };
                    if seen.insert(target.unique_key()) {
                        out.push(target);
                    }
                }
            }
        }
    }
}

/// Identifies malformed or orphaned indirect MUI strings inside `HKCR\Local Settings\MuiCache`.
/// Matches Windows' `\,@` syntax bug (e.g. `C:\WINDOWS\system32\,@tzres.dll,-462`) and
/// standard `@path,-id` / `path,-id` entries referencing missing non-system files on fixed drives.
pub fn extract_invalid_muicache_entry(
    value_name: &str,
    fixed_drives: &HashSet<char>,
) -> Option<String> {
    let trimmed = value_name.trim();
    if trimmed.is_empty() {
        return None;
    }

    let bytes = trimmed.as_bytes();
    let has_mounted_drive = bytes.len() >= 4
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
        && fixed_drives.contains(&(bytes[0] as char).to_ascii_uppercase());

    if trimmed.contains(r"\,@") {
        return if has_mounted_drive {
            Some(trimmed.to_string())
        } else {
            None
        };
    }

    // Skip `,@` entries without backslash (e.g. `C:\WINDOWS\system32,@elscore.dll,-2`),
    // matching Reg Organizer and avoiding false positives on protected OS DLLs.
    if trimmed.contains(",@") {
        return None;
    }

    if is_missing_local_file(trimmed, fixed_drives).is_some() {
        return Some(trimmed.to_string());
    }

    None
}

#[cfg(target_os = "windows")]
fn scan_local_settings_muicache_dir(
    key_path: &str,
    depth: usize,
    fixed: &HashSet<char>,
    seen: &mut HashSet<String>,
    out: &mut Vec<RegTarget>,
) {
    if depth > 3 {
        return;
    }
    let Some(key) = open_key_ro("HKCR", key_path, false) else {
        return;
    };
    for (name, val) in key.enum_values().flatten() {
        if let Some(preview) = extract_invalid_muicache_entry(&name, fixed) {
            let est_bytes = if val.bytes.is_empty() {
                name.len() as u64
            } else {
                val.bytes.len() as u64
            };
            let target = RegTarget::DeleteValue {
                hive: "HKCR",
                key_path: key_path.to_string(),
                wow32: false,
                value_name: name,
                est_bytes,
                preview,
            };
            if seen.insert(target.unique_key()) {
                out.push(target);
            }
        }
    }
    for sub in key.enum_keys().flatten() {
        let child = format!("{key_path}\\{sub}");
        scan_local_settings_muicache_dir(&child, depth + 1, fixed, seen, out);
    }
}

#[cfg(target_os = "windows")]
fn scan_applications_root(
    hive: &'static str,
    parent: &str,
    fixed: &HashSet<char>,
    seen: &mut HashSet<String>,
    out: &mut Vec<RegTarget>,
) {
    let Some(root) = open_key_ro(hive, parent, false) else {
        return;
    };
    for app_exe in root.enum_keys().flatten() {
        let cmd_path = format!("{parent}\\{app_exe}\\shell\\open\\command");
        let Some(cmd_key) = open_key_ro(hive, &cmd_path, false) else {
            continue;
        };
        if cmd_key.get_value::<String, _>("DelegateExecute").is_ok() {
            continue;
        }
        let Ok(cmd_val) = cmd_key.get_value::<String, _>("") else {
            continue;
        };
        if let Some(missing) = is_missing_local_file(&cmd_val, fixed) {
            let target = RegTarget::DeleteKey {
                hive,
                parent_path: parent.to_string(),
                subkey_name: app_exe,
                wow32: false,
                est_bytes: (cmd_path.len() + cmd_val.len() + 48) as u64,
                preview: missing,
            };
            if seen.insert(target.unique_key()) {
                out.push(target);
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn scan_document_types(fixed: &HashSet<char>, out: &mut Vec<RegTarget>) {
    let mut seen = HashSet::new();
    scan_progid_root("HKCU", r"Software\Classes", fixed, &mut seen, out);
    scan_progid_root("HKLM", r"SOFTWARE\Classes", fixed, &mut seen, out);
    scan_applications_root("HKCU", r"Software\Classes\Applications", fixed, &mut seen, out);
    scan_applications_root("HKLM", r"SOFTWARE\Classes\Applications", fixed, &mut seen, out);
    scan_local_settings_muicache_dir(r"Local Settings\MuiCache", 0, fixed, &mut seen, out);
}

#[cfg(target_os = "windows")]
fn scan_explorer_app_mru(out: &mut Vec<RegTarget>) {
    let mut seen = HashSet::new();
    let mru_keys = [
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU",
        r"Software\Microsoft\Windows\CurrentVersion\Applets\Paint\Recent File List",
        r"Software\Microsoft\Windows\CurrentVersion\Applets\Wordpad\Recent File List",
        r"Software\WinRAR\ArcHistory",
        r"Software\WinRAR\DialogEditHistory",
    ];
    for key_path in mru_keys {
        let Some(key) = open_key_ro("HKCU", key_path, false) else {
            continue;
        };
        for (val_name, raw) in key.enum_values().flatten() {
            if val_name.is_empty()
                || val_name.eq_ignore_ascii_case("MRUList")
                || val_name.eq_ignore_ascii_case("MRUListEx")
            {
                continue;
            }
            let target = RegTarget::DeleteValue {
                hive: "HKCU",
                key_path: key_path.to_string(),
                wow32: false,
                value_name: val_name.clone(),
                est_bytes: (val_name.len() + raw.bytes.len()) as u64,
                preview: val_name,
            };
            if seen.insert(target.unique_key()) {
                out.push(target);
            }
        }
    }

    let single_values: &[(&str, &str)] = &[
        (
            r"Software\Microsoft\Windows\CurrentVersion\Applets\Regedit",
            "LastKey",
        ),
        (
            r"Software\Microsoft\Direct3D\MostRecentApplication",
            "Name",
        ),
        (r"Software\7-Zip\FM", "FolderHistory"),
        (r"Software\7-Zip\FM", "CopyHistory"),
    ];
    for &(key_path, val_name) in single_values {
        let Some(key) = open_key_ro("HKCU", key_path, false) else {
            continue;
        };
        if let Ok(raw) = key.get_raw_value(val_name) {
            if raw.bytes.is_empty() {
                continue;
            }
            let target = RegTarget::DeleteValue {
                hive: "HKCU",
                key_path: key_path.to_string(),
                wow32: false,
                value_name: val_name.to_string(),
                est_bytes: (val_name.len() + raw.bytes.len()) as u64,
                preview: format!("{key_path}\\{val_name}"),
            };
            if seen.insert(target.unique_key()) {
                out.push(target);
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn expand_win_env_simple(raw: &str) -> String {
    let mut s = raw.trim().trim_matches('"').to_string();
    for (var, env) in [
        ("%SystemRoot%", "SystemRoot"),
        ("%WinDir%", "WINDIR"),
        ("%ProgramFiles(x86)%", "ProgramFiles(x86)"),
        ("%ProgramFiles%", "ProgramFiles"),
        ("%ProgramData%", "ProgramData"),
        ("%LOCALAPPDATA%", "LOCALAPPDATA"),
        ("%APPDATA%", "APPDATA"),
        ("%USERPROFILE%", "USERPROFILE"),
    ] {
        if let Some(val) = std::env::var_os(env) {
            let val_s = val.to_string_lossy();
            let low_s = s.to_ascii_lowercase();
            let low_v = var.to_ascii_lowercase();
            if let Some(pos) = low_s.find(&low_v) {
                s.replace_range(pos..pos + var.len(), &val_s);
            }
        }
    }
    s
}

#[cfg(target_os = "windows")]
fn is_guid_string(s: &str) -> bool {
    let t = s.trim();
    t.len() == 38
        && t.starts_with('{')
        && t.ends_with('}')
        && t.chars().all(|c| c.is_ascii_hexdigit() || c == '-' || c == '{' || c == '}')
}

#[cfg(target_os = "windows")]
fn scan_fonts_sounds_shellex(fixed: &HashSet<char>, out: &mut Vec<RegTarget>) {
    let mut seen = HashSet::new();
    let win_fonts = crate::tweaks::cleanup::windows_dir().join("Fonts");

    // 1. Missing Fonts in HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts
    let fonts_key_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts";
    if let Some(key) = open_key_ro("HKLM", fonts_key_path, false) {
        for (val_name, raw) in key.enum_values().flatten() {
            if val_name.is_empty() {
                continue;
            }
            let Ok(val_str) = key.get_value::<String, _>(&val_name) else {
                continue;
            };
            let trimmed = val_str.trim().trim_matches('"');
            let low = trimmed.to_ascii_lowercase();
            if !(low.ends_with(".ttf")
                || low.ends_with(".otf")
                || low.ends_with(".ttc")
                || low.ends_with(".fon"))
            {
                continue;
            }
            let missing = if trimmed.len() >= 3
                && trimmed.as_bytes()[1] == b':'
                && trimmed.as_bytes()[2] == b'\\'
            {
                let drive = (trimmed.as_bytes()[0] as char).to_ascii_uppercase();
                fixed.contains(&drive)
                    && !is_protected_system_path(&low)
                    && !Path::new(trimmed).exists()
            } else if !trimmed.contains('\\') && !trimmed.contains('/') {
                !win_fonts.join(trimmed).exists()
            } else {
                false
            };
            if missing {
                let target = RegTarget::DeleteValue {
                    hive: "HKLM",
                    key_path: fonts_key_path.to_string(),
                    wow32: false,
                    value_name: val_name.clone(),
                    est_bytes: (val_name.len() + raw.bytes.len()) as u64,
                    preview: format!("{val_name} -> {trimmed}"),
                };
                if seen.insert(target.unique_key()) {
                    out.push(target);
                }
            }
        }
    }

    // 2. Missing Sound Events (.wav) in HKCU\AppEvents\Schemes\Apps
    let apps_root = r"AppEvents\Schemes\Apps";
    if let Some(apps_key) = open_key_ro("HKCU", apps_root, false) {
        for app_name in apps_key.enum_keys().flatten() {
            let app_path = format!(r"{apps_root}\{app_name}");
            let Some(app_key) = open_key_ro("HKCU", &app_path, false) else {
                continue;
            };
            for evt_name in app_key.enum_keys().flatten() {
                for state in [".Current", ".Default"] {
                    let st_path = format!(r"{app_path}\{evt_name}\{state}");
                    let Some(st_key) = open_key_ro("HKCU", &st_path, false) else {
                        continue;
                    };
                    let Ok(val_str) = st_key.get_value::<String, _>("") else {
                        continue;
                    };
                    let expanded = expand_win_env_simple(&val_str);
                    let low = expanded.to_ascii_lowercase();
                    if !low.ends_with(".wav")
                        || expanded.len() < 4
                        || expanded.as_bytes()[1] != b':'
                        || expanded.as_bytes()[2] != b'\\'
                    {
                        continue;
                    }
                    let drive = (expanded.as_bytes()[0] as char).to_ascii_uppercase();
                    if fixed.contains(&drive)
                        && !is_protected_system_path(&low)
                        && !Path::new(&expanded).exists()
                    {
                        let target = RegTarget::DeleteValue {
                            hive: "HKCU",
                            key_path: st_path.clone(),
                            wow32: false,
                            value_name: String::new(),
                            est_bytes: expanded.len() as u64,
                            preview: format!("{app_name}\\{evt_name} -> {expanded}"),
                        };
                        if seen.insert(target.unique_key()) {
                            out.push(target);
                        }
                    }
                }
            }
        }
    }

    // 3. Broken ShellEx ContextMenuHandlers whose CLSID points to a missing non-system DLL/EXE
    let classes_roots = [
        ("HKCU", r"Software\Classes"),
        ("HKLM", r"SOFTWARE\Classes"),
    ];
    let shellex_suffixes = [
        r"*\shellex\ContextMenuHandlers",
        r"Directory\shellex\ContextMenuHandlers",
        r"Directory\Background\shellex\ContextMenuHandlers",
        r"Folder\shellex\ContextMenuHandlers",
    ];
    for &(hive, classes_base) in &classes_roots {
        for suffix in shellex_suffixes {
            let parent_path = format!(r"{classes_base}\{suffix}");
            let Some(parent_key) = open_key_ro(hive, &parent_path, false) else {
                continue;
            };
            for handler_name in parent_key.enum_keys().flatten() {
                let handler_path = format!(r"{parent_path}\{handler_name}");
                let Some(h_key) = open_key_ro(hive, &handler_path, false) else {
                    continue;
                };
                let Ok(clsid_raw) = h_key.get_value::<String, _>("") else {
                    continue;
                };
                let clsid = clsid_raw.trim();
                if !is_guid_string(clsid) {
                    continue;
                }
                let inproc_sub = format!(r"CLSID\{clsid}\InprocServer32");
                let Some(inproc_key) = open_key_ro("HKCR", &inproc_sub, false) else {
                    continue;
                };
                let Ok(dll_raw) = inproc_key.get_value::<String, _>("") else {
                    continue;
                };
                let Some(cand) = extract_candidate_local_path_for_view(&dll_raw, false, fixed) else {
                    continue;
                };
                let low = cand.to_ascii_lowercase();
                if !(low.ends_with(".dll") || low.ends_with(".exe") || low.ends_with(".ocx")) {
                    continue;
                }
                if !Path::new(&cand).exists() {
                    let target = RegTarget::DeleteKey {
                        hive,
                        parent_path: parent_path.clone(),
                        subkey_name: handler_name.clone(),
                        wow32: false,
                        est_bytes: (handler_name.len() + cand.len()) as u64,
                        preview: format!("{handler_name} ({clsid}) -> {cand}"),
                    };
                    if seen.insert(target.unique_key()) {
                        out.push(target);
                    }
                }
            }
        }
    }
}

pub fn scan_registry_kind(kind: RegistryScanKind) -> Vec<RegTarget> {
    let mut targets = Vec::new();
    #[cfg(target_os = "windows")]
    {
        let fixed = mounted_fixed_drive_set();
        if fixed.is_empty() {
            return targets;
        }
        match kind {
            RegistryScanKind::InvalidPathsUser => {
                scan_app_paths("HKCU", false, &fixed, &mut targets);
                scan_run_keys("HKCU", false, &fixed, &mut targets);
                scan_uninstall_entries("HKCU", false, &fixed, &mut targets);
            }
            RegistryScanKind::DeepPathsCache => {
                scan_value_name_paths(
                    "HKCU",
                    r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
                    false,
                    &fixed,
                    &mut targets,
                );
                scan_value_name_paths(
                    "HKCU",
                    r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store",
                    false,
                    &fixed,
                    &mut targets,
                );
                scan_value_name_paths(
                    "HKCU",
                    r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
                    false,
                    &fixed,
                    &mut targets,
                );
            }
            RegistryScanKind::InvalidObjects => {
                scan_value_name_paths(
                    "HKCU",
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched",
                    false,
                    &fixed,
                    &mut targets,
                );
                scan_value_name_paths(
                    "HKCU",
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\ShowJumpView",
                    false,
                    &fixed,
                    &mut targets,
                );
                scan_value_name_paths(
                    "HKLM",
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs",
                    false,
                    &fixed,
                    &mut targets,
                );
                scan_empty_open_with_list(&mut targets);
                scan_comdlg_open_save_mru(&fixed, &mut targets);
                scan_empty_software_keys("HKCU", false, &mut targets);
                scan_empty_software_keys("HKLM", false, &mut targets);
                scan_empty_software_keys("HKLM", true, &mut targets);
            }
            RegistryScanKind::InvalidPathsAllUsers => {
                scan_app_paths("HKLM", false, &fixed, &mut targets);
                scan_run_keys("HKLM", false, &fixed, &mut targets);
                scan_run_keys("HKLM", true, &fixed, &mut targets);
                scan_uninstall_entries("HKLM", false, &fixed, &mut targets);
                scan_uninstall_entries("HKLM", true, &fixed, &mut targets);
            }
            RegistryScanKind::FirewallRules => {
                scan_firewall_rules(&fixed, &mut targets);
            }
            RegistryScanKind::InvalidComActiveX => {
                let mut seen = HashSet::new();
                scan_com_clsid_root(
                    "HKCU",
                    r"Software\Classes\CLSID",
                    false,
                    &fixed,
                    &mut seen,
                    &mut targets,
                );
                scan_com_clsid_root(
                    "HKLM",
                    r"SOFTWARE\Classes\CLSID",
                    false,
                    &fixed,
                    &mut seen,
                    &mut targets,
                );
                scan_com_clsid_root(
                    "HKLM",
                    r"SOFTWARE\Classes\CLSID",
                    true,
                    &fixed,
                    &mut seen,
                    &mut targets,
                );
            }
            RegistryScanKind::InvalidDocTypes => {
                scan_document_types(&fixed, &mut targets);
            }
            RegistryScanKind::ExplorerAppMru => {
                scan_explorer_app_mru(&mut targets);
            }
            RegistryScanKind::FontsSoundsShellEx => {
                scan_fonts_sounds_shellex(&fixed, &mut targets);
            }
        }
        targets.retain(can_delete_reg_target);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = kind;
    }
    targets
}

pub fn kind_for_tweak_id(id: &str) -> Option<RegistryScanKind> {
    match id {
        "reg_invalid_paths_user" => Some(RegistryScanKind::InvalidPathsUser),
        "reg_deep_paths_cache" => Some(RegistryScanKind::DeepPathsCache),
        "reg_invalid_objects" => Some(RegistryScanKind::InvalidObjects),
        "reg_invalid_paths_all_users" => Some(RegistryScanKind::InvalidPathsAllUsers),
        "reg_firewall_rules" => Some(RegistryScanKind::FirewallRules),
        "reg_invalid_com_activex" => Some(RegistryScanKind::InvalidComActiveX),
        "reg_invalid_doc_types" => Some(RegistryScanKind::InvalidDocTypes),
        "reg_explorer_app_mru" => Some(RegistryScanKind::ExplorerAppMru),
        "reg_fonts_sounds_shellex" => Some(RegistryScanKind::FontsSoundsShellEx),
        _ => None,
    }
}

/// Captures ONE combined backup for all non-excluded registry entries in a batch BEFORE deletion.
pub fn backup_registry_batch_filtered(
    ids: &[&'static str],
    excluded: &HashSet<String>,
) -> Result<Option<BackupSummary>, String> {
    let mut all_targets = Vec::new();
    for &id in ids {
        if let Some(kind) = kind_for_tweak_id(id) {
            for t in scan_registry_kind(kind) {
                if !excluded.contains(&t.unique_key()) {
                    all_targets.push(t);
                }
            }
        }
    }
    if all_targets.is_empty() {
        return Ok(None);
    }
    let entries = capture_backup_entries(&all_targets);
    if entries.is_empty() {
        return Err(
            "Не удалось прочитать выбранные записи для резервной копии — удаление отменено."
                .to_string(),
        );
    }
    let op_id = ids.join(",");
    let op_label = if ids.len() == 1 {
        format!("Очистка реестра ({})", ids[0])
    } else {
        format!("Очистка реестра ({} разд.)", ids.len())
    };
    save_last_backup_for_operation(entries, op_id, op_label).map(Some)
}

pub fn apply_registry_tweak_filtered(
    id: &'static str,
    name: &'static str,
    excluded: &HashSet<String>,
) -> Result<ApplyReport, String> {
    let Some(kind) = kind_for_tweak_id(id) else {
        return Err(format!("{name}: неизвестный раздел реестра"));
    };
    let targets: Vec<RegTarget> = scan_registry_kind(kind)
        .into_iter()
        .filter(|t| !excluded.contains(&t.unique_key()))
        .collect();
    if targets.is_empty() {
        return Ok(ApplyReport {
            tweak_id: id,
            tweak_name: name,
            message: "неверных записей не найдено".to_string(),
            freed_bytes: 0,
            skipped_files: 0,
            success: true,
        });
    }
    let (deleted, freed_bytes, skipped_files) = execute_targets(&targets);
    let mut msg = format!("удалено записей: {deleted} ({})", format_bytes(freed_bytes));
    if skipped_files > 0 {
        msg.push_str(&format!(" (пропущено защищённых: {skipped_files})"));
    }
    Ok(ApplyReport {
        tweak_id: id,
        tweak_name: name,
        message: msg,
        freed_bytes,
        skipped_files,
        success: true,
    })
}

struct RegistryCleanupTweak {
    id: &'static str,
    name: &'static str,
    name_en: &'static str,
    risk: RiskLevel,
    recommended_preset: CleanupPreset,
    description: &'static str,
    description_en: &'static str,
    warning: &'static str,
    warning_en: &'static str,
    kind: RegistryScanKind,
}

impl Tweak for RegistryCleanupTweak {
    fn meta(&self) -> TweakMetadata {
        TweakMetadata {
            id: self.id,
            name: self.name,
            name_en: self.name_en,
            category: TweakCategory::Cleanup,
            section: CleanupSection::Registry,
            risk: self.risk,
            description: self.description,
            description_en: self.description_en,
            warning: Some(self.warning),
            warning_en: Some(self.warning_en),
            requires: &[],
            conflicts_with: &[],
            folder_path: None,
            safe_for_select_all: false,
            recommended_preset: self.recommended_preset,
            hide_when_unavailable: false,
            reversible: true,
        }
    }

    fn check_status(&self) -> TweakStatus {
        let targets = scan_registry_kind(self.kind);
        let count = targets.len();
        let bytes: u64 = targets.iter().map(RegTarget::est_bytes).sum();
        let samples: Vec<String> = targets
            .iter()
            .take(MAX_SAMPLES)
            .map(|t| t.preview().to_string())
            .collect();
        TweakStatus::RegistryCleanable {
            bytes,
            count,
            samples,
        }
    }

    fn apply(&self) -> Result<ApplyReport, String> {
        // Direct apply path must also persist a backup BEFORE deleting any registry entries.
        let _ = backup_registry_batch_filtered(&[self.id], &HashSet::new())?;
        apply_registry_tweak_filtered(self.id, self.name, &HashSet::new())
    }

    fn revert(&self) -> Result<ApplyReport, String> {
        let report = restore_last_backup()?;
        let msg = report.format_summary(Language::Ru);
        if !report.is_complete_success() {
            return Err(msg);
        }
        Ok(ApplyReport {
            tweak_id: self.id,
            tweak_name: self.name,
            message: msg,
            freed_bytes: 0,
            skipped_files: 0,
            success: true,
        })
    }
}

pub fn registry_cleanup_tweaks() -> Vec<Arc<dyn Tweak>> {
    vec![
        Arc::new(RegistryCleanupTweak {
            id: "reg_invalid_paths_user",
            name: "Неверные пути в реестре",
            name_en: "Invalid Registry Paths (User)",
            risk: RiskLevel::Caution,
            recommended_preset: CleanupPreset::Standard,
            description: "Ищет в профиле пользователя (HKCU) устаревшие пути App Paths, битые записи автозапуска (Run/RunOnce) и хвосты удалённых программ (Uninstall), указывающие на несуществующие .exe на локальных дисках.",
            description_en: "Scans HKCU App Paths, broken Run/RunOnce startup items, and orphaned Uninstall entries pointing to missing local executables.",
            warning: "Удаляет только устаревшие ссылки (работу Windows не ускоряет). Перед удалением автоматически сохраняется встроенный бэкап с откатом в один клик.",
            warning_en: "Removes outdated references only (does not speed up Windows). Automatically backed up beforehand for one-click rollback.",
            kind: RegistryScanKind::InvalidPathsUser,
        }),
        Arc::new(RegistryCleanupTweak {
            id: "reg_deep_paths_cache",
            name: "Глубокий поиск неверных путей (MUICache / AppCompat)",
            name_en: "Deep Invalid Paths (MUICache / AppCompat)",
            risk: RiskLevel::Caution,
            recommended_preset: CleanupPreset::Standard,
            description: "Очищает историю ранее запускавшихся и уже удалённых программ в системных ветках MuiCache и AppCompatFlags.",
            description_en: "Removes historical entries of deleted executables from MuiCache and AppCompatFlags.",
            warning: "Удаляются только следы отсутствующих .exe (работу Windows не ускоряет). Перед очисткой создаётся бэкап.",
            warning_en: "Removes only traces of missing executables (does not speed up Windows). Automatically backed up first.",
            kind: RegistryScanKind::DeepPathsCache,
        }),
        Arc::new(RegistryCleanupTweak {
            id: "reg_invalid_objects",
            name: "Неверные объекты реестра (MRU / OpenWith / Software)",
            name_en: "Invalid Registry Objects (MRU / OpenWith / Software)",
            risk: RiskLevel::Caution,
            recommended_preset: CleanupPreset::Aggressive,
            description: "Ищет ссылки на удалённые файлы и программы в FeatureUsage, SharedDLLs, истории диалогов OpenSavePidlMRU, пустые ветки OpenWithList и полностью пустые разделы удалённых программ в Software.",
            description_en: "Finds missing references in FeatureUsage, SharedDLLs, OpenSavePidlMRU dialog history, empty OpenWithList keys, and completely empty leftover keys in Software.",
            warning: "Системные пути, драйверы, антивирусы и античиты защищены белым списком; перед очисткой автоматически сохраняется бэкап.",
            warning_en: "System paths, drivers, antiviruses, and anti-cheats are protected by an allowlist; an automatic backup is saved before cleaning.",
            kind: RegistryScanKind::InvalidObjects,
        }),
        Arc::new(RegistryCleanupTweak {
            id: "reg_invalid_paths_all_users",
            name: "Неверные пути в реестре (все пользователи)",
            name_en: "Invalid Registry Paths (All Users)",
            risk: RiskLevel::Caution,
            recommended_preset: CleanupPreset::Aggressive,
            description: "Проверяет общую ветку HKLM: App Paths, битые записи автозапуска и хвосты удалённых программ (пропуская системные компоненты и MSI-пакеты).",
            description_en: "Scans HKLM App Paths, broken startup entries, and orphaned non-MSI Uninstall keys (skipping Windows system components).",
            warning: "Перед удалением сохраняется встроенный бэкап последнего состояния реестра.",
            warning_en: "Automatically saves a built-in backup of the previous registry state before cleaning.",
            kind: RegistryScanKind::InvalidPathsAllUsers,
        }),
        Arc::new(RegistryCleanupTweak {
            id: "reg_firewall_rules",
            name: "Устаревшие правила Брандмауэра Windows",
            name_en: "Orphaned Windows Firewall Rules",
            risk: RiskLevel::Caution,
            recommended_preset: CleanupPreset::Standard,
            description: "Ищет правила Брандмауэра (FirewallRules) для игр и программ, чьи .exe-файлы уже удалены с локальных дисков. Системные правила и WindowsApps не затрагиваются.",
            description_en: "Finds Windows Firewall rules referencing .exe files that no longer exist on local drives. System rules and WindowsApps are protected.",
            warning: "Убирает хвосты удалённых программ и игр (работу Windows не ускоряет); перед удалением сохраняется встроенный бэкап.",
            warning_en: "Removes leftover rules from uninstalled apps and games (does not speed up Windows); automatically backed up beforehand.",
            kind: RegistryScanKind::FirewallRules,
        }),
        Arc::new(RegistryCleanupTweak {
            id: "reg_invalid_com_activex",
            name: "Неверные пути в реестре (COM / ActiveX)",
            name_en: "Invalid Registry Paths (COM / ActiveX)",
            risk: RiskLevel::Danger,
            recommended_preset: CleanupPreset::Aggressive,
            description: "Ищет в HKCR\\CLSID записи InprocServer32 и LocalServer32 от сторонних программ, чьи .dll/.exe уже удалены с локального диска.",
            description_en: "Scans HKCR\\CLSID InprocServer32 and LocalServer32 entries of third-party apps whose .dll/.exe files no longer exist.",
            warning: "Высокий риск! Несмотря на защиту системных папок Windows и WindowsApps, затрагивает COM-регистрацию. Встроенный бэкап позволяет откатить изменения.",
            warning_en: "High risk! Although Windows and WindowsApps paths are protected, this modifies COM registrations. Built-in backup allows rollback.",
            kind: RegistryScanKind::InvalidComActiveX,
        }),
        Arc::new(RegistryCleanupTweak {
            id: "reg_invalid_doc_types",
            name: "Неверные пути в реестре (типы документов)",
            name_en: "Invalid Registry Paths (Document Types)",
            risk: RiskLevel::Danger,
            recommended_preset: CleanupPreset::Aggressive,
            description: "Ищет битые ассоциации файлов, команды (open/edit/play/print), DefaultIcon, Applications и некорректные записи в HKCR\\Local Settings\\MuiCache (включая \\,@tzres.dll).",
            description_en: "Scans broken file associations, commands (open/edit/play/print), DefaultIcon, Applications, and malformed HKCR\\Local Settings\\MuiCache entries (including \\,@tzres.dll).",
            warning: "Высокий риск! Изменяет ассоциации файлов в HKCU/HKLM\\Classes и записи кэша MuiCache. Удаление из MuiCache безопасно (сам файл tzres.dll не затрагивается), но Windows может заново создать эти записи при открытии «Дата и время». Перед удалением сохраняется встроенный бэкап.",
            warning_en: "High risk! Modifies HKCU/HKLM\\Classes file associations and MuiCache entries. Removing MuiCache entries is safe (tzres.dll itself is untouched), though Windows may regenerate them when Date & Time is opened. A built-in backup is saved before deletion.",
            kind: RegistryScanKind::InvalidDocTypes,
        }),
        Arc::new(RegistryCleanupTweak {
            id: "reg_explorer_app_mru",
            name: "История поиска и MRU (Проводник и приложения)",
            name_en: "Search & App MRU History (Explorer & Apps)",
            risk: RiskLevel::Caution,
            recommended_preset: CleanupPreset::Aggressive,
            description: "Очищает списки последних путей и истории команд Проводника и популярных утилит: RunMRU, TypedPaths, WordWheelQuery, LastVisitedPidlMRU, Paint/WordPad, WinRAR, Direct3D, RegEdit LastKey и 7-Zip (FolderHistory/CopyHistory без сброса панелей).",
            description_en: "Clears recent paths and command histories from Explorer and common tools: RunMRU, TypedPaths, WordWheelQuery, LastVisitedPidlMRU, Paint/WordPad, WinRAR, Direct3D, RegEdit LastKey, and 7-Zip (FolderHistory/CopyHistory only).",
            warning: "Очистит историю ввода путей и поиска в Проводнике и диалогах. Перед удалением сохраняется встроенный бэкап.",
            warning_en: "Clears typed paths and search history in Explorer and dialogs. Automatically backed up before deletion.",
            kind: RegistryScanKind::ExplorerAppMru,
        }),
        Arc::new(RegistryCleanupTweak {
            id: "reg_fonts_sounds_shellex",
            name: "Битые шрифты, звуки и контекстное меню (ShellEx)",
            name_en: "Missing Fonts, Sounds & ShellEx Handlers",
            risk: RiskLevel::Caution,
            recommended_preset: CleanupPreset::Aggressive,
            description: "Ищет в реестре удалённые шрифты (Fonts), отсутствующие звуковые файлы событий (.wav) и сломанные обработчики правого клика Проводника (shellex\\ContextMenuHandlers), ссылающиеся на отсутствующие сторонние DLL.",
            description_en: "Finds missing font entries, missing sound event .wav files, and broken Explorer context menu handlers (shellex\\ContextMenuHandlers) pointing to missing third-party DLLs.",
            warning: "Системные компоненты Windows защищены; проверяются только явные локальные пути. Перед удалением создаётся встроенный бэкап.",
            warning_en: "Windows system handlers are protected; only explicit local paths are checked. Automatically backed up beforehand.",
            kind: RegistryScanKind::FontsSoundsShellEx,
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_only_safe_non_system_local_paths() {
        let mut fixed = HashSet::new();
        fixed.insert('C');
        fixed.insert('D');

        assert_eq!(
            extract_candidate_local_path(r#""C:\Games\OldApp\app.exe" --flag"#, &fixed).as_deref(),
            Some(r"C:\Games\OldApp\app.exe")
        );
        assert_eq!(
            extract_candidate_local_path(r"D:\Tools\foo.exe,0", &fixed).as_deref(),
            Some(r"D:\Tools\foo.exe")
        );
        assert_eq!(
            extract_candidate_local_path(r"C:\Apps\demo.exe.FriendlyAppName", &fixed).as_deref(),
            Some(r"C:\Apps\demo.exe")
        );

        // Must ignore protected OS / Store paths
        assert_eq!(
            extract_candidate_local_path(r"C:\Windows\System32\notepad.exe", &fixed),
            None
        );
        assert_eq!(
            extract_candidate_local_path(
                r"C:\Program Files\WindowsApps\App\app.exe",
                &fixed
            ),
            None
        );
        // Must ignore unmounted removable drives & network shares & system wrappers
        assert_eq!(
            extract_candidate_local_path(r"E:\USB\tool.exe", &fixed),
            None
        );
        assert_eq!(
            extract_candidate_local_path(r"\\NAS\Share\app.exe", &fixed),
            None
        );
        assert_eq!(
            extract_candidate_local_path(r"rundll32.exe C:\Apps\x.dll,Entry", &fixed),
            None
        );
    }

    #[test]
    fn extracts_firewall_app_path_safely() {
        let rule = r"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Private|App=C:\Games\OldGame\game.exe|Name=OldGame|";
        assert_eq!(
            extract_firewall_app_path(rule),
            Some(r"C:\Games\OldGame\game.exe")
        );

        let no_app = r"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=5353|";
        assert_eq!(extract_firewall_app_path(no_app), None);

        let mut fixed = HashSet::new();
        fixed.insert('C');
        let sys_rule = r"v2.33|Action=Allow|App=C:\Windows\SystemApps\Microsoft.MicrosoftEdgeDevToolsClient\app.exe|";
        let app = extract_firewall_app_path(sys_rule).unwrap();
        assert_eq!(extract_candidate_local_path(app, &fixed), None);
    }

    #[test]
    fn registry_backup_serializes_round_trip() {
        let backup = RegistryBackup {
            timestamp: "24.12.2026 04:15".to_string(),
            entry_count: 1,
            operation_id: "reg_test".to_string(),
            operation_label: "Test".to_string(),
            entries: vec![BackupEntry::Value {
                hive: "HKCU".to_string(),
                key_path: r"Software\Test".to_string(),
                wow32: false,
                value: SavedRegValue {
                    name: "OldPath".to_string(),
                    vtype: 1,
                    bytes: vec![65, 0, 0, 0],
                },
            }],
        };
        let json = serde_json::to_string(&backup).expect("serialize");
        let parsed: RegistryBackup = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.entry_count, 1);
        assert_eq!(parsed.timestamp, "24.12.2026 04:15");
        assert_eq!(parsed.operation_id, "reg_test");
        assert_eq!(parsed.operation_label, "Test");
        assert_eq!(parsed.entries.len(), 1);

        // Legacy backups without operation_id/operation_label must still deserialize cleanly
        let legacy_json = r#"{"timestamp":"24.12.2026 04:15","entry_count":0,"entries":[]}"#;
        let legacy: RegistryBackup = serde_json::from_str(legacy_json).expect("legacy deser");
        assert_eq!(legacy.operation_id, "");
        assert_eq!(legacy.operation_label, "");
    }

    #[test]
    fn validates_pidl_and_protects_system_software_keys() {
        // Valid 1-item PIDL: cb=4, 2 bytes payload, cb=0 terminator
        assert!(is_valid_pidl(&[4, 0, 0x1F, 0x50, 0, 0]));
        // Empty / truncated / unterminated PIDLs rejected safely
        assert!(!is_valid_pidl(&[]));
        assert!(!is_valid_pidl(&[0, 0]));
        assert!(!is_valid_pidl(&[10, 0, 1, 2]));
        assert!(!is_valid_pidl(&[4, 0, 1, 2]));

        assert!(is_protected_software_key("Microsoft"));
        assert!(is_protected_software_key("NVIDIA Corporation"));
        assert!(is_protected_software_key("Riot Games"));
        assert!(is_protected_software_key("TrixWinTweaker"));
        assert!(is_protected_software_key(".DEFAULT"));
        assert!(!is_protected_software_key("ChangeTracker"));
        assert!(!is_protected_software_key("BoosterX"));
        assert!(!is_protected_software_key("Happ"));
    }

    #[test]
    fn maps_registry_section_labels() {
        let owl = RegTarget::DeleteKey {
            hive: "HKCU",
            parent_path: r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.mov"
                .to_string(),
            subkey_name: "OpenWithList".to_string(),
            wow32: false,
            est_bytes: 100,
            preview: ".mov".to_string(),
        };
        assert_eq!(owl.section_label(Language::Ru), "Ассоциации типов файлов");
        assert_eq!(owl.section_label(Language::En), "File type associations");

        let mru = RegTarget::DeleteValue {
            hive: "HKCU",
            key_path: r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU\*"
                .to_string(),
            wow32: false,
            value_name: "0".to_string(),
            est_bytes: 120,
            preview: "test.exe".to_string(),
        };
        assert_eq!(mru.section_label(Language::Ru), "Ранее открытые файлы");

        let soft = RegTarget::DeleteKey {
            hive: "HKLM",
            parent_path: "SOFTWARE".to_string(),
            subkey_name: "OldApp".to_string(),
            wow32: false,
            est_bytes: 80,
            preview: "OldApp".to_string(),
        };
        assert_eq!(soft.section_label(Language::Ru), "Записи программ");

        let app_open = RegTarget::DeleteKey {
            hive: "HKCR",
            parent_path: "Applications".to_string(),
            subkey_name: "old.exe".to_string(),
            wow32: false,
            est_bytes: 64,
            preview: "old.exe".to_string(),
        };
        assert_eq!(app_open.section_label(Language::Ru), "Открыть с помощью");
    }

    #[test]
    fn parses_malformed_muicache_entries_and_ignores_valid_ones() {
        let mut fixed = HashSet::new();
        fixed.insert('C');
        fixed.insert('D');

        assert_eq!(
            extract_invalid_muicache_entry(r"C:\WINDOWS\system32\,@tzres.dll,-462", &fixed)
                .as_deref(),
            Some(r"C:\WINDOWS\system32\,@tzres.dll,-462")
        );
        assert_eq!(
            extract_invalid_muicache_entry(r"C:\WINDOWS\system32,@elscore.dll,-2", &fixed),
            None
        );
        assert_eq!(
            extract_invalid_muicache_entry(r"@%SystemRoot%\System32\ci.dll,-100", &fixed),
            None
        );
        assert_eq!(
            extract_invalid_muicache_entry(
                r"@C:\NonExistentDir\missing_mui_test.dll,-10",
                &fixed
            )
            .as_deref(),
            Some(r"@C:\NonExistentDir\missing_mui_test.dll,-10")
        );
        assert_eq!(
            extract_invalid_muicache_entry(r"E:\USB\,@tzres.dll,-1", &fixed),
            None
        );

        let mui = RegTarget::DeleteValue {
            hive: "HKCR",
            key_path: r"Local Settings\MuiCache\1d0\B1A07F78".to_string(),
            wow32: false,
            value_name: r"C:\WINDOWS\system32\,@tzres.dll,-462".to_string(),
            est_bytes: 46,
            preview: r"C:\WINDOWS\system32\,@tzres.dll,-462".to_string(),
        };
        assert_eq!(mui.section_label(Language::Ru), "Кэш MUI");
        assert_eq!(mui.section_label(Language::En), "MUI Cache");
        assert_eq!(mui.location(), r"HKCR\Local Settings\MuiCache\1d0\B1A07F78");

        let app_lm = RegTarget::DeleteKey {
            hive: "HKLM",
            parent_path: r"SOFTWARE\Classes\Applications".to_string(),
            subkey_name: "old.exe".to_string(),
            wow32: false,
            est_bytes: 64,
            preview: r"C:\Old\old.exe".to_string(),
        };
        assert_eq!(app_lm.section_label(Language::Ru), "Открыть с помощью");

        let prog_cu = RegTarget::DeleteKey {
            hive: "HKCU",
            parent_path: r"Software\Classes".to_string(),
            subkey_name: "OldProg".to_string(),
            wow32: false,
            est_bytes: 64,
            preview: r"C:\Old\old.exe".to_string(),
        };
        assert_eq!(prog_cu.section_label(Language::Ru), "Типы документов");

        let icon_cu = RegTarget::DeleteKey {
            hive: "HKCU",
            parent_path: r"Software\Classes\overwolfstore".to_string(),
            subkey_name: "DefaultIcon".to_string(),
            wow32: false,
            est_bytes: 64,
            preview: r"C:\Old\icon.ico".to_string(),
        };
        assert_eq!(icon_cu.section_label(Language::Ru), "Иконки документов");
    }

    #[cfg(target_os = "windows")]
    fn count_live_muicache_comma_at(key_path: &str, depth: usize, fixed: &HashSet<char>) -> usize {
        if depth > 3 {
            return 0;
        }
        let Some(key) = open_key_ro("HKCR", key_path, false) else {
            return 0;
        };
        let mut total = 0usize;
        for (name, _) in key.enum_values().flatten() {
            let trimmed = name.trim();
            let bytes = trimmed.as_bytes();
            let mounted = bytes.len() >= 4
                && bytes[1] == b':'
                && (bytes[2] == b'\\' || bytes[2] == b'/')
                && fixed.contains(&(bytes[0] as char).to_ascii_uppercase());
            if mounted && trimmed.contains(r"\,@") {
                total += 1;
            }
        }
        for sub in key.enum_keys().flatten() {
            total += count_live_muicache_comma_at(&format!("{key_path}\\{sub}"), depth + 1, fixed);
        }
        total
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn scans_live_invalid_doc_types_without_duplicates() {
        let fixed = mounted_fixed_drive_set();
        let live_muicache_comma_at =
            count_live_muicache_comma_at(r"Local Settings\MuiCache", 0, &fixed);
        let found = scan_registry_kind(RegistryScanKind::InvalidDocTypes);

        let mut unique_keys = HashSet::new();
        let mut found_muicache_comma_at = 0usize;
        let mut by_section: std::collections::BTreeMap<&'static str, usize> =
            std::collections::BTreeMap::new();
        for item in &found {
            assert!(
                unique_keys.insert(item.unique_key()),
                "duplicate registry target detected: {}",
                item.unique_key()
            );
            *by_section.entry(item.section_label(Language::Ru)).or_insert(0) += 1;
            if let RegTarget::DeleteValue {
                key_path,
                value_name,
                ..
            } = item
            {
                if key_path.to_ascii_lowercase().contains("muicache")
                    && value_name.contains(r"\,@")
                {
                    found_muicache_comma_at += 1;
                }
            }
        }

        eprintln!(
            "InvalidDocTypes live scan: total={}, live_muicache_comma_at={}, found_muicache_comma_at={}, sections={:?}",
            found.len(),
            live_muicache_comma_at,
            found_muicache_comma_at,
            by_section
        );
        assert_eq!(found_muicache_comma_at, live_muicache_comma_at);
    }

    #[test]
    fn expands_wow32_env_vars_and_protects_common_system_paths() {
        let mut fixed = HashSet::new();
        fixed.insert('C');
        fixed.insert('D');

        assert_eq!(
            extract_candidate_local_path_for_view(
                r"%CommonProgramFiles%\System\Ole DB\msdaora.dll",
                true,
                &fixed
            ),
            None
        );
        assert!(is_protected_system_path(
            r"c:\program files\common files\system\ole db\msdaora.dll"
        ));
        assert!(is_protected_system_path(
            r"c:\program files (x86)\common files\system\ole db\msdaora.dll"
        ));

        #[cfg(target_os = "windows")]
        {
            if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
                assert_eq!(
                    expand_env_vars_for_view(r"%ProgramFiles%\Demo\app.exe", true),
                    format!(r"{pf86}\Demo\app.exe")
                );
            }
            if let Ok(cpf86) = std::env::var("CommonProgramFiles(x86)") {
                assert_eq!(
                    expand_env_vars_for_view(r"%CommonProgramFiles%\Demo\mod.dll", true),
                    format!(r"{cpf86}\Demo\mod.dll")
                );
            }
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn all_live_registry_targets_are_actually_deletable() {
        let kinds = [
            ("InvalidPathsUser", RegistryScanKind::InvalidPathsUser),
            ("DeepPathsCache", RegistryScanKind::DeepPathsCache),
            ("InvalidObjects", RegistryScanKind::InvalidObjects),
            (
                "InvalidPathsAllUsers",
                RegistryScanKind::InvalidPathsAllUsers,
            ),
            ("FirewallRules", RegistryScanKind::FirewallRules),
            ("InvalidComActiveX", RegistryScanKind::InvalidComActiveX),
            ("InvalidDocTypes", RegistryScanKind::InvalidDocTypes),
            ("ExplorerAppMru", RegistryScanKind::ExplorerAppMru),
            ("FontsSoundsShellEx", RegistryScanKind::FontsSoundsShellEx),
        ];

        for (label, kind) in kinds {
            let found = scan_registry_kind(kind);
            let mut seen = HashSet::new();
            for t in &found {
                assert!(
                    seen.insert(t.unique_key()),
                    "duplicate target in {label}: {}",
                    t.unique_key()
                );
                assert!(
                    can_delete_reg_target(t),
                    "non-deletable target leaked in {label}: {}",
                    t.location()
                );
            }
            eprintln!("Registry deletability check: {label} -> count={}", found.len());

            if kind == RegistryScanKind::InvalidComActiveX {
                let protected_clsid = "{e8cc4cbf-fdff-11d0-b865-00a0c9081c1d}";
                let protected_path = format!(r"SOFTWARE\Classes\CLSID\{protected_clsid}");
                if open_key_ro("HKLM", &protected_path, true).is_some() {
                    let probe = RegTarget::DeleteKey {
                        hive: "HKLM",
                        parent_path: r"SOFTWARE\Classes\CLSID".to_string(),
                        subkey_name: protected_clsid.to_string(),
                        wow32: true,
                        est_bytes: 128,
                        preview: protected_clsid.to_string(),
                    };
                    assert!(
                        !can_delete_reg_target(&probe),
                        "TrustedInstaller Ole DB CLSID must not pass can_delete_reg_target"
                    );
                    assert!(
                        !found.iter().any(|t| t
                            .location()
                            .to_ascii_lowercase()
                            .contains(protected_clsid)),
                        "TrustedInstaller Ole DB CLSID must not appear in InvalidComActiveX"
                    );
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn restore_backup_handles_values_subkeys_wow64_and_retains_on_partial_failure() {
        let root_subkey = format!(
            r"Software\TrixWinTweaker_UnitTest_{}",
            std::process::id()
        );
        struct RegCleanupGuard {
            path: String,
        }
        impl Drop for RegCleanupGuard {
            fn drop(&mut self) {
                let hkcu = RegKey::predef(HKEY_CURRENT_USER);
                let _ = hkcu.delete_subkey_all(&self.path);
            }
        }
        let _guard = RegCleanupGuard {
            path: root_subkey.clone(),
        };

        // Create synthetic nested tree with multiple value types
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (root_k, _) = hkcu
            .create_subkey_with_flags(&root_subkey, access_flags(KEY_READ | KEY_WRITE, false))
            .expect("create root");
        root_k.set_value("StrVal", &"Hello").expect("set sz");
        root_k.set_value("NumVal", &42u32).expect("set dword");
        let (child_k, _) = root_k
            .create_subkey_with_flags("Child", access_flags(KEY_READ | KEY_WRITE, false))
            .expect("create child");
        child_k
            .set_raw_value(
                "BinVal",
                &RegValue {
                    bytes: vec![1, 2, 3, 4].into(),
                    vtype: RegType::REG_BINARY,
                },
            )
            .expect("set binary");

        let single_val_key = format!(r"{root_subkey}\Single");
        let (single_k, _) = hkcu
            .create_subkey_with_flags(&single_val_key, access_flags(KEY_READ | KEY_WRITE, false))
            .expect("create single");
        single_k
            .set_value("Keep", &"Value123")
            .expect("set single val");

        // Snapshot before deletion
        let targets = vec![
            RegTarget::DeleteKey {
                hive: "HKCU",
                parent_path: r"Software".to_string(),
                subkey_name: format!("TrixWinTweaker_UnitTest_{}", std::process::id()),
                wow32: false,
                est_bytes: 0,
                preview: "tree".to_string(),
            },
            RegTarget::DeleteValue {
                hive: "HKCU",
                key_path: single_val_key.clone(),
                wow32: false,
                value_name: "Keep".to_string(),
                est_bytes: 0,
                preview: "val".to_string(),
            },
        ];
        let entries = capture_backup_entries(&targets);
        assert_eq!(entries.len(), 2);

        // Delete the synthetic key tree completely
        hkcu.delete_subkey_all(&root_subkey).expect("delete tree");
        assert!(hkcu.open_subkey(&root_subkey).is_err());

        // 1. Empty backup must return Err
        let empty = RegistryBackup {
            timestamp: "test".to_string(),
            entry_count: 0,
            operation_id: "empty".to_string(),
            operation_label: "empty".to_string(),
            entries: Vec::new(),
        };
        assert!(restore_backup_data(&empty).is_err());

        // 2. Partial failure must NOT clear the backup!
        let mut partial_entries = entries.clone();
        partial_entries.push(BackupEntry::Value {
            hive: "INVALID_HIVE".to_string(),
            key_path: r"Software\NoSuch".to_string(),
            wow32: false,
            value: SavedRegValue {
                name: "Bad".to_string(),
                vtype: 1,
                bytes: vec![0, 0],
            },
        });
        let partial_backup = RegistryBackup {
            timestamp: "test".to_string(),
            entry_count: partial_entries.len(),
            operation_id: "partial".to_string(),
            operation_label: "Partial Op".to_string(),
            entries: partial_entries,
        };
        let mut cleared_on_partial = false;
        let partial_rep = restore_backup_with_clear(&partial_backup, || {
            cleared_on_partial = true;
            Ok(())
        })
        .expect("partial report returned");
        assert!(!partial_rep.is_complete_success());
        assert!(partial_rep.backup_retained);
        assert!(!cleared_on_partial, "backup MUST be retained on partial error");
        assert_eq!(partial_rep.failed_items.len(), 1);
        assert_eq!(partial_rep.restored_entries, 2);

        // Delete again and test full successful restore clears backup
        hkcu.delete_subkey_all(&root_subkey).expect("delete tree again");
        let full_backup = RegistryBackup {
            timestamp: "test".to_string(),
            entry_count: entries.len(),
            operation_id: "full".to_string(),
            operation_label: "Full Op".to_string(),
            entries,
        };
        let mut cleared_on_full = false;
        let full_rep = restore_backup_with_clear(&full_backup, || {
            cleared_on_full = true;
            Ok(())
        })
        .expect("full report ok");
        assert!(full_rep.is_complete_success());
        assert!(!full_rep.backup_retained);
        assert!(cleared_on_full, "backup MUST clear only after 100% success");

        // Verify restored values, nested child key, and types
        let r_root = hkcu
            .open_subkey_with_flags(&root_subkey, access_flags(KEY_READ, false))
            .expect("root restored");
        assert_eq!(r_root.get_value::<String, _>("StrVal").unwrap(), "Hello");
        assert_eq!(r_root.get_value::<u32, _>("NumVal").unwrap(), 42u32);
        let r_child = r_root
            .open_subkey_with_flags("Child", access_flags(KEY_READ, false))
            .expect("child restored");
        let bin = r_child.get_raw_value("BinVal").expect("bin restored");
        assert_eq!(bin.vtype, RegType::REG_BINARY);
        assert_eq!(&*bin.bytes, &[1, 2, 3, 4]);
        let r_single = hkcu
            .open_subkey_with_flags(&single_val_key, access_flags(KEY_READ, false))
            .expect("single restored");
        assert_eq!(r_single.get_value::<String, _>("Keep").unwrap(), "Value123");

        // Verify WOW64 flag mapping is distinct on 64-bit Windows
        assert_ne!(access_flags(KEY_READ, true), access_flags(KEY_READ, false));
    }
}
