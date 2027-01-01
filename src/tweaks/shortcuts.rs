use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::i18n::Language;
use crate::tweaks::cleanup::{is_file_deletable, list_fixed_drives, program_data, roaming_app_data};
use crate::tweaks::{
    format_bytes, ApplyReport, CleanupPreset, CleanupSection, RiskLevel, Tweak, TweakCategory,
    TweakMetadata, TweakStatus,
};

pub const BROKEN_SHORTCUTS_ID: &str = "cleanup_broken_shortcuts";
const MAX_SAMPLES: usize = 4;

const LNK_HEADER_SIZE: usize = 76;
const LNK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

const HAS_LINK_TARGET_ID_LIST: u32 = 0x0000_0001;
const HAS_LINK_INFO: u32 = 0x0000_0002;
const HAS_NAME: u32 = 0x0000_0004;
const HAS_RELATIVE_PATH: u32 = 0x0000_0008;
const HAS_WORKING_DIR: u32 = 0x0000_0010;
const HAS_ARGUMENTS: u32 = 0x0000_0020;
const HAS_ICON_LOCATION: u32 = 0x0000_0040;
const IS_UNICODE: u32 = 0x0000_0080;

const EXP_ENV_SIG: u32 = 0xA000_0001;

#[derive(Debug, Clone)]
pub struct BrokenShortcut {
    pub lnk_path: PathBuf,
    pub target_path: String,
    pub bytes: u64,
}

impl BrokenShortcut {
    pub fn unique_key(&self) -> String {
        self.lnk_path.to_string_lossy().to_ascii_lowercase()
    }

    pub fn display_name(&self) -> String {
        let name = self
            .lnk_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.lnk_path.to_string_lossy().into_owned());
        format!("{name} → {}", self.target_path)
    }

    pub fn folder_label(&self, lang: Language) -> &'static str {
        let lower = self.lnk_path.to_string_lossy().to_ascii_lowercase();
        let (ru, en) = if lower.contains("\\recent\\") {
            ("Недавние (Recent)", "Recent")
        } else if lower.contains("\\sendto\\") {
            ("Отправить (SendTo)", "SendTo")
        } else if lower.contains("\\quick launch\\") {
            ("Быстрый запуск", "Quick Launch")
        } else if lower.contains("\\start menu\\") {
            ("Меню «Пуск»", "Start Menu")
        } else {
            ("Рабочий стол", "Desktop")
        };
        match lang {
            Language::Ru => ru,
            Language::En => en,
        }
    }

    pub fn location(&self) -> String {
        self.lnk_path.to_string_lossy().into_owned()
    }
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let slice = data.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let slice = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn decode_ansi_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if bytes.is_ascii() {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    #[cfg(target_os = "windows")]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn MultiByteToWideChar(
                code_page: u32,
                dw_flags: u32,
                lp_multi_byte_str: *const u8,
                cb_multi_byte: i32,
                lp_wide_char_str: *mut u16,
                cch_wide_char: i32,
            ) -> i32;
        }
        unsafe {
            let needed = MultiByteToWideChar(
                0, // CP_ACP (active Windows ANSI codepage, e.g. 1251 on Russian Windows)
                0,
                bytes.as_ptr(),
                bytes.len() as i32,
                std::ptr::null_mut(),
                0,
            );
            if needed > 0 {
                let mut wide = vec![0u16; needed as usize];
                let written = MultiByteToWideChar(
                    0,
                    0,
                    bytes.as_ptr(),
                    bytes.len() as i32,
                    wide.as_mut_ptr(),
                    needed,
                );
                if written > 0 {
                    return String::from_utf16_lossy(&wide[..written as usize]);
                }
            }
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn read_cstr_ansi(data: &[u8], off: usize) -> Option<String> {
    let rest = data.get(off..)?;
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    Some(decode_ansi_bytes(&rest[..end]))
}

fn read_cstr_utf16(data: &[u8], off: usize) -> Option<String> {
    let rest = data.get(off..)?;
    let mut units = Vec::new();
    let mut i = 0usize;
    while i + 1 < rest.len() {
        let u = u16::from_le_bytes([rest[i], rest[i + 1]]);
        if u == 0 {
            break;
        }
        units.push(u);
        i += 2;
    }
    Some(String::from_utf16_lossy(&units))
}

fn expand_env_vars(input: &str) -> String {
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

fn join_base_and_suffix(base: String, suffix: String) -> String {
    if suffix.is_empty() {
        return base;
    }
    if base.is_empty() {
        return suffix;
    }
    if base.ends_with('\\') || suffix.starts_with('\\') {
        format!("{base}{suffix}")
    } else {
        format!("{base}\\{suffix}")
    }
}

/// Parses a Windows `.lnk` binary (MS-SHLLINK) and returns its local target path if present.
/// Returns `None` for network shortcuts, UWP/Shell CLSID shortcuts, or unreadable files.
pub fn parse_lnk_local_target(data: &[u8]) -> Option<String> {
    if data.len() < LNK_HEADER_SIZE {
        return None;
    }
    if read_u32_le(data, 0)? != LNK_HEADER_SIZE as u32 {
        return None;
    }
    if data.get(4..20)? != LNK_CLSID {
        return None;
    }

    let flags = read_u32_le(data, 0x14)?;
    let mut off = LNK_HEADER_SIZE;

    // 1. Skip LinkTargetIDList
    if (flags & HAS_LINK_TARGET_ID_LIST) != 0 {
        let id_list_size = read_u16_le(data, off)? as usize;
        off = off.checked_add(2 + id_list_size)?;
    }

    let mut local_target: Option<String> = None;

    // 2. Parse LinkInfo
    if (flags & HAS_LINK_INFO) != 0 {
        let li_start = off;
        let li_size = read_u32_le(data, li_start)? as usize;
        let li_hdr_size = read_u32_le(data, li_start + 4)? as usize;
        let li_flags = read_u32_le(data, li_start + 8)?;

        if li_size < 28 || li_start + li_size > data.len() {
            return None;
        }

        // Network-only shortcut (CommonNetworkRelativeLink without local path) -> skip safely
        if (li_flags & 0x01) == 0 && (li_flags & 0x02) != 0 {
            return None;
        }

        if (li_flags & 0x01) != 0 {
            let li_slice = &data[li_start..li_start + li_size];
            if li_hdr_size >= 0x24 {
                let base_u_off = read_u32_le(li_slice, 28)? as usize;
                let suffix_u_off = read_u32_le(li_slice, 32)? as usize;
                let base = if base_u_off > 0 {
                    read_cstr_utf16(li_slice, base_u_off).unwrap_or_default()
                } else {
                    String::new()
                };
                let suffix = if suffix_u_off > 0 {
                    read_cstr_utf16(li_slice, suffix_u_off).unwrap_or_default()
                } else {
                    String::new()
                };
                let combined = join_base_and_suffix(base, suffix);
                if !combined.is_empty() {
                    local_target = Some(combined);
                }
            }

            if local_target.is_none() {
                let base_off = read_u32_le(li_slice, 16)? as usize;
                let suffix_off = read_u32_le(li_slice, 24)? as usize;
                let base = if base_off > 0 {
                    read_cstr_ansi(li_slice, base_off).unwrap_or_default()
                } else {
                    String::new()
                };
                let suffix = if suffix_off > 0 {
                    read_cstr_ansi(li_slice, suffix_off).unwrap_or_default()
                } else {
                    String::new()
                };
                let combined = join_base_and_suffix(base, suffix);
                if !combined.is_empty() {
                    local_target = Some(combined);
                }
            }
        }

        off = li_start + li_size;
    }

    if local_target.is_some() {
        return local_target;
    }

    // 3. Skip StringData sections to reach ExtraData (EnvironmentVariableDataBlock)
    let is_unicode = (flags & IS_UNICODE) != 0;
    for flag in [
        HAS_NAME,
        HAS_RELATIVE_PATH,
        HAS_WORKING_DIR,
        HAS_ARGUMENTS,
        HAS_ICON_LOCATION,
    ] {
        if (flags & flag) != 0 {
            let count = read_u16_le(data, off)? as usize;
            let byte_len = if is_unicode { count * 2 } else { count };
            off = off.checked_add(2 + byte_len)?;
        }
    }

    // 4. Walk ExtraData blocks
    while off + 4 <= data.len() {
        let block_size = read_u32_le(data, off)? as usize;
        if block_size < 4 || off + block_size > data.len() {
            break;
        }
        if block_size >= 8 {
            let sig = read_u32_le(data, off + 4)?;
            if sig == EXP_ENV_SIG && block_size >= 788 {
                let target_u = read_cstr_utf16(data, off + 268).unwrap_or_default();
                let raw = if !target_u.is_empty() {
                    target_u
                } else {
                    read_cstr_ansi(data, off + 8).unwrap_or_default()
                };
                let expanded = expand_env_vars(raw.trim());
                if !expanded.is_empty() {
                    return Some(expanded);
                }
            }
        }
        off += block_size;
    }

    None
}

fn target_exists_with_wow64_fallback(target: &str) -> bool {
    if Path::new(target).exists() {
        return true;
    }
    let lower = target.to_ascii_lowercase();
    let pairs = [
        (r"\program files (x86)\", r"\Program Files\"),
        (r"\program files\", r"\Program Files (x86)\"),
        (r"\windows\system32\", r"\Windows\SysWOW64\"),
        (r"\windows\syswow64\", r"\Windows\System32\"),
    ];
    for (needle, replacement) in pairs {
        if let Some(pos) = lower.find(needle) {
            let mut alt = String::with_capacity(target.len() + 8);
            alt.push_str(&target[..pos]);
            alt.push_str(replacement);
            alt.push_str(&target[pos + needle.len()..]);
            if Path::new(&alt).exists() {
                return true;
            }
        }
    }
    false
}

fn is_valid_local_fixed_path(target: &str, fixed_drives: &HashSet<char>) -> bool {
    let t = target.trim();
    let bytes = t.as_bytes();
    if bytes.len() < 4 || bytes[1] != b':' || (bytes[2] != b'\\' && bytes[2] != b'/') {
        return false;
    }
    let lower = t.to_ascii_lowercase();
    if lower.contains("::{") || lower.starts_with(r"\\") {
        return false;
    }
    let drive = (bytes[0] as char).to_ascii_uppercase();
    fixed_drives.contains(&drive)
}

fn shortcut_scan_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(profile) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
        roots.push(profile.join("Desktop"));
    }
    if let Some(public_dir) = std::env::var_os("PUBLIC").map(PathBuf::from) {
        roots.push(public_dir.join("Desktop"));
    } else {
        roots.push(PathBuf::from(r"C:\Users\Public\Desktop"));
    }
    if let Some(roaming) = roaming_app_data() {
        roots.push(
            roaming
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs"),
        );
        roots.push(roaming.join("Microsoft").join("Windows").join("Recent"));
        roots.push(roaming.join("Microsoft").join("Windows").join("SendTo"));
        roots.push(
            roaming
                .join("Microsoft")
                .join("Internet Explorer")
                .join("Quick Launch"),
        );
    }
    roots.push(
        program_data()
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs"),
    );
    roots
}

pub fn scan_broken_shortcuts() -> Vec<BrokenShortcut> {
    let fixed_drives: HashSet<char> = list_fixed_drives()
        .into_iter()
        .map(|d| d.letter.to_ascii_uppercase())
        .collect();
    if fixed_drives.is_empty() {
        return Vec::new();
    }
    scan_broken_shortcuts_in(&shortcut_scan_roots(), &fixed_drives)
}

pub fn scan_broken_shortcuts_in(
    roots: &[PathBuf],
    fixed_drives: &HashSet<char>,
) -> Vec<BrokenShortcut> {
    let mut results = Vec::new();
    let mut seen = HashSet::new();

    for root in roots {
        if !root.exists() {
            continue;
        }
        let mut stack = vec![root.clone()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    stack.push(path);
                } else if ft.is_file() {
                    let is_lnk = path
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case("lnk"))
                        .unwrap_or(false);
                    if !is_lnk {
                        continue;
                    }
                    if !is_file_deletable(&path) {
                        continue;
                    }
                    let key = path.to_string_lossy().to_ascii_lowercase();
                    if !seen.insert(key) {
                        continue;
                    }
                    let Ok(data) = fs::read(&path) else {
                        continue;
                    };
                    let Some(target) = parse_lnk_local_target(&data) else {
                        continue;
                    };
                    let target_clean = target.trim().replace('/', "\\");
                    if !is_valid_local_fixed_path(&target_clean, fixed_drives) {
                        continue;
                    }
                    if target_exists_with_wow64_fallback(&target_clean) {
                        continue;
                    }
                    let bytes = entry.metadata().map(|m| m.len()).unwrap_or(data.len() as u64);
                    results.push(BrokenShortcut {
                        lnk_path: path,
                        target_path: target_clean,
                        bytes,
                    });
                }
            }
        }
    }

    results.sort_by(|a, b| a.lnk_path.cmp(&b.lnk_path));
    results
}

pub fn apply_broken_shortcuts_filtered(excluded: &HashSet<String>) -> Result<ApplyReport, String> {
    let targets: Vec<BrokenShortcut> = scan_broken_shortcuts()
        .into_iter()
        .filter(|s| !excluded.contains(&s.unique_key()))
        .collect();

    if targets.is_empty() {
        return Ok(ApplyReport {
            tweak_id: BROKEN_SHORTCUTS_ID,
            tweak_name: "Неверные ярлыки",
            message: "неверных ярлыков не найдено".to_string(),
            freed_bytes: 0,
            skipped_files: 0,
            success: true,
        });
    }

    let mut deleted = 0usize;
    let mut freed_bytes = 0u64;
    let mut skipped_files = 0usize;

    for item in targets {
        match fs::remove_file(&item.lnk_path) {
            Ok(()) => {
                deleted += 1;
                freed_bytes = freed_bytes.saturating_add(item.bytes);
            }
            Err(_) => {
                skipped_files += 1;
            }
        }
    }

    let mut msg = format!(
        "удалено ярлыков: {deleted} ({})",
        format_bytes(freed_bytes)
    );
    if skipped_files > 0 {
        msg.push_str(&format!(" (пропущено: {skipped_files})"));
    }

    Ok(ApplyReport {
        tweak_id: BROKEN_SHORTCUTS_ID,
        tweak_name: "Неверные ярлыки",
        message: msg,
        freed_bytes,
        skipped_files,
        success: true,
    })
}

struct BrokenShortcutsTweak;

impl Tweak for BrokenShortcutsTweak {
    fn meta(&self) -> TweakMetadata {
        TweakMetadata {
            id: BROKEN_SHORTCUTS_ID,
            name: "Неверные ярлыки",
            name_en: "Broken Shortcuts",
            category: TweakCategory::Cleanup,
            section: CleanupSection::System,
            risk: RiskLevel::Caution,
            description: "Ищет на Рабочем столе, в меню «Пуск», «Недавних» (Recent), SendTo и Quick Launch ярлыки (.lnk), которые ведут на уже удалённые файлы или папки на локальных дисках. Сетевые пути и отключённые флешки не трогает.",
            description_en: "Finds .lnk shortcuts on the Desktop, Start Menu, Recent, SendTo, and Quick Launch pointing to missing local files or folders. Network shares and unplugged removable drives are skipped.",
            warning: Some("Нажмите иконку списка справа, чтобы просмотреть все найденные ярлыки и снять галочку с тех, которые хотите оставить."),
            warning_en: Some("Click the list icon on the right to review every detected shortcut and uncheck any you want to keep."),
            requires: &[],
            conflicts_with: &[],
            folder_path: None,
            safe_for_select_all: false,
            recommended_preset: CleanupPreset::Standard,
            hide_when_unavailable: false,
            reversible: false,
        }
    }

    fn check_status(&self) -> TweakStatus {
        let items = scan_broken_shortcuts();
        let count = items.len();
        let bytes: u64 = items.iter().map(|i| i.bytes).sum();
        let samples: Vec<String> = items
            .iter()
            .take(MAX_SAMPLES)
            .map(BrokenShortcut::display_name)
            .collect();
        TweakStatus::ShortcutsCleanable {
            bytes,
            count,
            samples,
        }
    }

    fn apply(&self) -> Result<ApplyReport, String> {
        apply_broken_shortcuts_filtered(&HashSet::new())
    }

    fn revert(&self) -> Result<ApplyReport, String> {
        Err("Удалённые ярлыки нельзя восстановить автоматически.".to_string())
    }

    fn apply_with_exclusions(&self, excluded: &HashSet<String>) -> Result<ApplyReport, String> {
        apply_broken_shortcuts_filtered(excluded)
    }
}

pub fn shortcut_tweaks() -> Vec<Arc<dyn Tweak>> {
    vec![Arc::new(BrokenShortcutsTweak)]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_lnk(local_base_path: &str) -> Vec<u8> {
        let mut buf = vec![0u8; LNK_HEADER_SIZE];
        buf[0..4].copy_from_slice(&(LNK_HEADER_SIZE as u32).to_le_bytes());
        buf[4..20].copy_from_slice(&LNK_CLSID);
        buf[0x14..0x18].copy_from_slice(&HAS_LINK_INFO.to_le_bytes());

        let mut path_bytes = local_base_path.as_bytes().to_vec();
        path_bytes.push(0);

        let li_hdr_size: u32 = 28;
        let local_base_off: u32 = li_hdr_size;
        let common_suffix_off: u32 = local_base_off + path_bytes.len() as u32;
        let li_size: u32 = common_suffix_off + 1;

        buf.extend_from_slice(&li_size.to_le_bytes());
        buf.extend_from_slice(&li_hdr_size.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes()); // VolumeIDAndLocalBasePath
        buf.extend_from_slice(&0u32.to_le_bytes()); // VolumeIDOffset
        buf.extend_from_slice(&local_base_off.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // CommonNetworkRelativeLinkOffset
        buf.extend_from_slice(&common_suffix_off.to_le_bytes());
        buf.extend_from_slice(&path_bytes);
        buf.push(0); // empty CommonPathSuffix

        buf
    }

    #[test]
    fn parses_synthetic_lnk_local_path() {
        let lnk = build_minimal_lnk(r"C:\Games\MissingGame\play.exe");
        assert_eq!(
            parse_lnk_local_target(&lnk).as_deref(),
            Some(r"C:\Games\MissingGame\play.exe")
        );
    }

    #[test]
    fn skips_network_and_unmounted_drives() {
        let mut fixed = HashSet::new();
        fixed.insert('C');
        assert!(is_valid_local_fixed_path(r"C:\Games\foo.exe", &fixed));
        assert!(!is_valid_local_fixed_path(r"E:\USB\foo.exe", &fixed));
        assert!(!is_valid_local_fixed_path(r"\\Server\Share\foo.exe", &fixed));
        assert!(!is_valid_local_fixed_path(
            r"C:\::{20D04FE0-3AEA-1069-A2D8-08002B30309D}",
            &fixed
        ));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn all_live_broken_shortcuts_are_deletable() {
        let found = scan_broken_shortcuts();
        eprintln!("Broken shortcuts live check: count={}", found.len());
        for s in &found {
            assert!(
                is_file_deletable(&s.lnk_path),
                "non-deletable shortcut leaked: {}",
                s.lnk_path.display()
            );
        }
    }
}
