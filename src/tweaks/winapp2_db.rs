use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::storage::{
    cleanup_db_summaries, load_cleanup_dbs, save_cleanup_db_pack, CleanupDbKind, CleanupDbSummary,
    PersistStatus, StoredCleanupDb,
};
use crate::tweaks::cleanmgr_com;
use crate::tweaks::cleanup::{
    any_excluded_under_dirs, file_inspect_item, is_file_deletable, is_reparse_or_symlink,
    local_app_data, path_exclusion_key, program_data, program_files, program_files_x86,
    remove_file_clearing_readonly, roaming_app_data, system_drive, user_profile, windows_dir,
};
use crate::tweaks::winapp2::{wildcard_match_ci, FileKeyMode};
use crate::tweaks::{
    format_bytes, ApplyReport, CleanupPreset, CleanupSection, InspectItem, RiskLevel, Tweak,
    TweakCategory, TweakMetadata, TweakStatus,
};

pub const WINAPP2_URL: &str =
    "https://raw.githubusercontent.com/MoscaDotTo/Winapp2/master/Winapp2.ini";
pub const WINAPP3_EXTREME_URL: &str =
    "https://raw.githubusercontent.com/MoscaDotTo/Winapp2/master/Winapp3/Winapp3.ini";
pub const WINSYS2_URL: &str =
    "https://raw.githubusercontent.com/builtbybel/FluentCleaner/main/Winsys2.ini";

const MAX_INI_DOWNLOAD_BYTES: usize = 10 * 1024 * 1024;
const MAX_INSPECT_ITEMS: usize = 5_000;
const MAX_ENTRIES_PER_FILEKEY: usize = 50_000;

pub const CLEANUP_DEEP_EXPERIMENTAL_ID: &str = "cleanup_deep_experimental";
pub const CLEANUP_CUSTOM_INI_ID: &str = "cleanup_custom_ini_rules";

/// VolumeCaches handlers already handled natively by our built-in tweaks
/// so Winsys2.ini never double-counts them.
const BUILTIN_VOLUME_CACHE_KEYS: &[&str] = &[
    "recycle bin",
    "temporary files",
    "thumbnail cache",
    "internet cache files",
    "d3d shader cache",
    "delivery optimization files",
    "windows defender",
    "windows upgrade log files",
    "setup log files",
    "windows reset log files",
    "update cleanup",
    "device driver packages",
    "language pack",
    "previous installations",
    "temporary setup files",
    "upgrade discarded files",
    "windows esd installation files",
    "branchcache",
    "content indexer cleaner",
    "offline pages files",
    "user file versions",
    "windows error reporting files",
    "system error minidump files",
    "system error memory dump files",
    "active setup temp folders",
    "old chkdsk files",
    "diagnostic data viewer database files",
    "feedback hub archive log files",
    "retaildemo offline content",
    "temporary sync files",
    "downloaded program files",
    "downloadsfolder",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullFileKey {
    pub dir_template: String,
    pub masks: Vec<String>,
    pub mode: FileKeyMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullExcludeKey {
    pub kind: ExcludeKind,
    pub dir_template: String,
    pub masks: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExcludeKind {
    File,
    Path,
}

#[derive(Debug, Clone, Default)]
pub struct FullWinapp2Entry {
    pub name: String,
    pub section: String,
    pub lang_sec_ref: Option<u32>,
    pub detect_os: Option<String>,
    pub special_detect: Option<String>,
    pub detect_regs: Vec<String>,
    pub detect_files: Vec<String>,
    pub file_keys: Vec<FullFileKey>,
    pub exclude_keys: Vec<FullExcludeKey>,
    pub volume_caches: Vec<String>,
    pub warning: Option<String>,
}

/// Parses a complete `Winapp2.ini`, `Winapp3.ini`, `Winsys2.ini`, or custom `.ini` ruleset.
pub fn parse_full_winapp2_ini(input: &str) -> Vec<FullWinapp2Entry> {
    let cleaned = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut entries = Vec::new();
    let mut current: Option<FullWinapp2Entry> = None;

    for raw_line in cleaned.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && line.len() > 2 {
            if let Some(prev) = current.take() {
                if !prev.file_keys.is_empty() || !prev.volume_caches.is_empty() {
                    entries.push(prev);
                }
            }
            let raw_name = line[1..line.len() - 1].trim();
            let clean_name = raw_name
                .trim_end_matches('*')
                .trim()
                .to_string();
            current = Some(FullWinapp2Entry {
                name: if clean_name.is_empty() {
                    raw_name.to_string()
                } else {
                    clean_name
                },
                ..Default::default()
            });
            continue;
        }

        let Some(entry) = current.as_mut() else {
            continue;
        };
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }

        if key == "section" {
            entry.section = val.to_string();
        } else if key == "langsecref" {
            entry.lang_sec_ref = val.parse::<u32>().ok();
        } else if key == "detectos" {
            entry.detect_os = Some(val.to_string());
        } else if key == "specialdetect" {
            entry.special_detect = Some(val.to_ascii_uppercase());
        } else if key == "warning" {
            entry.warning = Some(val.to_string());
        } else if key == "volumecache" {
            entry.volume_caches.push(val.to_string());
        } else if key.starts_with("detectfile") {
            entry.detect_files.push(val.to_string());
        } else if key.starts_with("detect") {
            entry.detect_regs.push(val.to_string());
        } else if key.starts_with("filekey") {
            let parts: Vec<&str> = val.split('|').map(str::trim).collect();
            if parts.len() >= 2 && !parts[0].is_empty() && !parts[1].is_empty() {
                let flag = parts
                    .get(2)
                    .map(|s| s.to_ascii_uppercase())
                    .unwrap_or_default();
                let mode = if flag == "REMOVESELF" {
                    FileKeyMode::RemoveSelf
                } else if flag == "RECURSE" {
                    FileKeyMode::Recurse
                } else {
                    FileKeyMode::FilesOnly
                };
                let masks: Vec<String> = parts[1]
                    .split(';')
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                    .map(str::to_string)
                    .collect();
                if !masks.is_empty() {
                    entry.file_keys.push(FullFileKey {
                        dir_template: parts[0].to_string(),
                        masks,
                        mode,
                    });
                }
            }
        } else if key.starts_with("excludekey") {
            let parts: Vec<&str> = val.split('|').map(str::trim).collect();
            if parts.len() >= 2 {
                let kind_str = parts[0].to_ascii_uppercase();
                let kind = if kind_str == "PATH" {
                    Some(ExcludeKind::Path)
                } else if kind_str == "FILE" {
                    Some(ExcludeKind::File)
                } else {
                    None
                };
                if let Some(kind) = kind {
                    if parts.len() == 2
                        && kind == ExcludeKind::File
                        && !parts[1].ends_with(['\\', '/'])
                    {
                        if let Some(sep_idx) = parts[1].rfind(['\\', '/']) {
                            let dir_template = parts[1][..sep_idx]
                                .trim_end_matches(['\\', '/'])
                                .to_string();
                            let file_part = parts[1][sep_idx + 1..].trim();
                            let masks: Vec<String> = file_part
                                .split(';')
                                .map(str::trim)
                                .filter(|m| !m.is_empty())
                                .map(str::to_string)
                                .collect();
                            if !dir_template.is_empty() && !masks.is_empty() {
                                entry.exclude_keys.push(FullExcludeKey {
                                    kind,
                                    dir_template,
                                    masks,
                                });
                            }
                        }
                    } else {
                        let dir_template = parts[1].trim_end_matches(['\\', '/']).to_string();
                        let masks: Vec<String> = parts
                            .get(2)
                            .map(|s| {
                                s.split(';')
                                    .map(str::trim)
                                    .filter(|m| !m.is_empty())
                                    .map(str::to_string)
                                    .collect()
                            })
                            .unwrap_or_default();
                        let masks = if masks.is_empty() {
                            vec!["*.*".to_string()]
                        } else {
                            masks
                        };
                        if !dir_template.is_empty() {
                            entry.exclude_keys.push(FullExcludeKey {
                                kind,
                                dir_template,
                                masks,
                            });
                        }
                    }
                }
            }
        }
    }

    if let Some(last) = current {
        if !last.file_keys.is_empty() || !last.volume_caches.is_empty() {
            entries.push(last);
        }
    }
    entries
}

struct Winapp2Env {
    local_app_data: Option<String>,
    app_data: Option<String>,
    program_data: String,
    user_profile: Option<String>,
    local_low: Option<String>,
    documents: Option<String>,
    pictures: Option<String>,
    music: Option<String>,
    videos: Option<String>,
    win_dir: String,
    system_drive: String,
    program_files: String,
    program_files_x86: String,
    common_program_files: String,
    common_program_files_x86: String,
    public_dir: String,
    temp_dir: String,
    downloads_prefix_lower: Option<String>,
    det_chrome: bool,
    det_mozilla: bool,
    det_opera: bool,
    det_thunderbird: bool,
}

impl Winapp2Env {
    fn current() -> Self {
        let local_p = local_app_data();
        let roaming_p = roaming_app_data();
        let up_p = user_profile();
        let sys_drive = system_drive();
        let strip = |s: String| s.trim_end_matches(['\\', '/']).to_string();

        let det_chrome = local_p.as_ref().is_some_and(|l| {
            l.join("Google").join("Chrome").join("User Data").is_dir()
                || l.join("CentBrowser").join("User Data").is_dir()
                || l.join("BraveSoftware")
                    .join("Brave-Browser")
                    .join("User Data")
                    .is_dir()
                || l.join("Microsoft").join("Edge").join("User Data").is_dir()
        });
        let det_mozilla = local_p
            .as_ref()
            .is_some_and(|l| l.join("Mozilla").join("Firefox").is_dir())
            || roaming_p
                .as_ref()
                .is_some_and(|r| r.join("Mozilla").join("Firefox").is_dir());
        let det_opera = local_p
            .as_ref()
            .is_some_and(|l| l.join("Opera Software").is_dir());
        let det_thunderbird = roaming_p
            .as_ref()
            .is_some_and(|r| r.join("Thunderbird").is_dir());
        let downloads_prefix_lower = up_p
            .as_ref()
            .map(|p| format!("{}\\downloads\\", p.to_string_lossy().to_ascii_lowercase()));

        Self {
            local_app_data: local_p.map(|p| strip(p.to_string_lossy().into_owned())),
            app_data: roaming_p.map(|p| strip(p.to_string_lossy().into_owned())),
            program_data: strip(program_data().to_string_lossy().into_owned()),
            local_low: up_p
                .as_ref()
                .map(|p| strip(p.join("AppData").join("LocalLow").to_string_lossy().into_owned())),
            documents: up_p
                .as_ref()
                .map(|p| strip(p.join("Documents").to_string_lossy().into_owned())),
            pictures: up_p
                .as_ref()
                .map(|p| strip(p.join("Pictures").to_string_lossy().into_owned())),
            music: up_p
                .as_ref()
                .map(|p| strip(p.join("Music").to_string_lossy().into_owned())),
            videos: up_p
                .as_ref()
                .map(|p| strip(p.join("Videos").to_string_lossy().into_owned())),
            user_profile: up_p.map(|p| strip(p.to_string_lossy().into_owned())),
            win_dir: strip(windows_dir().to_string_lossy().into_owned()),
            program_files: strip(program_files().to_string_lossy().into_owned()),
            program_files_x86: strip(program_files_x86().to_string_lossy().into_owned()),
            common_program_files: strip(
                std::env::var("CommonProgramFiles")
                    .ok()
                    .unwrap_or_else(|| format!("{sys_drive}\\Program Files\\Common Files")),
            ),
            common_program_files_x86: strip(
                std::env::var("CommonProgramFiles(x86)")
                    .ok()
                    .unwrap_or_else(|| format!("{sys_drive}\\Program Files (x86)\\Common Files")),
            ),
            public_dir: strip(
                std::env::var("PUBLIC")
                    .ok()
                    .unwrap_or_else(|| format!("{sys_drive}\\Users\\Public")),
            ),
            temp_dir: strip(std::env::temp_dir().to_string_lossy().into_owned()),
            system_drive: strip(sys_drive),
            downloads_prefix_lower,
            det_chrome,
            det_mozilla,
            det_opera,
            det_thunderbird,
        }
    }

    fn resolve_var(&self, var: &str) -> Option<String> {
        match var.to_ascii_lowercase().as_str() {
            "localappdata" => self.local_app_data.clone(),
            "appdata" => self.app_data.clone(),
            "commonappdata" | "programdata" | "allusersprofile" => Some(self.program_data.clone()),
            "userprofile" => self.user_profile.clone(),
            "locallow" => self.local_low.clone(),
            "documents" => self.documents.clone(),
            "pictures" => self.pictures.clone(),
            "music" => self.music.clone(),
            "video" | "videos" => self.videos.clone(),
            "windir" | "systemroot" => Some(self.win_dir.clone()),
            "systemdrive" => Some(self.system_drive.clone()),
            "programfiles" => Some(self.program_files.clone()),
            "programfiles(x86)" => Some(self.program_files_x86.clone()),
            "commonprogramfiles" => Some(self.common_program_files.clone()),
            "commonprogramfiles(x86)" => Some(self.common_program_files_x86.clone()),
            "public" => Some(self.public_dir.clone()),
            "temp" | "tmp" => Some(self.temp_dir.clone()),
            _ => std::env::var(var)
                .ok()
                .map(|s| s.trim_end_matches(['\\', '/']).to_string()),
        }
    }
}

fn expand_winapp2_env_with(template: &str, env: &Winapp2Env) -> Option<String> {
    if !template.contains('%') {
        return Some(template.to_string());
    }
    let bytes = template.as_bytes();
    let mut out = String::with_capacity(template.len() + 32);
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'%' {
            if let Some(rel_end) = bytes[i + 1..].iter().position(|&b| b == b'%') {
                let end = i + 1 + rel_end;
                let var = &template[i + 1..end];
                let value = env.resolve_var(var)?;
                out.push_str(&value);
                i = end + 1;
                continue;
            }
            out.push_str(&template[i..]);
            break;
        }
        let next_pct = bytes[i..]
            .iter()
            .position(|&b| b == b'%')
            .map(|rel| i + rel)
            .unwrap_or(bytes.len());
        out.push_str(&template[i..next_pct]);
        i = next_pct;
    }

    Some(out)
}

#[cfg(target_os = "windows")]
fn is_dir_entry_reparse(de: &fs::DirEntry) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    de.metadata()
        .map(|m| (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        .unwrap_or(true)
}

#[cfg(not(target_os = "windows"))]
fn is_dir_entry_reparse(de: &fs::DirEntry) -> bool {
    is_reparse_or_symlink(&de.path())
}

fn expand_glob_paths_with(template: &str, dirs_only: bool, env: &Winapp2Env) -> Vec<PathBuf> {
    let Some(expanded) = expand_winapp2_env_with(template, env) else {
        return Vec::new();
    };
    let normalized = expanded.replace('/', "\\");
    if !normalized.contains('*') && !normalized.contains('?') {
        let p = PathBuf::from(&normalized);
        let ok = if dirs_only { p.is_dir() } else { p.exists() };
        return if ok && !is_reparse_or_symlink(&p) {
            vec![p]
        } else {
            Vec::new()
        };
    }

    let raw_parts: Vec<&str> = normalized.split('\\').filter(|s| !s.is_empty()).collect();
    if raw_parts.is_empty() {
        return Vec::new();
    }

    let mut current: Vec<PathBuf> = Vec::new();
    if raw_parts[0].len() == 2 && raw_parts[0].ends_with(':') {
        current.push(PathBuf::from(format!("{}\\", raw_parts[0])));
    } else {
        current.push(PathBuf::from(raw_parts[0]));
    }

    for (idx, seg) in raw_parts[1..].iter().enumerate() {
        if current.is_empty() {
            break;
        }
        let is_last = idx + 2 == raw_parts.len();
        let has_glob = seg.contains('*') || seg.contains('?');
        let mut next = Vec::new();
        for base in current {
            if !has_glob {
                let child = base.join(seg);
                let ok = if !is_last || dirs_only {
                    child.is_dir()
                } else {
                    child.exists()
                };
                if ok && !is_reparse_or_symlink(&child) {
                    next.push(child);
                }
            } else if let Ok(entries) = fs::read_dir(&base) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if !wildcard_match_ci(seg, &name) {
                        continue;
                    }
                    if is_dir_entry_reparse(&entry) {
                        continue;
                    }
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if (!is_last || dirs_only) && !ft.is_dir() {
                        continue;
                    }
                    next.push(entry.path());
                }
            }
        }
        current = next;
        if current.len() > 128 {
            current.truncate(128);
        }
    }
    current
}

fn check_detect_os(spec: &str) -> bool {
    // Windows 10 and Windows 11 both report major.minor = 10.0 in Winapp2 DetectOS rules.
    const CURRENT_VER: f32 = 10.0;
    let s = spec.trim();
    if s.is_empty() {
        return true;
    }
    if let Some((min_s, max_s)) = s.split_once('|') {
        let min_ok = if min_s.trim().is_empty() {
            true
        } else {
            min_s
                .trim()
                .parse::<f32>()
                .map(|v| CURRENT_VER >= v)
                .unwrap_or(true)
        };
        let max_ok = if max_s.trim().is_empty() {
            true
        } else {
            max_s
                .trim()
                .parse::<f32>()
                .map(|v| CURRENT_VER <= v)
                .unwrap_or(true)
        };
        min_ok && max_ok
    } else {
        s.parse::<f32>()
            .map(|v| (CURRENT_VER - v).abs() < 0.05)
            .unwrap_or(true)
    }
}

#[cfg(target_os = "windows")]
fn registry_key_exists(raw: &str) -> bool {
    use winreg::enums::{
        HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ,
        KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    };
    use winreg::RegKey;

    let norm = raw.trim().replace('/', "\\");
    let Some((hive_str, subkey)) = norm.split_once('\\') else {
        return false;
    };
    let hive = match hive_str.to_ascii_uppercase().as_str() {
        "HKCU" | "HKEY_CURRENT_USER" => HKEY_CURRENT_USER,
        "HKLM" | "HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
        "HKCR" | "HKEY_CLASSES_ROOT" => HKEY_CLASSES_ROOT,
        "HKU" | "HKEY_USERS" => HKEY_USERS,
        _ => return false,
    };
    let root = RegKey::predef(hive);
    if root.open_subkey_with_flags(subkey, KEY_READ).is_ok() {
        return true;
    }
    if hive == HKEY_LOCAL_MACHINE {
        if root
            .open_subkey_with_flags(subkey, KEY_READ | KEY_WOW64_32KEY)
            .is_ok()
        {
            return true;
        }
        if root
            .open_subkey_with_flags(subkey, KEY_READ | KEY_WOW64_64KEY)
            .is_ok()
        {
            return true;
        }
    }
    false
}

#[cfg(not(target_os = "windows"))]
fn registry_key_exists(_raw: &str) -> bool {
    false
}

fn check_special_detect_with(spec: &str, env: &Winapp2Env) -> bool {
    match spec {
        "DET_CHROME" => env.det_chrome,
        "DET_MOZILLA" => env.det_mozilla,
        "DET_OPERA" => env.det_opera,
        "DET_THUNDERBIRD" => env.det_thunderbird,
        _ => false,
    }
}

fn is_entry_detected_with(entry: &FullWinapp2Entry, env: &Winapp2Env) -> bool {
    if let Some(ref os_spec) = entry.detect_os {
        if !check_detect_os(os_spec) {
            return false;
        }
    }
    let has_any_detector = entry.special_detect.is_some()
        || !entry.detect_regs.is_empty()
        || !entry.detect_files.is_empty();
    if !has_any_detector {
        return true;
    }
    if let Some(ref sd) = entry.special_detect {
        if check_special_detect_with(sd, env) {
            return true;
        }
    }
    for reg in &entry.detect_regs {
        if registry_key_exists(reg) {
            return true;
        }
    }
    for df in &entry.detect_files {
        if !expand_glob_paths_with(df, false, env).is_empty() {
            return true;
        }
    }
    false
}

fn is_hard_protected_with_downloads(path: &Path, downloads_prefix_lower: Option<&str>) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();

    // Protect user Downloads folder completely
    if let Some(dl) = downloads_prefix_lower {
        if lower.starts_with(dl) {
            return true;
        }
    }

    // Protect critical Windows binaries and installer databases
    if lower.contains(r"\windows\winsxs\")
        || lower.contains(r"\windows\system32\config\")
        || lower.contains(r"\system volume information\")
    {
        return true;
    }
    if (lower.contains(r"\windows\system32\") || lower.contains(r"\windows\syswow64\"))
        && (lower.ends_with(".dll") || lower.ends_with(".exe") || lower.ends_with(".sys"))
    {
        return true;
    }
    if lower.contains(r"\windows\installer\")
        && (lower.ends_with(".msi") || lower.ends_with(".msp") || lower.ends_with(".mst"))
    {
        return true;
    }

    // Protect Adobe backups & licensing
    if lower.contains(r"\adobe\") && lower.contains("backup") {
        return true;
    }

    // Protect Firefox per-site storage (logins, site prefs, local web app state)
    if lower.contains(r"\mozilla\firefox\profiles\") && lower.contains(r"\storage\default\") {
        return true;
    }

    // Component-level protection for credentials, bookmarks, extensions, critical hives, app settings
    const PROTECTED_COMPONENTS: &[&str] = &[
        "cookies",
        "login data",
        "web data",
        "web data-journal",
        "preferences",
        "secure preferences",
        "local state",
        "bookmarks",
        "local storage",
        "indexeddb",
        "session storage",
        "extensions",
        "codex-runtimes",
        "slcache",
        "opm.db",
        "places.sqlite",
        "places.sqlite-wal",
        "places.sqlite-shm",
        "permissions.sqlite",
        "key4.db",
        "logins.json",
        "cert9.db",
        "settings.dat",
        "settings.dat.log1",
        "settings.dat.log2",
        "ntuser.dat",
        "usrclass.dat",
        "hiberfil.sys",
        "pagefile.sys",
        "swapfile.sys",
        "bootmgr",
    ];
    for comp in path.components() {
        if let Component::Normal(os) = comp {
            let seg = os.to_string_lossy().to_ascii_lowercase();
            if PROTECTED_COMPONENTS.contains(&seg.as_str()) {
                return true;
            }
        }
    }

    false
}

/// Hard safety guard applied to EVERY external Winapp2/Winapp3/Custom rule so a
/// buggy or aggressive community rule can NEVER delete Windows OS binaries, user
/// logins, cookies, bookmarks, downloads, or active MSI installers.
pub fn is_hard_protected_external_path(path: &Path) -> bool {
    let dl = user_profile()
        .map(|up| format!("{}\\downloads\\", up.to_string_lossy().to_ascii_lowercase()));
    is_hard_protected_with_downloads(path, dl.as_deref())
}

/// Directory prefixes already scanned by TrixWinTweaker's built-in tweaks so
/// external Winapp2.ini rules never double-count the same files.
struct BuiltinCoverage {
    dir_prefixes: Vec<String>,
}

impl BuiltinCoverage {
    fn build() -> Self {
        let mut raw_dirs: Vec<PathBuf> = Vec::new();
        let win = windows_dir();
        let pdata = program_data();
        let local = local_app_data();
        let roaming = roaming_app_data();
        let up = user_profile();

        raw_dirs.push(std::env::temp_dir());
        raw_dirs.push(win.join("Temp"));
        raw_dirs.push(win.join("SystemTemp"));
        raw_dirs.push(win.join("SoftwareDistribution").join("Download"));
        raw_dirs.push(win.join("Logs"));
        raw_dirs.push(win.join("Prefetch"));
        raw_dirs.push(win.join("Panther"));
        raw_dirs.push(win.join("Minidump"));
        raw_dirs.push(win.join("LiveKernelReports"));
        raw_dirs.push(win.join("System32").join("winevt").join("Logs"));
        raw_dirs.push(win.join("System32").join("LogFiles").join("WMI"));
        raw_dirs.push(win.join("System32").join("LogFiles").join("setupcln"));
        raw_dirs.push(
            win.join("ServiceProfiles")
                .join("LocalService")
                .join("AppData")
                .join("Local")
                .join("FontCache"),
        );
        raw_dirs.push(
            win.join("ServiceProfiles")
                .join("LocalService")
                .join("AppData")
                .join("Local")
                .join("Temp"),
        );
        raw_dirs.push(
            win.join("ServiceProfiles")
                .join("NetworkService")
                .join("AppData")
                .join("Local")
                .join("Temp"),
        );
        raw_dirs.push(
            win.join("ServiceProfiles")
                .join("NetworkService")
                .join("AppData")
                .join("Local")
                .join("Microsoft")
                .join("Windows")
                .join("DeliveryOptimization")
                .join("Cache"),
        );
        raw_dirs.push(pdata.join("Microsoft").join("Windows Defender").join("Support"));
        raw_dirs.push(pdata.join("Microsoft").join("Windows").join("WER").join("ReportArchive"));
        raw_dirs.push(pdata.join("Microsoft").join("Windows").join("WER").join("ReportQueue"));
        raw_dirs.push(pdata.join("Microsoft").join("Windows").join("WER").join("Temp"));
        raw_dirs.push(pdata.join("Package Cache"));
        raw_dirs.push(pdata.join("USOShared").join("Logs"));
        raw_dirs.push(pdata.join("Microsoft").join("Diagnosis").join("ETLLogs"));
        raw_dirs.push(pdata.join("Microsoft").join("VisualStudio").join("Packages"));
        raw_dirs.push(
            pdata
                .join("NVIDIA Corporation")
                .join("NVIDIA App")
                .join("UpdateFramework")
                .join("ota-artifacts"),
        );
        raw_dirs.push(pdata.join("NVIDIA Corporation").join("Downloader"));
        raw_dirs.push(pdata.join("NVIDIA Corporation").join("NV_Cache"));
        raw_dirs.push(pdata.join("NVIDIA Corporation").join("NVIDIA App").join("Logs"));
        raw_dirs.push(pdata.join("NVIDIA Corporation").join("NVIDIA App").join("Installer"));

        if let Some(ref l) = local {
            raw_dirs.push(l.join("D3DSCache"));
            raw_dirs.push(l.join("CrashDumps"));
            raw_dirs.push(l.join("NVIDIA").join("DXCache"));
            raw_dirs.push(l.join("NVIDIA").join("GLCache"));
            raw_dirs.push(l.join("NVIDIA").join("OptixCache"));
            raw_dirs.push(l.join("NVIDIA Corporation").join("NV_Cache"));
            raw_dirs.push(l.join("NVIDIA Corporation").join("NVIDIA App").join("CefCache"));
            raw_dirs.push(l.join("NVIDIA Corporation").join("NVIDIA Overlay").join("CefCache"));
            raw_dirs.push(l.join("AMD").join("DxCache"));
            raw_dirs.push(l.join("AMD").join("GLCache"));
            raw_dirs.push(l.join("Microsoft").join("Windows").join("INetCache"));
            raw_dirs.push(l.join("Microsoft").join("Windows").join("WebCache"));
            raw_dirs.push(l.join("Microsoft").join("Windows").join("CryptnetUrlCache"));
            raw_dirs.push(l.join("npm-cache"));
            raw_dirs.push(l.join("Yarn").join("Cache"));
            raw_dirs.push(l.join("pnpm-cache"));
            raw_dirs.push(l.join("electron-builder").join("Cache"));
            raw_dirs.push(l.join("pip").join("cache"));
            raw_dirs.push(l.join("uv").join("cache"));
            raw_dirs.push(l.join("NuGet").join("v3-cache"));
            raw_dirs.push(l.join("Discord").join("packages"));
            raw_dirs.push(l.join("Steam").join("htmlcache"));
            raw_dirs.push(l.join("Steam").join("cefdata"));
        }
        if let Some(ref r) = roaming {
            raw_dirs.push(r.join("NVIDIA").join("ComputeCache"));
            raw_dirs.push(r.join("Adobe").join("Common").join("Media Cache"));
            raw_dirs.push(r.join("Adobe").join("Common").join("Media Cache Files"));
            raw_dirs.push(r.join("Adobe").join("Common").join("Peak Files"));
            raw_dirs.push(r.join("Adobe").join("dynamiclinkmanager"));
            raw_dirs.push(r.join("Microsoft").join("Windows").join("Recent"));
            // Discord/VSCode/Electron standard cache subdirs
            for app_dir in ["discord", "Code", "Cursor", "Antigravity"] {
                let base = r.join(app_dir);
                for sub in ["Cache", "Code Cache", "GPUCache", "GrShaderCache", "DawnCache", "DawnGraphiteCache", "DawnWebGPUCache"] {
                    raw_dirs.push(base.join(sub));
                }
            }
        }
        if let Some(ref u) = up {
            let ll = u.join("AppData").join("LocalLow").join("NVIDIA");
            raw_dirs.push(ll.join("DXCache"));
            raw_dirs.push(ll.join("GLCache"));
            raw_dirs.push(ll.join("OptixCache"));
            raw_dirs.push(ll.join("PerDriverVersion"));
            raw_dirs.push(u.join(".cargo").join("registry").join("cache"));
            raw_dirs.push(u.join(".gradle").join("caches"));
            raw_dirs.push(u.join(".gradle").join("daemon"));
            raw_dirs.push(u.join(".nuget").join("packages"));
            raw_dirs.push(u.join(".cache").join("huggingface"));
            raw_dirs.push(u.join(".cache").join("clip"));
            raw_dirs.push(u.join(".cache").join("torch"));
        }

        // Chromium browser cache dirs already covered by app_caches.rs
        if let Some(ref l) = local {
            for rel in [
                ["Google", "Chrome", "User Data"].as_slice(),
                ["Microsoft", "Edge", "User Data"].as_slice(),
                ["CentBrowser", "User Data"].as_slice(),
                ["BraveSoftware", "Brave-Browser", "User Data"].as_slice(),
                ["Yandex", "YandexBrowser", "User Data"].as_slice(),
                ["Vivaldi", "User Data"].as_slice(),
            ] {
                let mut root = l.clone();
                for seg in rel {
                    root = root.join(seg);
                }
                if root.is_dir() {
                    for top in ["GrShaderCache", "ShaderCache", "GraphiteDawnCache", "DawnCache", "BrowserMetrics", "component_crx_cache", "Safe Browsing"] {
                        raw_dirs.push(root.join(top));
                    }
                    if let Ok(entries) = fs::read_dir(&root) {
                        for e in entries.flatten() {
                            let p = e.path();
                            if !p.is_dir() {
                                continue;
                            }
                            let low = e.file_name().to_string_lossy().to_ascii_lowercase();
                            if low == "default"
                                || low.starts_with("profile ")
                                || low == "guest profile"
                                || low == "system profile"
                            {
                                for sub in [
                                    "Cache",
                                    "Code Cache",
                                    "GPUCache",
                                    "Media Cache",
                                    "Service Worker",
                                ] {
                                    raw_dirs.push(p.join(sub));
                                }
                            }
                        }
                    }
                }
            }
            let ff = l.join("Mozilla").join("Firefox").join("Profiles");
            if let Ok(entries) = fs::read_dir(&ff) {
                for e in entries.flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        for sub in ["cache2", "startupCache", "safebrowsing", "thumbnails", "jumpListCache", "shader-cache"] {
                            raw_dirs.push(p.join(sub));
                        }
                    }
                }
            }
        }

        let dir_prefixes: Vec<String> = raw_dirs
            .into_iter()
            .map(|p| {
                let mut s = path_exclusion_key(&p);
                if !s.ends_with('\\') {
                    s.push('\\');
                }
                s
            })
            .collect();

        Self { dir_prefixes }
    }

    fn is_covered(&self, lower_path: &str) -> bool {
        if lower_path.contains(r"\$recycle.bin\") {
            return true;
        }
        if lower_path.contains(r"\microsoft\windows\explorer\thumbcache_")
            || lower_path.contains(r"\microsoft\windows\explorer\iconcache_")
        {
            return true;
        }
        if lower_path.contains(r"\windows\installer\msi") && lower_path.contains(".tmp") {
            return true;
        }
        if lower_path.contains(r"\adobe\uxp\pluginsstorage\")
            && lower_path.contains(r"\ebwebview\")
        {
            return true;
        }
        if lower_path.contains(r"\localservice\appdata\local\fontcache") {
            return true;
        }
        self.dir_prefixes.iter().any(|pref| lower_path.starts_with(pref))
    }
}

fn classify_entry_section(entry: &FullWinapp2Entry) -> CleanupSection {
    let sec = entry.section.to_ascii_lowercase();
    let name = entry.name.to_ascii_lowercase();

    if sec.contains("windows")
        || sec.contains("storage")
        || matches!(entry.lang_sec_ref, Some(3025 | 3003 | 3004))
    {
        return CleanupSection::System;
    }
    if sec.contains("internet")
        || sec.contains("browser")
        || sec.contains("edge")
        || sec.contains("chrome")
        || sec.contains("firefox")
        || sec.contains("mozilla")
        || sec.contains("opera")
        || sec.contains("brave")
        || sec.contains("vivaldi")
        || sec.contains("centbrowser")
        || name.contains("browser")
        || name.contains("firefox")
        || name.contains("chrome")
        || name.contains("microsoft edge")
        || matches!(entry.lang_sec_ref, Some(3022 | 3026 | 3027 | 3028 | 3029 | 3030))
    {
        return CleanupSection::Internet;
    }
    CleanupSection::AppsAndBrowsers
}

#[derive(Debug, Clone)]
pub struct MatchedExtFile {
    pub rule_name: String,
    pub path: PathBuf,
    pub bytes: u64,
}

#[derive(Debug, Clone)]
pub struct MatchedVolumeCache {
    pub rule_name: String,
    pub handler_key: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ExternalBucket {
    pub active_rules_count: usize,
    pub files: Vec<MatchedExtFile>,
    pub volume_caches: Vec<MatchedVolumeCache>,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ExternalDbSnapshot {
    pub by_tweak: HashMap<&'static str, ExternalBucket>,
}

static EXT_SNAPSHOT: OnceLock<RwLock<ExternalDbSnapshot>> = OnceLock::new();

fn ext_snapshot() -> &'static RwLock<ExternalDbSnapshot> {
    EXT_SNAPSHOT.get_or_init(|| RwLock::new(ExternalDbSnapshot::default()))
}

fn matches_any_mask(masks: &[String], file_name: &str) -> bool {
    for mask in masks {
        if mask == "*.*" || mask == "*" || wildcard_match_ci(mask, file_name) {
            return true;
        }
    }
    false
}

struct CompiledExclude {
    kind: ExcludeKind,
    exact_prefixes: Vec<String>,
    wildcard_dir_pattern: Option<String>,
    masks: Vec<String>,
}

fn compile_excludes(raw_excludes: &[FullExcludeKey], env: &Winapp2Env) -> Vec<CompiledExclude> {
    let mut out = Vec::new();
    for ex in raw_excludes {
        let Some(exp) = expand_winapp2_env_with(&ex.dir_template, env) else {
            continue;
        };
        let norm = exp.replace('/', "\\").trim_end_matches('\\').to_string();
        if norm.is_empty() {
            continue;
        }
        let has_glob = norm.contains('*') || norm.contains('?');
        let (exact_prefixes, wildcard_dir_pattern) = if has_glob {
            let prefixes = expand_glob_paths_with(&ex.dir_template, true, env)
                .into_iter()
                .map(|p| {
                    let mut s = path_exclusion_key(&p);
                    if !s.ends_with('\\') {
                        s.push('\\');
                    }
                    s
                })
                .collect();
            let pat = format!("{}\\*", norm.to_ascii_lowercase());
            (prefixes, Some(pat))
        } else {
            let mut pref = norm.to_ascii_lowercase();
            pref.push('\\');
            (vec![pref], None)
        };
        let masks: Vec<String> = ex
            .masks
            .iter()
            .map(|m| m.to_ascii_lowercase())
            .collect();
        out.push(CompiledExclude {
            kind: ex.kind,
            exact_prefixes,
            wildcard_dir_pattern,
            masks,
        });
    }
    out
}

fn is_excluded_by_entry(
    file_name_lower: &str,
    lower_path: &str,
    compiled: &[CompiledExclude],
) -> bool {
    if compiled.is_empty() {
        return false;
    }
    for ex in compiled {
        let dir_matched = ex
            .exact_prefixes
            .iter()
            .any(|pref| lower_path.starts_with(pref))
            || ex
                .wildcard_dir_pattern
                .as_deref()
                .is_some_and(|pat| wildcard_match_ci(pat, lower_path));
        if !dir_matched {
            continue;
        }
        match ex.kind {
            ExcludeKind::Path => {
                if ex.masks.is_empty()
                    || ex
                        .masks
                        .iter()
                        .any(|m| m == "*.*" || m == "*" || m.is_empty())
                    || matches_any_mask(&ex.masks, file_name_lower)
                {
                    return true;
                }
            }
            ExcludeKind::File => {
                if matches_any_mask(&ex.masks, file_name_lower) {
                    return true;
                }
            }
        }
    }
    false
}

/// Parses `; Version: YYMMDD` (or `YYYY-MM-DD`) from the Winapp2.ini header.
pub fn parse_winapp2_header_date(raw_ini: &str) -> Option<String> {
    let cleaned = raw_ini.strip_prefix('\u{FEFF}').unwrap_or(raw_ini);
    for line in cleaned.lines().take(20) {
        let trimmed = line.trim();
        let Some(comment) = trimmed.strip_prefix(';').or_else(|| trimmed.strip_prefix('#')) else {
            continue;
        };
        let body = comment.trim();
        if let Some(rest) = body
            .strip_prefix("Version:")
            .or_else(|| body.strip_prefix("version:"))
        {
            let tok = rest.trim();
            if tok.len() == 6 && tok.bytes().all(|b| b.is_ascii_digit()) {
                return Some(format!("20{}-{}-{}", &tok[0..2], &tok[2..4], &tok[4..6]));
            }
            if tok.len() == 10
                && tok.as_bytes()[4] == b'-'
                && tok.as_bytes()[7] == b'-'
                && tok
                    .bytes()
                    .enumerate()
                    .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
            {
                return Some(tok.to_string());
            }
        }
    }
    None
}

/// Flags sensitive Winapp2 entries so they are NEVER placed in the Standard bucket
/// and always require explicit Aggressive/Danger review.
pub fn is_sensitive_winapp2_rule_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    const SENSITIVE_KEYWORDS: &[&str] = &[
        "autofill",
        "history",
        "session",
        "saved password",
        "passwords",
        "sync data",
        "bookmark",
        "cookie",
        "preference",
        "autoplay",
        "default app",
        "volume mixer",
        "notifications",
        "recent",
        "mru",
        "windows installer",
        "web storage",
        "drm data",
        "security & threat",
        "subsystems",
        "website permissions",
    ];
    SENSITIVE_KEYWORDS.iter().any(|kw| low.contains(kw))
}

static PARSED_DB_CACHE: OnceLock<Mutex<HashMap<String, Arc<Vec<FullWinapp2Entry>>>>> =
    OnceLock::new();

fn parsed_entries_cached(sha256: &str, raw_ini: &str) -> Arc<Vec<FullWinapp2Entry>> {
    let map_mutex = PARSED_DB_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if !sha256.is_empty() {
        let map = map_mutex.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = map.get(sha256) {
            return cached.clone();
        }
    }
    let parsed = Arc::new(parse_full_winapp2_ini(raw_ini));
    if !sha256.is_empty() {
        let mut map = map_mutex.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 8 {
            map.clear();
        }
        map.insert(sha256.to_string(), parsed.clone());
    }
    parsed
}

struct WorkerEntryResult {
    entry_idx: usize,
    target_id: &'static str,
    files: Vec<MatchedExtFile>,
    volume_caches: Vec<String>,
}

fn scan_entry_files_local(
    entry: &FullWinapp2Entry,
    env: &Winapp2Env,
    coverage: &BuiltinCoverage,
) -> Vec<MatchedExtFile> {
    if entry.file_keys.is_empty() {
        return Vec::new();
    }
    let compiled_excludes = compile_excludes(&entry.exclude_keys, env);
    let dl_pref = env.downloads_prefix_lower.as_deref();
    let mut local_seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();

    for fk in &entry.file_keys {
        let mut fk_seen_entries = 0usize;
        'roots: for root in expand_glob_paths_with(&fk.dir_template, true, env) {
            if is_hard_protected_with_downloads(&root, dl_pref) {
                continue;
            }
            let mut stack = vec![root];
            while let Some(dir) = stack.pop() {
                let Ok(entries) = fs::read_dir(&dir) else {
                    continue;
                };
                for de in entries.flatten() {
                    fk_seen_entries += 1;
                    if fk_seen_entries > MAX_ENTRIES_PER_FILEKEY {
                        break 'roots;
                    }
                    let Ok(ft) = de.file_type() else {
                        continue;
                    };
                    if ft.is_dir() {
                        if matches!(fk.mode, FileKeyMode::Recurse | FileKeyMode::RemoveSelf) {
                            if is_dir_entry_reparse(&de) {
                                continue;
                            }
                            let p = de.path();
                            if !is_hard_protected_with_downloads(&p, dl_pref) {
                                stack.push(p);
                            }
                        }
                    } else if ft.is_file() {
                        let name = de.file_name().to_string_lossy().into_owned();
                        if !matches_any_mask(&fk.masks, &name) {
                            continue;
                        }
                        if is_dir_entry_reparse(&de) {
                            continue;
                        }
                        let p = de.path();
                        if is_hard_protected_with_downloads(&p, dl_pref) {
                            continue;
                        }
                        let lower_p = path_exclusion_key(&p);
                        if coverage.is_covered(&lower_p) {
                            continue;
                        }
                        let name_lower = name.to_ascii_lowercase();
                        if is_excluded_by_entry(&name_lower, &lower_p, &compiled_excludes) {
                            continue;
                        }
                        if !is_file_deletable(&p) {
                            continue;
                        }
                        if local_seen.insert(lower_p) {
                            let len = de.metadata().map(|m| m.len()).unwrap_or(0);
                            out.push(MatchedExtFile {
                                rule_name: entry.name.clone(),
                                path: p,
                                bytes: len,
                            });
                        }
                    }
                }
            }
        }
    }

    out
}

fn matches_word_token(haystack: &str, token: &str) -> bool {
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(token) {
        let idx = start + rel;
        let before_ok = idx == 0 || !haystack.as_bytes()[idx - 1].is_ascii_alphanumeric();
        let after_idx = idx + token.len();
        let after_ok = after_idx >= haystack.len()
            || !haystack.as_bytes()[after_idx].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = idx + token.len().max(1);
    }
    false
}

/// Maps any Winapp2 / Winapp3 / Winsys2 / Custom rule directly onto the matching
/// real cleanup tweak ID so the user sees unified items (e.g. `Кэш CentBrowser`,
/// `Adobe`, `Хранилище Windows`) instead of duplicate "База Winapp..." rows.
pub fn route_entry_to_tweak_id(kind: CleanupDbKind, entry: &FullWinapp2Entry) -> &'static str {
    if kind == CleanupDbKind::CustomIni {
        return CLEANUP_CUSTOM_INI_ID;
    }
    if kind == CleanupDbKind::Winapp2Extreme {
        return CLEANUP_DEEP_EXPERIMENTAL_ID;
    }

    let name = entry.name.to_ascii_lowercase();
    let sec = entry.section.to_ascii_lowercase();

    if entry.warning.is_some() || is_sensitive_winapp2_rule_name(&entry.name) {
        let is_browser = name.contains("chrome")
            || name.contains("edge")
            || name.contains("cent browser")
            || name.contains("centbrowser")
            || name.contains("firefox")
            || name.contains("mozilla")
            || name.contains("brave")
            || name.contains("opera")
            || name.contains("vivaldi")
            || name.contains("yandex");
        let is_hist_or_fav = name.contains("history") || name.contains("favicon");
        let is_protected_extra = name.contains("web storage")
            || name.contains("drm data")
            || name.contains("security & threat")
            || name.contains("website permissions")
            || name.contains("autofill")
            || name.contains("password")
            || name.contains("cookie")
            || name.contains("session");
        if is_browser && is_hist_or_fav && !is_protected_extra {
            return "cleanup_browser_history_telemetry";
        }
        return CLEANUP_DEEP_EXPERIMENTAL_ID;
    }

    // Specific browsers
    if name.contains("cent browser") || name.contains("centbrowser") {
        return "cleanup_app_centbrowser";
    }
    if name.contains("firefox") || name.contains("mozilla") {
        return "cleanup_app_firefox";
    }
    if name.contains("microsoft edge")
        || (matches_word_token(&name, "edge")
            && (sec.contains("browser") || sec.contains("internet") || sec.contains("edge")))
    {
        return "cleanup_app_edge";
    }
    if name.contains("google chrome") || name.contains("chromium") {
        return "cleanup_app_chrome";
    }
    if name.contains("yandex") {
        return "cleanup_app_yandex";
    }
    if matches_word_token(&name, "brave") {
        return "cleanup_app_brave";
    }
    if matches_word_token(&name, "opera") {
        return "cleanup_app_opera";
    }
    if matches_word_token(&name, "vivaldi") {
        return "cleanup_app_vivaldi";
    }

    // Specific apps & vendors
    if matches_word_token(&name, "discord") {
        return "cleanup_app_discord";
    }
    if matches_word_token(&name, "steam") {
        return "cleanup_app_steam";
    }
    if name.contains("epic games") {
        return "cleanup_app_epic";
    }
    if name.contains("battle.net") || name.contains("blizzard") {
        return "cleanup_app_battlenet";
    }
    if name.contains("visual studio code") || name.contains("vscode") {
        return "cleanup_app_vscode";
    }
    if matches_word_token(&name, "spotify") {
        return "cleanup_app_spotify";
    }
    if name.contains("adobe") {
        return "winapp_adobe";
    }
    if name.contains("nvidia")
        || matches_word_token(&name, "amd")
        || name.contains("radeon")
        || name.contains("adrenalin")
        || matches_word_token(&name, "intel")
    {
        return "winapp_nvidia_amd_drivers";
    }

    // Category-level routing
    if sec.contains("developer")
        || name.contains(".net")
        || matches_word_token(&name, "qt")
        || name.contains("qtproject")
        || name.contains("visual studio")
        || name.contains("jetbrains")
        || name.contains("python")
        || matches_word_token(&name, "pip")
        || matches_word_token(&name, "cargo")
        || matches_word_token(&name, "rust")
        || matches_word_token(&name, "npm")
        || matches_word_token(&name, "node")
        || name.contains("typescript")
        || name.contains("electron")
        || name.contains("gradle")
        || name.contains("nuget")
        || name.contains("android studio")
        || matches_word_token(&name, "git")
    {
        return "winapp_dev_tools";
    }
    if sec.contains("multimedia")
        || name.contains("topaz")
        || matches_word_token(&name, "obs")
        || matches_word_token(&name, "vlc")
        || name.contains("capcut")
        || name.contains("davinci")
        || name.contains("movavi")
        || name.contains("potplayer")
        || name.contains("media player")
        || name.contains("audacity")
        || matches_word_token(&name, "gimp")
        || name.contains("blender")
        || name.contains("ffmpeg")
        || name.contains("handbrake")
        || matches_word_token(&name, "kodi")
        || name.contains("mpc-")
        || matches_word_token(&name, "aimp")
        || name.contains("foobar")
    {
        return "winapp_multimedia";
    }
    if sec.contains("game")
        || name.contains("xbox")
        || matches_word_token(&name, "ea")
        || matches_word_token(&name, "origin")
        || name.contains("ubisoft")
        || matches_word_token(&name, "gog")
        || matches_word_token(&name, "riot")
        || name.contains("rockstar")
        || name.contains("overwolf")
        || name.contains("ldplayer")
        || name.contains("bluestacks")
        || name.contains("unreal")
        || matches_word_token(&name, "unity")
        || name.contains("minecraft")
        || name.contains("roblox")
        || name.contains("cheat engine")
        || matches_word_token(&name, "vortex")
        || matches_word_token(&name, "nexus")
    {
        return "winapp_games_extra";
    }
    if classify_entry_section(entry) == CleanupSection::System || !entry.volume_caches.is_empty() {
        return "winapp_windows_storage_extra";
    }
    if classify_entry_section(entry) == CleanupSection::Internet {
        return "winapp_windows_webcache";
    }
    "winapp_utilities"
}

fn scan_pack_parallel(
    kind: CleanupDbKind,
    entries: &[FullWinapp2Entry],
    env: &Winapp2Env,
    coverage: &BuiltinCoverage,
) -> Vec<WorkerEntryResult> {
    if entries.is_empty() {
        return Vec::new();
    }
    let num_threads = if entries.len() < 16 {
        1
    } else {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(2, 8)
    };
    if num_threads == 1 {
        let mut results = Vec::new();
        for (entry_idx, entry) in entries.iter().enumerate() {
            if !is_entry_detected_with(entry, env) {
                continue;
            }
            let files = scan_entry_files_local(entry, env, coverage);
            let volume_caches = entry.volume_caches.clone();
            if !files.is_empty() || !volume_caches.is_empty() {
                results.push(WorkerEntryResult {
                    entry_idx,
                    target_id: route_entry_to_tweak_id(kind, entry),
                    files,
                    volume_caches,
                });
            }
        }
        return results;
    }

    let next_idx = AtomicUsize::new(0);
    let mut all_results: Vec<WorkerEntryResult> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..num_threads)
            .map(|_| {
                scope.spawn(|| {
                    let mut local = Vec::new();
                    loop {
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        if idx >= entries.len() {
                            break;
                        }
                        let entry = &entries[idx];
                        if !is_entry_detected_with(entry, env) {
                            continue;
                        }
                        let files = scan_entry_files_local(entry, env, coverage);
                        let volume_caches = entry.volume_caches.clone();
                        if !files.is_empty() || !volume_caches.is_empty() {
                            local.push(WorkerEntryResult {
                                entry_idx: idx,
                                target_id: route_entry_to_tweak_id(kind, entry),
                                files,
                                volume_caches,
                            });
                        }
                    }
                    local
                })
            })
            .collect();

        let mut merged = Vec::new();
        for h in handles {
            if let Ok(chunk) = h.join() {
                merged.extend(chunk);
            }
        }
        merged
    });
    all_results.sort_unstable_by_key(|r| r.entry_idx);
    all_results
}

/// Evaluates all enabled cleanup databases (bundled/updated Winapp2, Winapp3, Winsys2, Custom .ini),
/// routing matched files directly into the corresponding real cleanup tweaks with zero double-counting.
pub fn refresh_external_db_scan() {
    let store = load_cleanup_dbs();
    if !store.has_any_enabled() {
        let mut guard = ext_snapshot().write().unwrap_or_else(|e| e.into_inner());
        *guard = ExternalDbSnapshot::default();
        return;
    }

    let env = Winapp2Env::current();
    let coverage = BuiltinCoverage::build();
    let mut snap = ExternalDbSnapshot {
        by_tweak: HashMap::new(),
    };
    let mut seen_files: HashSet<String> = HashSet::new();
    let mut seen_vc: HashSet<String> = HashSet::new();

    for kind in [
        CleanupDbKind::Winapp2,
        CleanupDbKind::Winsys2,
        CleanupDbKind::Winapp2Extreme,
        CleanupDbKind::CustomIni,
    ] {
        let Some(pack) = store.resolve_pack(kind) else {
            continue;
        };
        if !pack.enabled || pack.raw_ini.is_empty() {
            continue;
        }
        let entries = parsed_entries_cached(&pack.sha256, &pack.raw_ini);
        let pack_results = scan_pack_parallel(kind, &entries, &env, &coverage);

        for res in pack_results {
            let entry_name = &entries[res.entry_idx].name;
            let target_bucket = snap.by_tweak.entry(res.target_id).or_default();
            let mut entry_matched_anything = false;
            for f in res.files {
                let key = path_exclusion_key(&f.path);
                if seen_files.insert(key) {
                    target_bucket.total_bytes = target_bucket.total_bytes.saturating_add(f.bytes);
                    target_bucket.files.push(f);
                    entry_matched_anything = true;
                }
            }
            for vc_key in res.volume_caches {
                let low = vc_key.trim().to_ascii_lowercase();
                if BUILTIN_VOLUME_CACHE_KEYS.contains(&low.as_str()) || !seen_vc.insert(low) {
                    continue;
                }
                if let Some(bytes) = cleanmgr_com::get_space_used(&vc_key) {
                    if bytes > 0 {
                        target_bucket.total_bytes = target_bucket.total_bytes.saturating_add(bytes);
                        target_bucket.volume_caches.push(MatchedVolumeCache {
                            rule_name: entry_name.clone(),
                            handler_key: vc_key,
                            bytes,
                        });
                        entry_matched_anything = true;
                    }
                }
            }
            if entry_matched_anything {
                target_bucket.active_rules_count += 1;
            }
        }
    }

    let mut guard = ext_snapshot().write().unwrap_or_else(|e| e.into_inner());
    *guard = snap;
}

/// Returns `(extra_bytes, extra_item_count)` routed from active cleanup databases into `tweak_id`.
pub fn extra_bucket_stats(tweak_id: &str) -> (u64, usize) {
    let guard = ext_snapshot().read().unwrap_or_else(|e| e.into_inner());
    let Some(bucket) = guard.by_tweak.get(tweak_id) else {
        return (0, 0);
    };
    (
        bucket.total_bytes,
        bucket.files.len() + bucket.volume_caches.len(),
    )
}

/// Cleans all non-protected, non-excluded extra items routed into `tweak_id`.
/// Returns `(freed_bytes, deleted_count, skipped_count)`.
pub fn apply_extra_bucket(tweak_id: &str, excluded: &HashSet<String>) -> (u64, usize, usize) {
    let bucket = {
        let guard = ext_snapshot().read().unwrap_or_else(|e| e.into_inner());
        guard.by_tweak.get(tweak_id).cloned()
    };
    let Some(bucket) = bucket else {
        return (0, 0, 0);
    };
    let mut freed = 0u64;
    let mut deleted = 0usize;
    let mut skipped = 0usize;

    for f in &bucket.files {
        if is_hard_protected_external_path(&f.path) {
            continue;
        }
        let key = path_exclusion_key(&f.path);
        if !excluded.is_empty() && excluded.contains(&key) {
            continue;
        }
        match remove_file_clearing_readonly(&f.path) {
            Ok(()) => {
                freed = freed.saturating_add(f.bytes);
                deleted += 1;
            }
            Err(_) => skipped += 1,
        }
    }

    for vc in &bucket.volume_caches {
        let key = format!("ext_vc:{}", vc.handler_key.to_ascii_lowercase());
        if !excluded.is_empty() && excluded.contains(&key) {
            continue;
        }
        if let Ok(vc_freed) = cleanmgr_com::purge_handlers(&[vc.handler_key.as_str()]) {
            freed = freed.saturating_add(vc_freed);
            deleted += 1;
        }
    }

    let mut candidate_parents: Vec<PathBuf> = bucket
        .files
        .iter()
        .filter_map(|f| f.path.parent().map(Path::to_path_buf))
        .collect();
    candidate_parents.sort();
    candidate_parents.dedup();
    for dir in candidate_parents {
        if !any_excluded_under_dirs(std::slice::from_ref(&dir), excluded) {
            let _ = fs::remove_dir(&dir);
        }
    }

    (freed, deleted, skipped)
}

/// Returns inspectable rows for extra items routed from active cleanup databases into `tweak_id`.
pub fn extra_bucket_inspect_items(tweak_id: &str) -> Vec<InspectItem> {
    let bucket = {
        let guard = ext_snapshot().read().unwrap_or_else(|e| e.into_inner());
        guard.by_tweak.get(tweak_id).cloned()
    };
    let Some(bucket) = bucket else {
        return Vec::new();
    };
    let mut files = bucket.files;
    files.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    files.truncate(MAX_INSPECT_ITEMS);

    let mut out: Vec<InspectItem> = files
        .into_iter()
        .map(|f| {
            let mut item = file_inspect_item(&f.path, f.bytes, None);
            item.category = f.rule_name;
            item
        })
        .collect();

    for vc in bucket.volume_caches {
        out.push(InspectItem {
            key: format!("ext_vc:{}", vc.handler_key.to_ascii_lowercase()),
            category: vc.rule_name,
            title: format!("VolumeCache: {}", vc.handler_key),
            subtitle: "Дополнительный обработчик Очистки диска из Winsys2.ini".to_string(),
            bytes: vc.bytes,
            note: Some("Winsys2".to_string()),
            toggleable: true,
        });
    }
    out
}

fn current_date_ymd() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Howard Hinnant's civil-from-days algorithm (UTC YYYY-MM-DD)
    let z = (secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

pub fn url_for_db_kind(kind: CleanupDbKind) -> Option<&'static str> {
    match kind {
        CleanupDbKind::Winapp2 => Some(WINAPP2_URL),
        CleanupDbKind::Winapp2Extreme => Some(WINAPP3_EXTREME_URL),
        CleanupDbKind::Winsys2 => Some(WINSYS2_URL),
        CleanupDbKind::CustomIni => None,
    }
}

#[derive(Debug, Clone)]
pub struct DbUpdateCheck {
    pub up_to_date: bool,
    pub remote_entries: usize,
    #[allow(dead_code)]
    pub remote_bytes: usize,
    pub remote_date: String,
    pub staged_pack: Option<StoredCleanupDb>,
}

/// Checks whether a remote Winapp2 / Winapp3 / Winsys2 ruleset differs from the
/// currently active local pack without modifying storage yet.
pub fn check_db_update(kind: CleanupDbKind) -> Result<DbUpdateCheck, String> {
    let url = url_for_db_kind(kind).ok_or_else(|| {
        "Пользовательскую базу нужно обновлять вручную из .ini файла".to_string()
    })?;
    let bytes = crate::updater::https_get_bytes(url, MAX_INI_DOWNLOAD_BYTES)?;
    let raw_ini = String::from_utf8_lossy(&bytes).into_owned();
    let entries = parse_full_winapp2_ini(&raw_ini);
    if entries.is_empty() {
        return Err("Удалённый файл не содержит корректных правил Winapp2/Winsys2".to_string());
    }
    let remote_date = parse_winapp2_header_date(&raw_ini).unwrap_or_else(current_date_ymd);
    let remote_sha = blake3::hash(raw_ini.as_bytes()).to_hex().to_string();
    let remote_entries = entries.len();
    let remote_bytes = raw_ini.len();

    let local_same = load_cleanup_dbs()
        .resolve_pack(kind)
        .is_some_and(|local| local.sha256 == remote_sha);
    if local_same {
        return Ok(DbUpdateCheck {
            up_to_date: true,
            remote_entries,
            remote_bytes,
            remote_date,
            staged_pack: None,
        });
    }

    Ok(DbUpdateCheck {
        up_to_date: false,
        remote_entries,
        remote_bytes,
        remote_date: remote_date.clone(),
        staged_pack: Some(StoredCleanupDb {
            enabled: true,
            entry_count: remote_entries,
            raw_bytes: remote_bytes,
            updated_at: remote_date,
            source_label: url.to_string(),
            sha256: remote_sha,
            raw_ini,
        }),
    })
}

/// Persists a previously downloaded & verified `StoredCleanupDb` without fetching again.
pub fn install_staged_db(
    kind: CleanupDbKind,
    pack: StoredCleanupDb,
) -> Result<(CleanupDbSummary, PersistStatus), String> {
    let status = save_cleanup_db_pack(kind, Some(pack))?;
    let summary = cleanup_db_summaries()
        .into_iter()
        .find(|s| s.kind == kind)
        .ok_or_else(|| "Не удалось прочитать сводку базы".to_string())?;
    Ok((summary, status))
}

/// Downloads an official Winapp2 / Winapp3 / Winsys2 ruleset over HTTPS, parses & verifies it,
/// and saves it zstd-compressed into our embedded NTFS ADS stream (zero external files).
pub fn download_and_install_db(
    kind: CleanupDbKind,
) -> Result<(CleanupDbSummary, PersistStatus), String> {
    let url = url_for_db_kind(kind)
        .ok_or_else(|| "Пользовательскую базу нужно импортировать из .ini файла".to_string())?;
    let bytes = crate::updater::https_get_bytes(url, MAX_INI_DOWNLOAD_BYTES)?;
    let raw_ini = String::from_utf8_lossy(&bytes).into_owned();
    let entries = parse_full_winapp2_ini(&raw_ini);
    if entries.is_empty() {
        return Err("Загруженный файл не содержит корректных правил Winapp2/Winsys2".to_string());
    }
    let updated_at = parse_winapp2_header_date(&raw_ini).unwrap_or_else(current_date_ymd);
    let sha256 = blake3::hash(raw_ini.as_bytes()).to_hex().to_string();
    let pack = StoredCleanupDb {
        enabled: true,
        entry_count: entries.len(),
        raw_bytes: raw_ini.len(),
        updated_at,
        source_label: url.to_string(),
        sha256,
        raw_ini,
    };
    install_staged_db(kind, pack)
}

/// Imports a user-selected `.ini` rule pack in Winapp2.ini format into our embedded NTFS ADS stream.
pub fn import_custom_ini_file(path: &Path) -> Result<(CleanupDbSummary, PersistStatus), String> {
    let meta = fs::metadata(path).map_err(|e| format!("Не удалось открыть файл: {e}"))?;
    if meta.len() as usize > MAX_INI_DOWNLOAD_BYTES {
        return Err("Файл .ini превышает максимально допустимый размер (10 МБ)".to_string());
    }
    let bytes = fs::read(path).map_err(|e| format!("Не удалось прочитать файл: {e}"))?;
    let raw_ini = String::from_utf8_lossy(&bytes).into_owned();
    let entries = parse_full_winapp2_ini(&raw_ini);
    if entries.is_empty() {
        return Err(
            "В выбранном .ini файле не найдено ни одного правила формата Winapp2 (FileKey / VolumeCache)."
                .to_string(),
        );
    }
    let fname = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "custom.ini".to_string());
    let sha256 = blake3::hash(raw_ini.as_bytes()).to_hex().to_string();
    let pack = StoredCleanupDb {
        enabled: true,
        entry_count: entries.len(),
        raw_bytes: raw_ini.len(),
        updated_at: current_date_ymd(),
        source_label: fname,
        sha256,
        raw_ini,
    };
    let status = save_cleanup_db_pack(CleanupDbKind::CustomIni, Some(pack))?;
    let summary = cleanup_db_summaries()
        .into_iter()
        .find(|s| s.kind == CleanupDbKind::CustomIni)
        .ok_or_else(|| "Не удалось прочитать сводку пользовательской базы".to_string())?;
    Ok((summary, status))
}

struct ExternalDbGroupTweak {
    id: &'static str,
    name: &'static str,
    name_en: &'static str,
    section: CleanupSection,
    recommended_preset: CleanupPreset,
    risk: RiskLevel,
    description: &'static str,
    description_en: &'static str,
    warning: &'static str,
    warning_en: &'static str,
}

impl Tweak for ExternalDbGroupTweak {
    fn meta(&self) -> TweakMetadata {
        TweakMetadata {
            id: self.id,
            name: self.name,
            name_en: self.name_en,
            category: TweakCategory::Cleanup,
            section: self.section,
            risk: self.risk,
            description: self.description,
            description_en: self.description_en,
            warning: Some(self.warning),
            warning_en: Some(self.warning_en),
            requires: &[],
            conflicts_with: &[],
            folder_path: None,
            safe_for_select_all: self.risk == RiskLevel::Safe,
            recommended_preset: self.recommended_preset,
            hide_when_unavailable: true,
            reversible: false,
        }
    }

    fn check_status(&self) -> TweakStatus {
        let (bytes, files) = extra_bucket_stats(self.id);
        if files == 0 {
            return TweakStatus::Unavailable("Чисто или отключено".to_string());
        }
        TweakStatus::Cleanable { bytes, files }
    }

    fn apply(&self) -> Result<ApplyReport, String> {
        self.apply_with_exclusions(&HashSet::new())
    }

    fn apply_with_exclusions(&self, excluded: &HashSet<String>) -> Result<ApplyReport, String> {
        let (freed, deleted, skipped) = apply_extra_bucket(self.id, excluded);
        let mut msg = format!("удалено {} ф., освобождено {}", deleted, format_bytes(freed));
        if skipped > 0 {
            msg.push_str(&format!(" (пропущено занятых: {skipped})"));
        }
        Ok(ApplyReport {
            tweak_id: self.id,
            tweak_name: self.name,
            message: msg,
            freed_bytes: freed,
            skipped_files: skipped,
            success: true,
        })
    }

    fn inspect_items(&self) -> Vec<InspectItem> {
        extra_bucket_inspect_items(self.id)
    }

    fn revert(&self) -> Result<ApplyReport, String> {
        Err("Удалённые файлы нельзя восстановить автоматически.".to_string())
    }
}

pub fn external_db_tweaks() -> Vec<Arc<dyn Tweak>> {
    vec![
        Arc::new(ExternalDbGroupTweak {
            id: CLEANUP_DEEP_EXPERIMENTAL_ID,
            name: "Расширенная очистка (предупреждения и Winapp3)",
            name_en: "Deep Cleanup (Warning & Winapp3 Rules)",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Aggressive,
            risk: RiskLevel::Danger,
            description: "Дополнительные чувствительные и экспериментальные цели очистки (отмеченные предупреждением в Winapp2 или входящие в Winapp3). Могут сбрасывать разрешения сайтов, данные DRM, локальное хранилище сайтов, кэш обновлений или настройки интерфейса программ.",
            description_en: "Additional sensitive and experimental cleanup targets (warning-flagged entries or experimental Winapp3 rules). May reset site permissions, DRM data, web storage, update caches, or app preferences.",
            warning: "Высокий риск! Обязательно проверьте список ☰ перед очисткой. Никогда не включается в «Безопасный» и «Стандартный».",
            warning_en: "High risk! Always review the ☰ list before cleaning. Never selected in Safe or Standard presets.",
        }),
        Arc::new(ExternalDbGroupTweak {
            id: CLEANUP_CUSTOM_INI_ID,
            name: "Очистка по пользовательским правилам (.ini)",
            name_en: "Custom Rules Cleanup (.ini)",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Aggressive,
            risk: RiskLevel::Caution,
            description: "Файлы, найденные по импортированному вами набору пользовательских правил (.ini, хранится сжатым внутри .exe без внешних файлов).",
            description_en: "Files matched by your imported custom .ini ruleset (stored zstd-compressed inside the .exe with zero external files).",
            warning: "Осторожно! Проверьте найденные файлы через ☰ перед запуском очистки.",
            warning_en: "Caution! Review matched files via ☰ before running cleanup.",
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multi_mask_filekeys_excludes_and_volumecache() {
        let ini = "\u{FEFF}; comment
[My App *]
Section=Utilities
DetectOS=10.0|
Detect=HKCU\\Software\\MyApp
DetectFile=%LocalAppData%\\MyApp
FileKey1=%LocalAppData%\\MyApp\\Cache|*.tmp;*.log|RECURSE
FileKey2=%LocalAppData%\\MyApp\\Temp|*.*|REMOVESELF
ExcludeKey1=FILE|%LocalAppData%\\MyApp\\Cache|keep.log
Warning=May reset recent items.

[Custom Volume *]
Section=Storage (by Windows)
VolumeCache=BranchCache
";
        let entries = parse_full_winapp2_ini(ini);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "My App");
        assert_eq!(entries[0].file_keys.len(), 2);
        assert_eq!(entries[0].file_keys[0].masks, vec!["*.tmp", "*.log"]);
        assert_eq!(entries[0].file_keys[0].mode, FileKeyMode::Recurse);
        assert_eq!(entries[0].file_keys[1].mode, FileKeyMode::RemoveSelf);
        assert_eq!(entries[0].exclude_keys.len(), 1);
        assert!(entries[0].warning.is_some());

        assert_eq!(entries[1].name, "Custom Volume");
        assert_eq!(entries[1].volume_caches, vec!["BranchCache"]);
    }

    #[test]
    fn detect_os_filters_legacy_only_rules() {
        assert!(check_detect_os("10.0|"));
        assert!(check_detect_os("6.1|"));
        assert!(check_detect_os("10.0"));
        assert!(!check_detect_os("|6.3"));
        assert!(!check_detect_os("6.1|6.3"));
    }

    #[test]
    fn hard_safety_guard_protects_credentials_system_and_installers() {
        assert!(is_hard_protected_external_path(Path::new(
            r"C:\Users\demo\AppData\Roaming\Mozilla\Firefox\Profiles\abc\places.sqlite"
        )));
        assert!(is_hard_protected_external_path(Path::new(
            r"C:\Windows\System32\kernel32.dll"
        )));
        assert!(is_hard_protected_external_path(Path::new(
            r"C:\Windows\Installer\1a2b3c.msi"
        )));
        assert!(is_hard_protected_external_path(Path::new(
            r"C:\Users\demo\AppData\Roaming\Adobe\UXP.Backup_by_XpucT\a.dat"
        )));
        assert!(is_hard_protected_external_path(Path::new(
            r"C:\Users\demo\AppData\Local\Google\Chrome\User Data\Default\Web Data"
        )));
        assert!(is_hard_protected_external_path(Path::new(
            r"C:\Users\demo\AppData\Local\Google\Chrome\User Data\Default\Preferences"
        )));
        assert!(is_hard_protected_external_path(Path::new(
            r"C:\Users\demo\AppData\Local\Google\Chrome\User Data\Local State"
        )));
        assert!(!is_hard_protected_external_path(Path::new(
            r"C:\Users\demo\AppData\Local\SomeApp\Cache\item.tmp"
        )));
    }

    #[test]
    fn parses_winapp2_header_date_formats() {
        let h1 = "\u{FEFF}; Version: 261121\r\n; # of entries: 4,068\r\n";
        assert_eq!(parse_winapp2_header_date(h1).as_deref(), Some("2026-11-21"));

        let h2 = "; Version: 2026-12-25\n";
        assert_eq!(parse_winapp2_header_date(h2).as_deref(), Some("2026-12-25"));

        assert_eq!(parse_winapp2_header_date("[App]\nFileKey1=x|y\n"), None);
    }

    #[test]
    fn classifies_sensitive_winapp2_rules_as_extreme_only() {
        assert!(is_sensitive_winapp2_rule_name(
            "Google Chrome Autofill Data & Search Engine Preferences"
        ));
        assert!(is_sensitive_winapp2_rule_name("CentBrowser History"));
        assert!(is_sensitive_winapp2_rule_name("Windows Volume Mixer"));
        assert!(is_sensitive_winapp2_rule_name("Cent Browser Web Storage"));
        assert!(is_sensitive_winapp2_rule_name("Cent Browser DRM Data"));
        assert!(is_sensitive_winapp2_rule_name(
            "Microsoft Edge Security & Threat Detection"
        ));
        assert!(is_sensitive_winapp2_rule_name("Windows Subsystems"));
        assert!(is_sensitive_winapp2_rule_name(
            "Mozilla Firefox Website Permissions"
        ));
        assert!(!is_sensitive_winapp2_rule_name("OBS Studio Logs"));
        assert!(!is_sensitive_winapp2_rule_name("Steam Shader Cache"));
    }

    #[test]
    fn parses_and_matches_advanced_exclude_keys() {
        let ini = "[Game Test *]
Section=Games
FileKey1=%UserProfile%\\Documents\\My Games\\FarmingSimulator22\\savegame1|*.*|RECURSE
ExcludeKey1=PATH|%UserProfile%\\Documents\\My Games\\FarmingSimulator*\\savegame1\\|*
ExcludeKey2=FILE|%Temp%\\keep1.log;keep2.log
ExcludeKey3=FILE|%Temp%\\keep.ini
";
        let entries = parse_full_winapp2_ini(ini);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].exclude_keys.len(), 3);
        assert_eq!(entries[0].exclude_keys[0].kind, ExcludeKind::Path);
        assert_eq!(entries[0].exclude_keys[0].masks, vec!["*"]);
        assert_eq!(
            entries[0].exclude_keys[1].masks,
            vec!["keep1.log", "keep2.log"]
        );
        assert_eq!(entries[0].exclude_keys[2].masks, vec!["keep.ini"]);

        let env = Winapp2Env::current();
        let compiled = compile_excludes(&entries[0].exclude_keys, &env);
        let save_p = format!(
            "{}\\documents\\my games\\farmingsimulator22\\savegame1\\career.xml",
            env.user_profile.as_deref().unwrap_or("c:\\users\\demo").to_ascii_lowercase()
        );
        assert!(is_excluded_by_entry("career.xml", &save_p, &compiled));

        let temp_low = env.temp_dir.to_ascii_lowercase();
        assert!(is_excluded_by_entry(
            "keep1.log",
            &format!("{temp_low}\\keep1.log"),
            &compiled
        ));
        assert!(is_excluded_by_entry(
            "keep2.log",
            &format!("{temp_low}\\keep2.log"),
            &compiled
        ));
        assert!(is_excluded_by_entry(
            "keep.ini",
            &format!("{temp_low}\\keep.ini"),
            &compiled
        ));
        assert!(!is_excluded_by_entry(
            "delete_me.log",
            &format!("{temp_low}\\delete_me.log"),
            &compiled
        ));
    }

    #[test]
    fn hard_safety_guard_blocks_firefox_storage_and_uwp_settings() {
        assert!(is_hard_protected_external_path(Path::new(
            r"C:\Users\demo\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default\storage\default\https+++example.com\ls\data.sqlite"
        )));
        assert!(is_hard_protected_external_path(Path::new(
            r"C:\Users\demo\AppData\Local\Packages\Microsoft.WidgetsPlatformRuntime_8wekyb3d8bbwe\Settings\settings.dat"
        )));
        assert!(is_hard_protected_external_path(Path::new(
            r"C:\Users\demo\AppData\Local\Packages\Microsoft.WidgetsPlatformRuntime_8wekyb3d8bbwe\Settings\settings.dat.LOG1"
        )));
        assert!(is_hard_protected_external_path(Path::new(
            r"C:\Users\demo\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default\permissions.sqlite"
        )));
        assert_eq!(
            expand_winapp2_env_with(r"C:\Weird%Name\file.tmp", &Winapp2Env::current()),
            Some(r"C:\Weird%Name\file.tmp".to_string())
        );
    }

    #[test]
    fn routes_db_rules_only_to_existing_clean_tweak_ids() {
        let valid_ids: HashSet<&'static str> = crate::tweaks::all_tweaks()
            .into_iter()
            .map(|t| t.meta().id)
            .collect();
        for t in crate::tweaks::all_tweaks() {
            let m = t.meta();
            assert!(
                !m.name.starts_with("База Winapp"),
                "Misleading DB row name found: {}",
                m.name
            );
            assert!(
                !m.name_en.starts_with("Winapp2 DB") && !m.name_en.starts_with("Winapp3 DB"),
                "Misleading EN DB row name found: {}",
                m.name_en
            );
        }

        let cases = [
            (CleanupDbKind::Winapp2, "Cent Browser Caches", "CentBrowser Web Browser", None),
            (CleanupDbKind::Winapp2, "Cent Browser Download History", "CentBrowser Web Browser", None),
            (CleanupDbKind::Winapp2, "Cent Browser DRM Data", "CentBrowser Web Browser", None),
            (CleanupDbKind::Winapp2, "Mozilla Firefox Caches", "", None),
            (CleanupDbKind::Winapp2, "Mozilla Firefox Bookmark Favicons", "", None),
            (CleanupDbKind::Winapp2, "Mozilla Firefox Website Permissions", "", None),
            (CleanupDbKind::Winapp2, "Microsoft Edge Telemetry", "", None),
            (CleanupDbKind::Winapp2, "Google Chrome Telemetry", "", None),
            (CleanupDbKind::Winapp2, "Discord", "", None),
            (CleanupDbKind::Winapp2, "Steam", "Games", None),
            (CleanupDbKind::Winapp2, "Adobe Creative Cloud", "Adobe", None),
            (CleanupDbKind::Winapp2, "NVIDIA App", "", None),
            (CleanupDbKind::Winapp2, "AMD", "", None),
            (CleanupDbKind::Winapp2, ".NET Framework", "", None),
            (CleanupDbKind::Winapp2, "Topaz Video AI", "Multimedia", None),
            (CleanupDbKind::Winapp2, "Microsoft Xbox", "Games", None),
            (CleanupDbKind::Winapp2, "Windows Shell", "", Some(3025)),
            (CleanupDbKind::Winapp2, "Windows Subsystems", "", Some(3025)),
            (CleanupDbKind::Winapp2, "Some Random App", "Utilities", None),
            (CleanupDbKind::Winapp2, "Risky App", "Utilities", None),
            (CleanupDbKind::Winapp2Extreme, "Winapp3 Experimental", "Utilities", None),
            (CleanupDbKind::CustomIni, "My Custom Rule", "Utilities", None),
        ];

        for (kind, name, sec, lsr) in cases {
            let entry = FullWinapp2Entry {
                name: name.to_string(),
                section: sec.to_string(),
                lang_sec_ref: lsr,
                warning: if name == "Risky App" {
                    Some("warn".to_string())
                } else {
                    None
                },
                ..Default::default()
            };
            let target = route_entry_to_tweak_id(kind, &entry);
            assert!(
                valid_ids.contains(target),
                "Rule '{name}' routed to unknown tweak ID '{target}'"
            );
        }

        // Spot-check key routing expectations
        let mk = |name: &str, sec: &str, lsr: Option<u32>| FullWinapp2Entry {
            name: name.to_string(),
            section: sec.to_string(),
            lang_sec_ref: lsr,
            ..Default::default()
        };
        assert_eq!(
            route_entry_to_tweak_id(CleanupDbKind::Winapp2, &mk("Cent Browser Caches", "CentBrowser Web Browser", None)),
            "cleanup_app_centbrowser"
        );
        assert_eq!(
            route_entry_to_tweak_id(CleanupDbKind::Winapp2, &mk("Cent Browser Download History", "CentBrowser Web Browser", None)),
            "cleanup_browser_history_telemetry"
        );
        assert_eq!(
            route_entry_to_tweak_id(CleanupDbKind::Winapp2, &mk("Cent Browser DRM Data", "CentBrowser Web Browser", None)),
            CLEANUP_DEEP_EXPERIMENTAL_ID
        );
        assert_eq!(
            route_entry_to_tweak_id(CleanupDbKind::Winapp2, &mk("Adobe Creative Cloud", "Adobe", None)),
            "winapp_adobe"
        );
        assert_eq!(
            route_entry_to_tweak_id(CleanupDbKind::Winapp2, &mk("Windows Shell", "", Some(3025))),
            "winapp_windows_storage_extra"
        );
        assert_eq!(
            route_entry_to_tweak_id(CleanupDbKind::Winapp2, &mk("Steam", "Games", None)),
            "cleanup_app_steam"
        );
        assert_eq!(
            route_entry_to_tweak_id(CleanupDbKind::Winapp2, &mk("AMD", "", None)),
            "winapp_nvidia_amd_drivers"
        );
        assert_eq!(
            route_entry_to_tweak_id(CleanupDbKind::Winapp2, &mk(".NET Framework", "", Some(3025))),
            "winapp_dev_tools"
        );
        assert_eq!(
            route_entry_to_tweak_id(CleanupDbKind::Winapp2, &mk("Topaz Video AI", "", None)),
            "winapp_multimedia"
        );
    }

    #[test]
    #[ignore = "live HTTPS network check against official GitHub raw URLs"]
    fn live_https_db_check_and_parse_readonly() {
        let w2 = check_db_update(CleanupDbKind::Winapp2).expect("Winapp2 HTTPS check");
        println!(
            "Winapp2 check -> up_to_date={} entries={} bytes={} date={}",
            w2.up_to_date, w2.remote_entries, w2.remote_bytes, w2.remote_date
        );
        assert!(w2.remote_entries > 3_500);

        let w3_bytes = crate::updater::https_get_bytes(WINAPP3_EXTREME_URL, MAX_INI_DOWNLOAD_BYTES)
            .expect("Winapp3 HTTPS fetch");
        let w3_raw = String::from_utf8_lossy(&w3_bytes);
        let w3_entries = parse_full_winapp2_ini(&w3_raw);
        println!(
            "Winapp3 fetch -> entries={} bytes={}",
            w3_entries.len(),
            w3_bytes.len()
        );
        assert!(!w3_entries.is_empty());

        let ws_bytes = crate::updater::https_get_bytes(WINSYS2_URL, MAX_INI_DOWNLOAD_BYTES)
            .expect("Winsys2 HTTPS fetch");
        let ws_raw = String::from_utf8_lossy(&ws_bytes);
        let ws_entries = parse_full_winapp2_ini(&ws_raw);
        println!(
            "Winsys2 fetch -> entries={} bytes={}",
            ws_entries.len(),
            ws_bytes.len()
        );
        assert!(!ws_entries.is_empty());
    }
}
