use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use crate::i18n::Language;
use crate::tweaks::cleanup::{
    any_excluded_under_dirs, file_inspect_item, is_file_deletable, is_reparse_or_symlink,
    local_app_data, path_exclusion_key, program_data, program_files, program_files_x86,
    remove_file_clearing_readonly, roaming_app_data, schedule_locked_files_on_reboot,
    system_drive, user_profile, windows_dir,
};
use crate::tweaks::cleanmgr_com;
use crate::tweaks::{
    format_bytes, ApplyReport, CleanupPreset, CleanupSection, InspectItem, RiskLevel, Tweak,
    TweakCategory, TweakMetadata, TweakStatus,
};

const MAX_INSPECT_ITEMS: usize = 4_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKeyMode {
    FilesOnly,
    Recurse,
    RemoveSelf,
}

#[derive(Debug, Clone)]
pub struct Winapp2Rule {
    pub sub_name: &'static str,
    pub path_template: &'static str,
    pub file_mask: &'static str,
    pub mode: FileKeyMode,
    pub excludes: &'static [&'static str],
    pub check_deletable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFileKey {
    pub dir_template: String,
    pub file_mask: String,
    pub mode: FileKeyMode,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedWinapp2Entry {
    pub name: String,
    pub section: String,
    pub detect_files: Vec<String>,
    pub detect_regs: Vec<String>,
    pub file_keys: Vec<ParsedFileKey>,
    pub exclude_keys: Vec<String>,
}

/// Parses a Winapp2.ini-compatible rule snippet (used for format compatibility
/// verification and self-contained rule testing — zero external files written).
#[allow(dead_code)]
pub fn parse_winapp2_ini_snippet(input: &str) -> Vec<ParsedWinapp2Entry> {
    let mut entries = Vec::new();
    let mut current: Option<ParsedWinapp2Entry> = None;

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && line.len() > 2 {
            if let Some(prev) = current.take() {
                entries.push(prev);
            }
            let name = line[1..line.len() - 1].trim().to_string();
            current = Some(ParsedWinapp2Entry {
                name,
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
        if key == "section" {
            entry.section = val.to_string();
        } else if key.starts_with("detectfile") {
            if !val.is_empty() {
                entry.detect_files.push(val.to_string());
            }
        } else if key.starts_with("detect") {
            if !val.is_empty() {
                entry.detect_regs.push(val.to_string());
            }
        } else if key.starts_with("filekey") {
            let parts: Vec<&str> = val.split('|').map(str::trim).collect();
            if parts.len() >= 2 && !parts[0].is_empty() && !parts[1].is_empty() {
                let flag = parts.get(2).map(|s| s.to_ascii_uppercase()).unwrap_or_default();
                let mode = if flag == "REMOVESELF" {
                    FileKeyMode::RemoveSelf
                } else if flag == "RECURSE" {
                    FileKeyMode::Recurse
                } else {
                    FileKeyMode::FilesOnly
                };
                entry.file_keys.push(ParsedFileKey {
                    dir_template: parts[0].to_string(),
                    file_mask: parts[1].to_string(),
                    mode,
                });
            }
        } else if key.starts_with("excludekey") && !val.is_empty() {
            entry.exclude_keys.push(val.to_string());
        }
    }

    if let Some(last) = current {
        entries.push(last);
    }
    entries
}

/// Case-insensitive wildcard matcher supporting `*` and `?`.
pub fn wildcard_match_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().flat_map(|c| c.to_lowercase()).collect();
    let t: Vec<char> = text.chars().flat_map(|c| c.to_lowercase()).collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut match_t) = (None::<usize>, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            match_t = ti;
            pi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            match_t += 1;
            ti = match_t;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn matches_file_mask(mask: &str, file_name: &str) -> bool {
    if mask == "*.*" || mask == "*" {
        return true;
    }
    wildcard_match_ci(mask, file_name)
}

fn expand_env_vars(template: &str) -> Option<String> {
    let mut out = String::with_capacity(template.len() + 32);
    let chars: Vec<char> = template.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '%') {
                let end = i + 1 + rel_end;
                let var: String = chars[i + 1..end].iter().collect();
                let resolved = match var.to_ascii_lowercase().as_str() {
                    "localappdata" => local_app_data().map(|p| p.to_string_lossy().into_owned()),
                    "appdata" => roaming_app_data().map(|p| p.to_string_lossy().into_owned()),
                    "programdata" => Some(program_data().to_string_lossy().into_owned()),
                    "userprofile" => user_profile().map(|p| p.to_string_lossy().into_owned()),
                    "windir" | "systemroot" => Some(windows_dir().to_string_lossy().into_owned()),
                    "systemdrive" => Some(system_drive()),
                    "programfiles" => Some(program_files().to_string_lossy().into_owned()),
                    "programfiles(x86)" => {
                        Some(program_files_x86().to_string_lossy().into_owned())
                    }
                    _ => std::env::var(&var).ok(),
                };
                let value = resolved?;
                out.push_str(value.trim_end_matches(['\\', '/']));
                i = end + 1;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }

    Some(out)
}

/// Expands a Winapp2 directory template that may contain `*` in intermediate or leaf segments.
pub fn expand_glob_dirs(template: &str) -> Vec<PathBuf> {
    let Some(expanded) = expand_env_vars(template) else {
        return Vec::new();
    };
    let normalized = expanded.replace('/', "\\");
    if !normalized.contains('*') && !normalized.contains('?') {
        let p = PathBuf::from(normalized);
        return if p.is_dir() && !is_reparse_or_symlink(&p) {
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
    let start_idx = 1usize;
    if raw_parts[0].len() == 2 && raw_parts[0].ends_with(':') {
        current.push(PathBuf::from(format!("{}\\", raw_parts[0])));
    } else {
        current.push(PathBuf::from(raw_parts[0]));
    }

    for seg in &raw_parts[start_idx..] {
        if current.is_empty() {
            break;
        }
        let has_glob = seg.contains('*') || seg.contains('?');
        let mut next = Vec::new();
        for base in current {
            if !has_glob {
                let child = base.join(seg);
                if child.is_dir() && !is_reparse_or_symlink(&child) {
                    next.push(child);
                }
            } else if let Ok(entries) = fs::read_dir(&base) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if is_reparse_or_symlink(&p) {
                        continue;
                    }
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if !ft.is_dir() {
                        continue;
                    }
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if wildcard_match_ci(seg, &name) {
                        next.push(p);
                    }
                }
            }
        }
        current = next;
    }

    current
}

fn is_path_excluded(path: &Path, excludes: &[&str]) -> bool {
    if excludes.is_empty() {
        return false;
    }
    let lower_full = path.to_string_lossy().to_ascii_lowercase();
    for raw in excludes {
        let ex = raw.trim().to_ascii_lowercase();
        if ex.is_empty() {
            continue;
        }
        if ex.contains('*') || ex.contains('?') {
            for comp in path.components() {
                if let Component::Normal(os) = comp {
                    let seg = os.to_string_lossy();
                    if wildcard_match_ci(&ex, &seg) {
                        return true;
                    }
                }
            }
            if wildcard_match_ci(&ex, &lower_full) {
                return true;
            }
        } else {
            for comp in path.components() {
                if let Component::Normal(os) = comp {
                    let seg = os.to_string_lossy().to_ascii_lowercase();
                    if seg == ex {
                        return true;
                    }
                }
            }
            if ex.contains('\\') && lower_full.contains(&ex) {
                return true;
            }
        }
    }
    false
}

/// Hard safety list appended to every Winapp2 rule so user logins, projects,
/// backups, and extensions can never be deleted even by a broad wildcard.
const GLOBAL_SAFETY_EXCLUDES: &[&str] = &[
    "cookies",
    "login data",
    "bookmarks",
    "local storage",
    "indexeddb",
    "session storage",
    "extensions",
    "codex-runtimes",
    "slcache",
    "opm.db",
];

fn is_entry_excluded(path: &Path, rule_excludes: &[&str]) -> bool {
    is_path_excluded(path, GLOBAL_SAFETY_EXCLUDES) || is_path_excluded(path, rule_excludes)
}

fn collect_rule_files(
    root: &Path,
    rule: &Winapp2Rule,
    out: &mut Vec<(PathBuf, u64)>,
    seen_files: &mut HashSet<String>,
) {
    if !root.is_dir() || is_reparse_or_symlink(root) || is_entry_excluded(root, rule.excludes) {
        return;
    }

    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if is_reparse_or_symlink(&p) || is_entry_excluded(&p, rule.excludes) {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                if matches!(rule.mode, FileKeyMode::Recurse | FileKeyMode::RemoveSelf) {
                    stack.push(p);
                }
            } else if ft.is_file() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !matches_file_mask(rule.file_mask, &name) {
                    continue;
                }
                if rule.check_deletable && !is_file_deletable(&p) {
                    continue;
                }
                let key = path_exclusion_key(&p);
                if seen_files.insert(key) {
                    let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    out.push((p, len));
                }
            }
        }
    }
}

fn remove_empty_subdirs_bottom_up(root: &Path, remove_root: bool, excludes: &[&str]) {
    if !root.is_dir() || is_reparse_or_symlink(root) || is_entry_excluded(root, excludes) {
        return;
    }
    let mut all_dirs = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if is_entry_excluded(&dir, excludes) {
            continue;
        }
        all_dirs.push(dir.clone());
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if is_reparse_or_symlink(&p) || is_entry_excluded(&p, excludes) {
                    continue;
                }
                if let Ok(ft) = entry.file_type() {
                    if ft.is_dir() {
                        stack.push(p);
                    }
                }
            }
        }
    }
    all_dirs.reverse();
    for dir in all_dirs {
        if !remove_root && dir == root {
            continue;
        }
        let _ = fs::remove_dir(&dir);
    }
}

fn scan_group_rules(rules: &[Winapp2Rule]) -> (bool, u64, usize) {
    let mut any_exists = false;
    let mut total_bytes = 0u64;
    let mut total_files = 0usize;
    let mut seen_files = HashSet::new();

    for rule in rules {
        for root in expand_glob_dirs(rule.path_template) {
            any_exists = true;
            let mut matched = Vec::new();
            collect_rule_files(&root, rule, &mut matched, &mut seen_files);
            for (_, len) in matched {
                total_bytes = total_bytes.saturating_add(len);
                total_files = total_files.saturating_add(1);
            }
        }
    }

    (any_exists, total_bytes, total_files)
}

struct Winapp2GroupTweak {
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
    rules: &'static [Winapp2Rule],
    cleanmgr_keys: &'static [&'static str],
    folder_hint: Option<&'static str>,
    hide_when_unavailable: bool,
    reboot_fallback_on_locked: bool,
}

impl Winapp2GroupTweak {
    fn resolve_folder_path(&self) -> Option<PathBuf> {
        if let Some(hint) = self.folder_hint {
            let dirs = expand_glob_dirs(hint);
            if let Some(first) = dirs.into_iter().next() {
                return Some(first);
            }
            if let Some(expanded) = expand_env_vars(hint) {
                let p = PathBuf::from(expanded);
                if p.exists() {
                    return Some(p);
                }
            }
        }
        for rule in self.rules {
            if let Some(first) = expand_glob_dirs(rule.path_template).into_iter().next() {
                return Some(first);
            }
        }
        None
    }
}

impl Tweak for Winapp2GroupTweak {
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
            folder_path: self.resolve_folder_path(),
            safe_for_select_all: self.risk == RiskLevel::Safe,
            recommended_preset: self.recommended_preset,
            hide_when_unavailable: self.hide_when_unavailable,
            reversible: false,
        }
    }

    fn check_status(&self) -> TweakStatus {
        let (any_exists, dir_bytes, dir_files) = scan_group_rules(self.rules);
        let (com_bytes, com_avail) = if self.cleanmgr_keys.is_empty() {
            (0, false)
        } else {
            cleanmgr_com::get_space_used_many(self.cleanmgr_keys)
        };
        let (ext_bytes, ext_files) = crate::tweaks::winapp2_db::extra_bucket_stats(self.id);

        if !any_exists && !com_avail && ext_files == 0 {
            return TweakStatus::Unavailable("Не обнаружено".to_string());
        }

        TweakStatus::Cleanable {
            bytes: dir_bytes
                .saturating_add(com_bytes)
                .saturating_add(ext_bytes),
            files: dir_files.saturating_add(ext_files),
        }
    }

    fn apply(&self) -> Result<ApplyReport, String> {
        self.apply_with_exclusions(&HashSet::new())
    }

    fn apply_with_exclusions(&self, excluded: &HashSet<String>) -> Result<ApplyReport, String> {
        let mut freed_bytes = 0u64;
        let mut deleted_files = 0usize;
        let mut skipped_files = 0usize;
        let mut seen_files = HashSet::new();
        let mut all_roots = Vec::new();

        for rule in self.rules {
            let roots = expand_glob_dirs(rule.path_template);
            for root in roots {
                let mut matched = Vec::new();
                collect_rule_files(&root, rule, &mut matched, &mut seen_files);
                for (path, len) in matched {
                    if !excluded.is_empty() && excluded.contains(&path_exclusion_key(&path)) {
                        continue;
                    }
                    match remove_file_clearing_readonly(&path) {
                        Ok(()) => {
                            freed_bytes = freed_bytes.saturating_add(len);
                            deleted_files = deleted_files.saturating_add(1);
                        }
                        Err(_) => {
                            skipped_files = skipped_files.saturating_add(1);
                        }
                    }
                }
                if matches!(rule.mode, FileKeyMode::RemoveSelf | FileKeyMode::Recurse)
                    && !any_excluded_under_dirs(std::slice::from_ref(&root), excluded)
                {
                    let remove_root = rule.mode == FileKeyMode::RemoveSelf;
                    remove_empty_subdirs_bottom_up(&root, remove_root, rule.excludes);
                }
                all_roots.push(root);
            }
        }

        if !self.cleanmgr_keys.is_empty() && !any_excluded_under_dirs(&all_roots, excluded) {
            if let Ok(com_freed) = cleanmgr_com::purge_handlers(self.cleanmgr_keys) {
                freed_bytes = freed_bytes.saturating_add(com_freed);
            }
        }

        let (ext_freed, ext_del, ext_skip) =
            crate::tweaks::winapp2_db::apply_extra_bucket(self.id, excluded);
        freed_bytes = freed_bytes.saturating_add(ext_freed);
        deleted_files = deleted_files.saturating_add(ext_del);
        skipped_files = skipped_files.saturating_add(ext_skip);

        let mut scheduled_reboot = 0usize;
        if self.reboot_fallback_on_locked && skipped_files > 0 && !all_roots.is_empty() {
            let (_, sched_cnt) = schedule_locked_files_on_reboot(&all_roots, excluded);
            scheduled_reboot = sched_cnt;
        }

        let mut msg = format!(
            "удалено {} ф., освобождено {}",
            deleted_files,
            format_bytes(freed_bytes)
        );
        if scheduled_reboot > 0 {
            msg.push_str(&format!(" (на перезагрузку: {scheduled_reboot})"));
        } else if skipped_files > 0 {
            msg.push_str(&format!(" (пропущено занятых: {skipped_files})"));
        }

        Ok(ApplyReport {
            tweak_id: self.id,
            tweak_name: self.name,
            message: msg,
            freed_bytes,
            skipped_files,
            success: true,
        })
    }

    fn inspect_items(&self) -> Vec<InspectItem> {
        let mut collected: Vec<(&'static str, PathBuf, u64)> = Vec::new();
        let mut seen_files = HashSet::new();

        for rule in self.rules {
            for root in expand_glob_dirs(rule.path_template) {
                let mut matched = Vec::new();
                collect_rule_files(&root, rule, &mut matched, &mut seen_files);
                for (path, len) in matched {
                    collected.push((rule.sub_name, path, len));
                }
            }
        }

        collected.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.1.cmp(&b.1)));
        collected.truncate(MAX_INSPECT_ITEMS);

        let mut items: Vec<InspectItem> = collected
            .into_iter()
            .map(|(sub_name, path, bytes)| {
                let mut item = file_inspect_item(&path, bytes, None);
                item.category = sub_name.to_string();
                item
            })
            .collect();

        let mut seen_keys: HashSet<String> = items.iter().map(|i| i.key.clone()).collect();
        for ext_item in crate::tweaks::winapp2_db::extra_bucket_inspect_items(self.id) {
            if seen_keys.insert(ext_item.key.clone()) {
                items.push(ext_item);
            }
        }
        items.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.title.cmp(&b.title)));
        items.truncate(MAX_INSPECT_ITEMS);

        if !self.cleanmgr_keys.is_empty() {
            let (com_bytes, com_avail) = cleanmgr_com::get_space_used_many(self.cleanmgr_keys);
            if com_avail && com_bytes > 0 {
                items.push(InspectItem {
                    key: format!("winsys:{}", self.id),
                    category: "Хранилище Windows (Winsys)".to_string(),
                    title: self.cleanmgr_keys.join(", "),
                    subtitle: "Официальные COM-обработчики VolumeCaches Windows".to_string(),
                    bytes: com_bytes,
                    note: Some("Winsys".to_string()),
                    toggleable: false,
                });
            }
        }

        items
    }

    fn revert(&self) -> Result<ApplyReport, String> {
        Err("Удалённые временные файлы и кэши нельзя восстановить автоматически.".to_string())
    }
}

// ---------------------------------------------------------------------------
// Embedded Winapp2 + Winsys Rule Catalog (100% self-contained in the .exe)
// ---------------------------------------------------------------------------

const RULES_SERVICE_PROFILES_TEMP: &[Winapp2Rule] = &[
    Winapp2Rule {
        sub_name: "LocalService Temp",
        path_template: r"%WinDir%\ServiceProfiles\LocalService\AppData\Local\Temp",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &["tfsstore"],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: "NetworkService Temp",
        path_template: r"%WinDir%\ServiceProfiles\NetworkService\AppData\Local\Temp",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &["tfsstore"],
        check_deletable: true,
    },
];

const RULES_WINDOWS_STORAGE_EXTRA: &[Winapp2Rule] = &[
    Winapp2Rule {
        sub_name: "System32\\LogFiles\\WMI",
        path_template: r"%WinDir%\System32\LogFiles\WMI",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: "System32\\LogFiles\\setupcln",
        path_template: r"%WinDir%\System32\LogFiles\setupcln",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: "USOShared Logs",
        path_template: r"%ProgramData%\USOShared\Logs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: "Diagnosis ETLLogs",
        path_template: r"%ProgramData%\Microsoft\Diagnosis\ETLLogs",
        file_mask: "*.etl",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: ".NET Assembly Temp",
        path_template: r"%WinDir%\assembly\temp",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: ".NET Assembly Tmp",
        path_template: r"%WinDir%\assembly\tmp",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Windows Widgets WebView2 Cache",
        path_template: r"%LocalAppData%\Packages\MicrosoftWindows.Client.WebExperience_*\LocalState\EBWebView\Default\Cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Windows Widgets Code Cache",
        path_template: r"%LocalAppData%\Packages\MicrosoftWindows.Client.WebExperience_*\LocalState\EBWebView\Default\Code Cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Windows Widgets GPUCache",
        path_template: r"%LocalAppData%\Packages\MicrosoftWindows.Client.WebExperience_*\LocalState\EBWebView\Default\GPUCache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Windows Widgets Dawn & GrShaderCache",
        path_template: r"%LocalAppData%\Packages\MicrosoftWindows.Client.WebExperience_*\LocalState\EBWebView\GrShaderCache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Windows Widgets DawnGraphiteCache",
        path_template: r"%LocalAppData%\Packages\MicrosoftWindows.Client.WebExperience_*\LocalState\EBWebView\Default\DawnGraphiteCache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Windows Widgets DawnWebGPUCache",
        path_template: r"%LocalAppData%\Packages\MicrosoftWindows.Client.WebExperience_*\LocalState\EBWebView\Default\DawnWebGPUCache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Windows Widgets Crashpad",
        path_template: r"%LocalAppData%\Packages\MicrosoftWindows.Client.WebExperience_*\LocalState\EBWebView\Crashpad\reports",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Windows Widgets Service Worker Cache",
        path_template: r"%LocalAppData%\Packages\MicrosoftWindows.Client.WebExperience_*\LocalState\EBWebView\Default\Service Worker\CacheStorage",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Windows Widgets Service Worker Scripts",
        path_template: r"%LocalAppData%\Packages\MicrosoftWindows.Client.WebExperience_*\LocalState\EBWebView\Default\Service Worker\ScriptCache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Windows WER Temp",
        path_template: r"%ProgramData%\Microsoft\Windows\WER\Temp",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: "Power Efficiency Diagnostics",
        path_template: r"%WinDir%\System32",
        file_mask: "energy-report*.html",
        mode: FileKeyMode::FilesOnly,
        excludes: &[],
        check_deletable: true,
    },
];

const RULES_PACKAGE_CACHE: &[Winapp2Rule] = &[Winapp2Rule {
    sub_name: "ProgramData\\Package Cache",
    path_template: r"%ProgramData%\Package Cache",
    file_mask: "*.*",
    mode: FileKeyMode::Recurse,
    excludes: &[],
    check_deletable: true,
}];

const RULES_WINDOWS_WEBCACHE: &[Winapp2Rule] = &[
    Winapp2Rule {
        sub_name: "Windows WebCache",
        path_template: r"%LocalAppData%\Microsoft\Windows\WebCache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: "CryptnetUrlCache",
        path_template: r"%LocalAppData%\Microsoft\Windows\CryptnetUrlCache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: "CryptnetUrlCache (LocalLow)",
        path_template: r"%UserProfile%\AppData\LocalLow\Microsoft\CryptnetUrlCache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: "CryptnetUrlCache (LocalService)",
        path_template: r"%WinDir%\ServiceProfiles\LocalService\AppData\LocalLow\Microsoft\CryptnetUrlCache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: "Edge WebView2 Cache",
        path_template: r"%LocalAppData%\Microsoft\EdgeWebView\User Data\Default\Cache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: "Edge WebView2 Code Cache",
        path_template: r"%LocalAppData%\Microsoft\EdgeWebView\User Data\Default\Code Cache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: "Edge WebView2 GPUCache",
        path_template: r"%LocalAppData%\Microsoft\EdgeWebView\User Data\Default\GPUCache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
];

const RULES_DEV_TOOLS: &[Winapp2Rule] = &[
    Winapp2Rule {
        sub_name: "Gradle Caches",
        path_template: r"%UserProfile%\.gradle\caches",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Gradle Daemon",
        path_template: r"%UserProfile%\.gradle\daemon",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "npm-cache",
        path_template: r"%LocalAppData%\npm-cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "npm-cache (Roaming)",
        path_template: r"%AppData%\npm-cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Yarn Cache",
        path_template: r"%LocalAppData%\Yarn\Cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "pnpm Cache",
        path_template: r"%LocalAppData%\pnpm-cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Electron Cache",
        path_template: r"%LocalAppData%\Electron",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Electron-Builder Download Cache",
        path_template: r"%LocalAppData%\electron-builder\Cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "TypeScript Typings Cache",
        path_template: r"%LocalAppData%\Microsoft\TypeScript",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Qt Framework Cache",
        path_template: r"%LocalAppData%\QtProject",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: ".NET Temporary ASP.NET Files (x86)",
        path_template: r"%WinDir%\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: ".NET Temporary ASP.NET Files (x64)",
        path_template: r"%WinDir%\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: "Visual Studio ComponentModelCache",
        path_template: r"%LocalAppData%\Microsoft\VisualStudio\*\ComponentModelCache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Visual Studio ImageLibrary",
        path_template: r"%LocalAppData%\Microsoft\VisualStudio\*\ImageLibrary",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Visual Studio Templates Cache",
        path_template: r"%LocalAppData%\Microsoft\VisualStudio\*\ProjectTemplatesCache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Visual Studio ItemTemplatesCache",
        path_template: r"%LocalAppData%\Microsoft\VisualStudio\*\ItemTemplatesCache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Cargo Registry Cache",
        path_template: r"%UserProfile%\.cargo\registry\cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "pip Cache",
        path_template: r"%LocalAppData%\pip\cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "uv Cache",
        path_template: r"%LocalAppData%\uv\cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "NuGet v3 Cache",
        path_template: r"%LocalAppData%\NuGet\v3-cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "NuGet Plugins Cache",
        path_template: r"%LocalAppData%\NuGet\plugins-cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "NuGet Packages Cache",
        path_template: r"%UserProfile%\.nuget\packages",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "JetBrains Caches",
        path_template: r"%LocalAppData%\JetBrains\*\caches",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "JetBrains Logs",
        path_template: r"%LocalAppData%\JetBrains\*\log",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Android Studio Caches",
        path_template: r"%LocalAppData%\Google\AndroidStudio*\caches",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Go Build Cache",
        path_template: r"%LocalAppData%\go-build",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Composer Cache",
        path_template: r"%LocalAppData%\Composer\files",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
];

const RULES_NVIDIA_AMD_DRIVERS: &[Winapp2Rule] = &[
    Winapp2Rule {
        sub_name: "NVIDIA App UpdateFramework (ota-artifacts)",
        path_template: r"%ProgramData%\NVIDIA Corporation\NVIDIA App\UpdateFramework\ota-artifacts",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "NVIDIA Downloader",
        path_template: r"%ProgramData%\NVIDIA Corporation\Downloader",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "NVIDIA App Logs",
        path_template: r"%ProgramData%\NVIDIA Corporation\NVIDIA App\Logs",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "NVIDIA App SessionLogs",
        path_template: r"%ProgramData%\NVIDIA Corporation\NVIDIA App\SessionLogs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: "NVIDIA App MessageBus Logs",
        path_template: r"%ProgramData%\NVIDIA Corporation\NVIDIA App\MessageBus",
        file_mask: "*.log",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: "NVIDIA Driver Diagnostics",
        path_template: r"%ProgramData%\NVIDIA Corporation\NVIDIA App\NvDriverDiagnostics",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: "NVIDIA Telemetry",
        path_template: r"%ProgramData%\NVIDIA Corporation\NvTelemetry",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: "NVIDIA FrameView Logs",
        path_template: r"%ProgramData%\NVIDIA Corporation\FrameViewSDK",
        file_mask: "*.log",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: "NVIDIA ShadowPlay Logs",
        path_template: r"%ProgramData%\NVIDIA Corporation\ShadowPlay",
        file_mask: "*.log",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: "NVIDIA App CefCache",
        path_template: r"%LocalAppData%\NVIDIA Corporation\NVIDIA App\CefCache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "NVIDIA Overlay CefCache",
        path_template: r"%LocalAppData%\NVIDIA Corporation\NVIDIA Overlay\CefCache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "NVIDIA App Installer Cache",
        path_template: r"%ProgramData%\NVIDIA Corporation\NVIDIA App\Installer",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "NVIDIA App Local Logs",
        path_template: r"%LocalAppData%\NVIDIA Corporation\NVIDIA App",
        file_mask: "*.log",
        mode: FileKeyMode::FilesOnly,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "NVIDIA Overlay Local Logs",
        path_template: r"%LocalAppData%\NVIDIA Corporation\NVIDIA Overlay",
        file_mask: "*.log",
        mode: FileKeyMode::FilesOnly,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "AMD Installer (C:\\AMD)",
        path_template: r"%SystemDrive%\AMD",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "AMD Logs & Cache",
        path_template: r"%LocalAppData%\AMD\CN",
        file_mask: "*.log",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: "AMD ProgramData Logs",
        path_template: r"%ProgramData%\AMD\Logs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: true,
    },
    Winapp2Rule {
        sub_name: "Intel Driver Logs",
        path_template: r"%SystemDrive%\Intel\Logs",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Intel ShaderCache",
        path_template: r"%ProgramData%\Intel\ShaderCache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
];

const RULES_MULTIMEDIA: &[Winapp2Rule] = &[
    Winapp2Rule {
        sub_name: "CapCut Cache",
        path_template: r"%LocalAppData%\CapCut\User Data\Cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &["projects", "apps", "resources", "mmkv"],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "CapCut CEF Cache",
        path_template: r"%LocalAppData%\CapCut\User Data\CEF",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &["projects", "apps", "resources", "mmkv"],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "CapCut Logs",
        path_template: r"%LocalAppData%\CapCut\User Data\Log",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &["projects", "apps", "resources", "mmkv"],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "OBS Studio Logs",
        path_template: r"%AppData%\obs-studio\logs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "OBS Studio Crashes",
        path_template: r"%AppData%\obs-studio\crashes",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "OBS Studio Profiler Data",
        path_template: r"%AppData%\obs-studio\profiler_data",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "VLC Art Cache",
        path_template: r"%AppData%\vlc\art",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Topaz Labs Logs",
        path_template: r"%ProgramData%\Topaz Labs LLC\*\logs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Topaz Labs Cache",
        path_template: r"%LocalAppData%\Topaz Labs LLC\*\cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "DaVinci Resolve Logs",
        path_template: r"%AppData%\Blackmagic Design\DaVinci Resolve\Support\logs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "DaVinci Resolve Crashes",
        path_template: r"%AppData%\Blackmagic Design\DaVinci Resolve\Support\crash_archive",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Movavi Cache",
        path_template: r"%LocalAppData%\Movavi\*\cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Movavi Logs",
        path_template: r"%LocalAppData%\Movavi\*\logs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Windows Media Player Art Cache",
        path_template: r"%LocalAppData%\Microsoft\Media Player\Art Cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
];

const ADOBE_EXCLUDES: &[&str] = &[
    "*backup*",
    "presets",
    "plugins",
    "plug-ins",
    "settings",
    "slcache",
    "opm.db",
    "actions",
    "brushes",
    "workspaces",
    "styles",
    "swatches",
    "patterns",
];

const RULES_ADOBE: &[Winapp2Rule] = &[
    Winapp2Rule {
        sub_name: "Adobe Media Cache",
        path_template: r"%AppData%\Adobe\Common\Media Cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe Media Cache Files",
        path_template: r"%AppData%\Adobe\Common\Media Cache Files",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe Peak Files",
        path_template: r"%AppData%\Adobe\Common\Peak Files",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe PTX Cache",
        path_template: r"%AppData%\Adobe\Common\PTX",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe Team Projects Cache",
        path_template: r"%AppData%\Adobe\Common\Team Projects Cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe Common Analyzer Cache",
        path_template: r"%AppData%\Adobe\Common\Analyzer Cache Files",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe Common Thumbnail Cache",
        path_template: r"%AppData%\Adobe\Common\Thumbnail Cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe DynamicLinkManager Cache",
        path_template: r"%AppData%\Adobe\dynamiclinkmanager",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe Creative Cloud Logs (ulog_*)",
        path_template: r"%AppData%\Adobe",
        file_mask: "ulog_*.log",
        mode: FileKeyMode::Recurse,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe ACE Config Cache",
        path_template: r"%AppData%\Adobe",
        file_mask: "ACEConfigCache*.lst",
        mode: FileKeyMode::Recurse,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe CrashReporter Logs",
        path_template: r"%AppData%\Adobe\CRLogs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe Local CrashReporter",
        path_template: r"%LocalAppData%\Adobe\CrashReporter",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe CameraRaw Cache",
        path_template: r"%LocalAppData%\Adobe\CameraRaw\Cache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe CameraRaw Cache2",
        path_template: r"%LocalAppData%\Adobe\CameraRaw\Cache2",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe CameraRaw Cache (Roaming)",
        path_template: r"%AppData%\Adobe\CameraRaw\Cache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe CameraRaw GPU Cache",
        path_template: r"%AppData%\Adobe\CameraRaw\GPU",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe Local Cache",
        path_template: r"%LocalAppData%\Adobe\*\Cache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe Local Logs",
        path_template: r"%LocalAppData%\Adobe\*\Logs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe Photoshop Logs",
        path_template: r"%AppData%\Adobe\Adobe Photoshop *\Logs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe UXP Logs",
        path_template: r"%AppData%\Adobe\UXP\Logs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe UXP Cache",
        path_template: r"%AppData%\Adobe\UXP\*\Cache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe UXP WebView2 Cache (1P)",
        path_template: r"%AppData%\Adobe\UXP\PluginsStorage\*\*\WebView\*\*\EBWebView\Default\Cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe UXP WebView2 Cache (Shared)",
        path_template: r"%AppData%\Adobe\UXP\PluginsStorage\*\*\Shared\EBWebView\Default\Cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe UXP WebView2 Code Cache (1P)",
        path_template: r"%AppData%\Adobe\UXP\PluginsStorage\*\*\WebView\*\*\EBWebView\Default\Code Cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe UXP WebView2 Code Cache (Shared)",
        path_template: r"%AppData%\Adobe\UXP\PluginsStorage\*\*\Shared\EBWebView\Default\Code Cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe UXP WebView2 GrShaderCache (1P)",
        path_template: r"%AppData%\Adobe\UXP\PluginsStorage\*\*\WebView\*\*\EBWebView\GrShaderCache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe UXP WebView2 GrShaderCache (Shared)",
        path_template: r"%AppData%\Adobe\UXP\PluginsStorage\*\*\Shared\EBWebView\GrShaderCache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe UXP WebView2 CRX Cache",
        path_template: r"%AppData%\Adobe\UXP\PluginsStorage\*\*\WebView\*\*\EBWebView\component_crx_cache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe UXP WebView2 Subresource Filter",
        path_template: r"%AppData%\Adobe\UXP\PluginsStorage\*\*\WebView\*\*\EBWebView\Subresource Filter",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe UXP WebView2 GPUCache (1P)",
        path_template: r"%AppData%\Adobe\UXP\PluginsStorage\*\*\WebView\*\*\EBWebView\Default\GPUCache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe UXP WebView2 GPUCache (Shared)",
        path_template: r"%AppData%\Adobe\UXP\PluginsStorage\*\*\Shared\EBWebView\Default\GPUCache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe TypeQuest Temp/Logs",
        path_template: r"%AppData%\Adobe\typequest",
        file_mask: "*.log",
        mode: FileKeyMode::Recurse,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Adobe Creative Cloud Logs",
        path_template: r"%LocalAppData%\Adobe\Creative Cloud Libraries\LIBS\*\logs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: ADOBE_EXCLUDES,
        check_deletable: false,
    },
];

const RULES_GAMES_EXTRA: &[Winapp2Rule] = &[
    Winapp2Rule {
        sub_name: "Steam CEF Data",
        path_template: r"%LocalAppData%\Steam\cefdata",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Steam BrowserMetrics",
        path_template: r"%LocalAppData%\Steam\htmlcache",
        file_mask: "BrowserMetrics*.pma",
        mode: FileKeyMode::FilesOnly,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Steam Depot Cache",
        path_template: r"%ProgramFiles(x86)%\Steam\depotcache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "EA App Cache",
        path_template: r"%LocalAppData%\Electronic Arts\EA Desktop\cache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "EA App Logs",
        path_template: r"%LocalAppData%\Electronic Arts\EA Desktop\Logs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Origin Logs",
        path_template: r"%ProgramData%\Origin\Logs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Ubisoft Connect Cache",
        path_template: r"%LocalAppData%\Ubisoft Game Launcher\cache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Ubisoft Connect Logs",
        path_template: r"%LocalAppData%\Ubisoft Game Launcher\logs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Ubisoft Connect Crashes",
        path_template: r"%LocalAppData%\Ubisoft Game Launcher\crashes",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "GOG Galaxy WebCache",
        path_template: r"%ProgramData%\GOG.com\Galaxy\webcache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "GOG Galaxy Logs",
        path_template: r"%ProgramData%\GOG.com\Galaxy\logs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Riot Games Logs",
        path_template: r"%LocalAppData%\Riot Games\*\Logs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Rockstar Launcher Logs",
        path_template: r"%LocalAppData%\Rockstar Games\Launcher\logs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Overwolf Logs",
        path_template: r"%LocalAppData%\Overwolf\Log",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Overwolf BrowserCache",
        path_template: r"%LocalAppData%\Overwolf\BrowserCache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "LDPlayer Logs",
        path_template: r"%AppData%\XuanZhi*\log",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "LDPlayer Cache",
        path_template: r"%LocalAppData%\LDPlayer\cache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Unreal Engine DerivedDataCache",
        path_template: r"%LocalAppData%\UnrealEngine\Common\DerivedDataCache",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &[],
        check_deletable: false,
    },
];

const RULES_UTILITIES: &[Winapp2Rule] = &[
    Winapp2Rule {
        sub_name: "Discord Update Packages",
        path_template: r"%LocalAppData%\Discord\packages",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "UWP TempState",
        path_template: r"%LocalAppData%\Packages\*\TempState",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "UWP AC\\INetCache",
        path_template: r"%LocalAppData%\Packages\*\AC\INetCache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "UWP AC\\Temp",
        path_template: r"%LocalAppData%\Packages\*\AC\Temp",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "OneDrive Logs",
        path_template: r"%LocalAppData%\Microsoft\OneDrive\logs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Office File Cache",
        path_template: r"%LocalAppData%\Microsoft\Office\16.0\OfficeFileCache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Office WebServiceCache",
        path_template: r"%LocalAppData%\Microsoft\Office\16.0\WebServiceCache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Telegram Crash Dumps",
        path_template: r"%AppData%\Telegram Desktop\tdata\dumps",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "TeamViewer Logs",
        path_template: r"%LocalAppData%\TeamViewer\Logs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "qBittorrent Logs",
        path_template: r"%LocalAppData%\qBittorrent\logs",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Shared CEF Cache",
        path_template: r"%LocalAppData%\CEF",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Dr. Web CureIt! Logs",
        path_template: r"%UserProfile%\Doctor Web",
        file_mask: "*.log",
        mode: FileKeyMode::FilesOnly,
        excludes: &["quarantine"],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Windows Photos LocalCache",
        path_template: r"%LocalAppData%\Packages\Microsoft.Windows.Photos_*\LocalCache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Windows Snipping Tool Cache",
        path_template: r"%LocalAppData%\Packages\Microsoft.ScreenSketch_*\LocalCache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Microsoft Xbox App Cache",
        path_template: r"%LocalAppData%\Packages\Microsoft.GamingApp_*\LocalCache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "Xbox Game Bar Cache",
        path_template: r"%LocalAppData%\Packages\Microsoft.XboxGamingOverlay_*\LocalCache",
        file_mask: "*.*",
        mode: FileKeyMode::Recurse,
        excludes: &[],
        check_deletable: false,
    },
];

const RULES_VS_PACKAGES: &[Winapp2Rule] = &[Winapp2Rule {
    sub_name: "Visual Studio Installation Packages",
    path_template: r"%ProgramData%\Microsoft\VisualStudio\Packages",
    file_mask: "*.*",
    mode: FileKeyMode::Recurse,
    excludes: &[],
    check_deletable: true,
}];

const RULES_AI_MODELS_CACHE: &[Winapp2Rule] = &[
    Winapp2Rule {
        sub_name: "CLIP Models Cache",
        path_template: r"%UserProfile%\.cache\clip",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &["codex-runtimes"],
        check_deletable: false,
    },
    Winapp2Rule {
        sub_name: "PyTorch Cache",
        path_template: r"%UserProfile%\.cache\torch",
        file_mask: "*.*",
        mode: FileKeyMode::RemoveSelf,
        excludes: &["codex-runtimes"],
        check_deletable: false,
    },
];

pub fn winapp2_tweaks() -> Vec<Arc<dyn Tweak>> {
    vec![
        // --- System (Winsys + ServiceProfiles) ---
        Arc::new(Winapp2GroupTweak {
            id: "winapp_service_profiles_temp",
            name: "Временные файлы служб (ServiceProfiles Temp)",
            name_en: "Service Profiles Temp Files",
            section: CleanupSection::System,
            recommended_preset: CleanupPreset::Standard,
            risk: RiskLevel::Safe,
            description: "Очищает зависшие временные файлы и огромные старые дампы .dmp системных служб (LocalService\\AppData\\Local\\Temp и NetworkService\\AppData\\Local\\Temp). На многих ПК здесь скапливаются десятки гигабайт.",
            description_en: "Cleans stale temp files and oversized .dmp dumps left by Windows service profiles (LocalService and NetworkService Temp). Often reclaims gigabytes.",
            warning: "Безопасно. Активные файлы, занятые службами прямо сейчас, автоматически пропускаются. Папка TfsStore защищена.",
            warning_en: "Safe. Files currently locked by running services are automatically skipped. TfsStore is excluded.",
            rules: RULES_SERVICE_PROFILES_TEMP,
            cleanmgr_keys: &[],
            folder_hint: Some(r"%WinDir%\ServiceProfiles\LocalService\AppData\Local\Temp"),
            hide_when_unavailable: false,
            reboot_fallback_on_locked: true,
        }),
        Arc::new(Winapp2GroupTweak {
            id: "winapp_windows_storage_extra",
            name: "Хранилище Windows и системные трассировки (Winsys)",
            name_en: "Windows Storage & System Traces (Winsys)",
            section: CleanupSection::System,
            recommended_preset: CleanupPreset::Standard,
            risk: RiskLevel::Safe,
            description: "Дополнительные системные цели из FluentCleaner/Winsys: System32\\LogFiles (WMI, setupcln), USOShared\\Logs, Diagnosis ETLLogs, FontCache (*.dat) и официальные обработчики VolumeCaches (BranchCache, Content Indexer, Offline Pages, Setup/Reset Logs, User file versions).",
            description_en: "Extended FluentCleaner/Winsys targets: System32\\LogFiles (WMI, setupcln), USOShared\\Logs, Diagnosis ETLLogs, FontCache (*.dat), and official VolumeCaches handlers (BranchCache, Content Indexer, Offline Pages, Setup/Reset Logs, User file versions).",
            warning: "Безопасно. Личная папка «Загрузки» намеренно НЕ включена. Занятые системные файлы автоматически пропускаются.",
            warning_en: "Safe. Your Downloads folder is intentionally excluded. Locked active files are skipped.",
            rules: RULES_WINDOWS_STORAGE_EXTRA,
            cleanmgr_keys: &[
                "BranchCache",
                "Content Indexer Cleaner",
                "Offline Pages Files",
                "Setup Log Files",
                "Windows Reset Log Files",
                "User file versions",
            ],
            folder_hint: Some(r"%WinDir%\System32\LogFiles"),
            hide_when_unavailable: false,
            reboot_fallback_on_locked: true,
        }),
        Arc::new(Winapp2GroupTweak {
            id: "winapp_package_cache",
            name: "Кэш установщиков Windows (Package Cache)",
            name_en: "Windows Installer Package Cache",
            section: CleanupSection::System,
            recommended_preset: CleanupPreset::Aggressive,
            risk: RiskLevel::Danger,
            description: "Папка C:\\ProgramData\\Package Cache с кэшированными MSI/EXE-пакетами установщиков Visual C++, Visual Studio и других программ (WiX Burn).",
            description_en: "C:\\ProgramData\\Package Cache holding cached MSI/EXE installer packages for Visual C++, Visual Studio, and WiX Burn applications.",
            warning: "Высокий риск! Удаление пакетов может сломать восстановление (Repair), обновление или штатное удаление Visual C++ и других программ. Выбирается только вручную или в «Агрессивном».",
            warning_en: "High risk! Removing these packages may break Repair, updating, or uninstalling Visual C++ and MSI/Burn apps. Manual or Aggressive preset only.",
            rules: RULES_PACKAGE_CACHE,
            cleanmgr_keys: &[],
            folder_hint: Some(r"%ProgramData%\Package Cache"),
            hide_when_unavailable: true,
            reboot_fallback_on_locked: false,
        }),
        // --- Internet ---
        Arc::new(Winapp2GroupTweak {
            id: "winapp_windows_webcache",
            name: "Кэш WebCache, Cryptnet и WebView2",
            name_en: "WebCache, Cryptnet & WebView2 Cache",
            section: CleanupSection::Internet,
            recommended_preset: CleanupPreset::Standard,
            risk: RiskLevel::Safe,
            description: "Очищает сетевой кэш Windows WebCache, кэш проверки сертификатов CryptnetUrlCache и технический кэш встроенного движка Microsoft Edge WebView2 (Cache, Code Cache, GPUCache).",
            description_en: "Cleans Windows WebCache, CryptnetUrlCache certificate cache, and Microsoft Edge WebView2 technical caches (Cache, Code Cache, GPUCache).",
            warning: "Безопасно. Файлы, занятые открытыми окнами или службами Windows, пропускаются автоматически.",
            warning_en: "Safe. Files currently locked by running apps or Windows services are skipped automatically.",
            rules: RULES_WINDOWS_WEBCACHE,
            cleanmgr_keys: &[],
            folder_hint: Some(r"%LocalAppData%\Microsoft\Windows\WebCache"),
            hide_when_unavailable: true,
            reboot_fallback_on_locked: true,
        }),
        // --- Apps & Games ---
        Arc::new(Winapp2GroupTweak {
            id: "winapp_dev_tools",
            name: "Developer Tools (Gradle, npm, Cargo, VS, JetBrains)",
            name_en: "Developer Tools (Gradle, npm, Cargo, VS, JetBrains)",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Standard,
            risk: RiskLevel::Safe,
            description: "Объединённый скан кэшей средств разработки: Gradle (caches/daemon), npm/Yarn/pnpm, Electron, Visual Studio, Cargo registry, pip/uv, NuGet, JetBrains, Android Studio, Go и Composer. Проекты и исходный код НЕ трогаются.",
            description_en: "Combined developer toolchain cache scan: Gradle (caches/daemon), npm/Yarn/pnpm, Electron, Visual Studio, Cargo registry, pip/uv, NuGet, JetBrains, Android Studio, Go, and Composer. Projects and source code are untouched.",
            warning: "Безопасно. Удалённые пакеты и кэши сборки автоматически скачаются заново при следующей сборке. Нажмите ☰, чтобы исключить нужную папку.",
            warning_en: "Safe. Deleted package caches automatically re-download on next build. Click ☰ to exclude specific caches.",
            rules: RULES_DEV_TOOLS,
            cleanmgr_keys: &[],
            folder_hint: Some(r"%UserProfile%\.gradle\caches"),
            hide_when_unavailable: true,
            reboot_fallback_on_locked: false,
        }),
        Arc::new(Winapp2GroupTweak {
            id: "winapp_nvidia_amd_drivers",
            name: "Пакеты обновлений драйверов (NVIDIA App, AMD, Intel)",
            name_en: "Driver Update Packages (NVIDIA App, AMD, Intel)",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Standard,
            risk: RiskLevel::Safe,
            description: "Удаляет скачанные пакеты обновлений и временные установщики видеодрайверов: NVIDIA App UpdateFramework (только ota-artifacts), NVIDIA Downloader/NV_Cache/Logs, C:\\AMD, Intel Logs/ShaderCache. Установленные драйверы НЕ затрагиваются.",
            description_en: "Removes downloaded GPU update archives and extracted installers: NVIDIA App UpdateFramework (ota-artifacts only), NVIDIA Downloader/NV_Cache/Logs, C:\\AMD, Intel Logs/ShaderCache. Active drivers are untouched.",
            warning: "Безопасно. Служебные папки NVIDIA App (plugins, registry, status) защищены и никогда не удаляются.",
            warning_en: "Safe. NVIDIA App service folders (plugins, registry, status) are protected and never deleted.",
            rules: RULES_NVIDIA_AMD_DRIVERS,
            cleanmgr_keys: &[],
            folder_hint: Some(r"%ProgramData%\NVIDIA Corporation\NVIDIA App\UpdateFramework\ota-artifacts"),
            hide_when_unavailable: true,
            reboot_fallback_on_locked: false,
        }),
        Arc::new(Winapp2GroupTweak {
            id: "winapp_multimedia",
            name: "Мультимедиа (CapCut, OBS, VLC, DaVinci, Movavi)",
            name_en: "Multimedia (CapCut, OBS, VLC, DaVinci, Movavi)",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Standard,
            risk: RiskLevel::Safe,
            description: "Очищает кэш предпросмотра, обложек и логи видеоредакторов и плееров: CapCut (только Cache/CEF/Log), OBS Studio, VLC, Topaz, DaVinci Resolve, Movavi и Windows Media Player.",
            description_en: "Cleans preview caches, artwork, and logs for CapCut (Cache/CEF/Log only), OBS Studio, VLC, Topaz, DaVinci Resolve, Movavi, and Windows Media Player.",
            warning: "Безопасно. Проекты CapCut (Projects), плагины, ресурсы и настройки программ защищены.",
            warning_en: "Safe. CapCut Projects, plugins, resources, and app settings are protected.",
            rules: RULES_MULTIMEDIA,
            cleanmgr_keys: &[],
            folder_hint: Some(r"%LocalAppData%\CapCut\User Data\Cache"),
            hide_when_unavailable: true,
            reboot_fallback_on_locked: false,
        }),
        Arc::new(Winapp2GroupTweak {
            id: "winapp_adobe",
            name: "Adobe (Media Cache, CameraRaw, логи)",
            name_en: "Adobe (Media Cache, CameraRaw, Logs)",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Standard,
            risk: RiskLevel::Safe,
            description: "Очищает Media Cache, Peak Files, PTX, CameraRaw Cache и логи Photoshop / UXP / Creative Cloud.",
            description_en: "Cleans Adobe Media Cache, Peak Files, PTX, CameraRaw Cache, and Photoshop / UXP / Creative Cloud logs.",
            warning: "Безопасно. Пресеты, плагины, резервные копии (*.Backup*), файлы лицензии (SLCache, opm.db) и настройки НЕ удаляются.",
            warning_en: "Safe. Presets, plugins, backups (*.Backup*), licensing files (SLCache, opm.db), and settings are protected.",
            rules: RULES_ADOBE,
            cleanmgr_keys: &[],
            folder_hint: Some(r"%AppData%\Adobe"),
            hide_when_unavailable: true,
            reboot_fallback_on_locked: false,
        }),
        Arc::new(Winapp2GroupTweak {
            id: "winapp_games_extra",
            name: "Игры и лаунчеры (EA, Ubisoft, GOG, Riot, UE, Steam)",
            name_en: "Games & Launchers (EA, Ubisoft, GOG, Riot, UE, Steam)",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Standard,
            risk: RiskLevel::Safe,
            description: "Дополнительные кэши и логи игровых лаунчеров: Steam (cefdata/depotcache), EA App/Origin, Ubisoft Connect, GOG Galaxy, Riot Games, Rockstar, Overwolf, LDPlayer и Unreal Engine DerivedDataCache.",
            description_en: "Extra game launcher caches and logs: Steam (cefdata/depotcache), EA App/Origin, Ubisoft Connect, GOG Galaxy, Riot Games, Rockstar, Overwolf, LDPlayer, and Unreal Engine DerivedDataCache.",
            warning: "Безопасно. Сами игры, сохранения и аккаунты не затрагиваются.",
            warning_en: "Safe. Installed games, save files, and logins are untouched.",
            rules: RULES_GAMES_EXTRA,
            cleanmgr_keys: &[],
            folder_hint: Some(r"%LocalAppData%\Steam\cefdata"),
            hide_when_unavailable: true,
            reboot_fallback_on_locked: false,
        }),
        Arc::new(Winapp2GroupTweak {
            id: "winapp_utilities",
            name: "Утилиты (Discord packages, UWP, OneDrive, Office, Telegram)",
            name_en: "Utilities (Discord packages, UWP, OneDrive, Office, Telegram)",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Standard,
            risk: RiskLevel::Safe,
            description: "Очищает старые пакеты обновлений Discord, временные папки UWP-приложений (TempState, AC\\INetCache, AC\\Temp), логи OneDrive, кэш Office, дампы Telegram, логи TeamViewer/qBittorrent и общий кэш CEF.",
            description_en: "Cleans old Discord update packages, UWP TempState/INetCache/Temp folders, OneDrive logs, Office caches, Telegram crash dumps, TeamViewer/qBittorrent logs, and shared CEF cache.",
            warning: "Безопасно. Личные файлы, переписки, настройки и входы в аккаунты НЕ затрагиваются.",
            warning_en: "Safe. Personal files, chats, settings, and logins are untouched.",
            rules: RULES_UTILITIES,
            cleanmgr_keys: &[],
            folder_hint: Some(r"%LocalAppData%\Discord\packages"),
            hide_when_unavailable: true,
            reboot_fallback_on_locked: false,
        }),
        Arc::new(Winapp2GroupTweak {
            id: "winapp_ai_models_cache",
            name: "Кэш ИИ-моделей (CLIP, PyTorch)",
            name_en: "AI Model Weights Cache (CLIP, PyTorch)",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Aggressive,
            risk: RiskLevel::Caution,
            description: "Очищает скачанные веса моделей в ~/.cache/clip и ~/.cache/torch. Папка codex-runtimes НЕ затрагивается.",
            description_en: "Cleans downloaded model weights in ~/.cache/clip and ~/.cache/torch. codex-runtimes is strictly excluded.",
            warning: "Осторожно! Приложениям придётся заново скачать веса моделей из интернета при следующем запуске. Не отмечается в «Безопасном» и «Стандартном».",
            warning_en: "Caution! Apps will re-download model weights on next run. Excluded from Safe and Standard presets.",
            rules: RULES_AI_MODELS_CACHE,
            cleanmgr_keys: &[],
            folder_hint: Some(r"%UserProfile%\.cache"),
            hide_when_unavailable: true,
            reboot_fallback_on_locked: false,
        }),
        Arc::new(Winapp2GroupTweak {
            id: "winapp_vs_packages",
            name: "Пакеты установки Visual Studio",
            name_en: "Visual Studio Installation Packages",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Aggressive,
            risk: RiskLevel::Danger,
            description: "Кэш скачанных пакетов Visual Studio Installer (C:\\ProgramData\\Microsoft\\VisualStudio\\Packages). Часто занимает несколько гигабайт.",
            description_en: "Cached Visual Studio Installer packages (C:\\ProgramData\\Microsoft\\VisualStudio\\Packages). Often occupies several gigabytes.",
            warning: "Высокий риск! После удаления могут сломаться операции «Изменить», «Восстановить» и «Удалить» в Visual Studio Installer. Выбирается только вручную или в «Агрессивном».",
            warning_en: "High risk! Removing these packages may break Modify, Repair, and Uninstall in Visual Studio Installer. Manual or Aggressive preset only.",
            rules: RULES_VS_PACKAGES,
            cleanmgr_keys: &[],
            folder_hint: Some(r"%ProgramData%\Microsoft\VisualStudio\Packages"),
            hide_when_unavailable: true,
            reboot_fallback_on_locked: false,
        }),
    ]
}

// ---------------------------------------------------------------------------
// Cross-Tab Database Integration (Uninstaller / Smart Uninstall / File KB)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct KnownAppExtraPath {
    pub path: PathBuf,
    pub label: &'static str,
    pub shared_vendor_cache: bool,
}

struct AppPathSignature {
    keywords: &'static [&'static str],
    label: &'static str,
    path_template: &'static str,
    shared_vendor_cache: bool,
}

const APP_PATH_SIGNATURES: &[AppPathSignature] = &[
    AppPathSignature {
        keywords: &["ldplayer", "xuanzhi"],
        label: "LDPlayer / XuanZhi",
        path_template: r"%AppData%\XuanZhi*",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["ldplayer"],
        label: "LDPlayer cache",
        path_template: r"%LocalAppData%\LDPlayer",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["steam"],
        label: "Steam htmlcache",
        path_template: r"%LocalAppData%\Steam\htmlcache",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["steam"],
        label: "Steam cefdata",
        path_template: r"%LocalAppData%\Steam\cefdata",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["steam"],
        label: "Steam depotcache",
        path_template: r"%ProgramFiles(x86)%\Steam\depotcache",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["discord"],
        label: "Discord packages",
        path_template: r"%LocalAppData%\Discord\packages",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["capcut"],
        label: "CapCut Cache",
        path_template: r"%LocalAppData%\CapCut\User Data\Cache",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["capcut"],
        label: "CapCut CEF",
        path_template: r"%LocalAppData%\CapCut\User Data\CEF",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["centbrowser", "cent browser"],
        label: "CentBrowser User Data",
        path_template: r"%LocalAppData%\CentBrowser\User Data",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["mozilla firefox", "firefox"],
        label: "Firefox Profiles",
        path_template: r"%LocalAppData%\Mozilla\Firefox\Profiles",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["google chrome"],
        label: "Chrome User Data",
        path_template: r"%LocalAppData%\Google\Chrome\User Data",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["microsoft edge"],
        label: "Edge User Data",
        path_template: r"%LocalAppData%\Microsoft\Edge\User Data",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["brave"],
        label: "Brave User Data",
        path_template: r"%LocalAppData%\BraveSoftware\Brave-Browser\User Data",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["vivaldi"],
        label: "Vivaldi User Data",
        path_template: r"%LocalAppData%\Vivaldi\User Data",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["yandex"],
        label: "YandexBrowser User Data",
        path_template: r"%LocalAppData%\Yandex\YandexBrowser\User Data",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["opera gx"],
        label: "Opera GX",
        path_template: r"%LocalAppData%\Opera Software\Opera GX Stable",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["opera"],
        label: "Opera",
        path_template: r"%LocalAppData%\Opera Software\Opera Stable",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["nvidia app"],
        label: "NVIDIA App CefCache",
        path_template: r"%LocalAppData%\NVIDIA Corporation\NVIDIA App\CefCache",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["nvidia app", "nvidia graphics driver"],
        label: "NVIDIA UpdateFramework",
        path_template: r"%ProgramData%\NVIDIA Corporation\NVIDIA App\UpdateFramework\ota-artifacts",
        shared_vendor_cache: true,
    },
    AppPathSignature {
        keywords: &["nvidia"],
        label: "NVIDIA LocalLow DXCache",
        path_template: r"%UserProfile%\AppData\LocalLow\NVIDIA\DXCache",
        shared_vendor_cache: true,
    },
    AppPathSignature {
        keywords: &["nvidia"],
        label: "NVIDIA Overlay CefCache",
        path_template: r"%LocalAppData%\NVIDIA Corporation\NVIDIA Overlay\CefCache",
        shared_vendor_cache: true,
    },
    AppPathSignature {
        keywords: &["adobe", "photoshop", "premiere", "after effects", "media encoder"],
        label: "Adobe Media Cache",
        path_template: r"%AppData%\Adobe\Common\Media Cache",
        shared_vendor_cache: true,
    },
    AppPathSignature {
        keywords: &["adobe", "photoshop", "lightroom", "camera raw"],
        label: "Adobe CameraRaw Cache",
        path_template: r"%LocalAppData%\Adobe\CameraRaw\Cache",
        shared_vendor_cache: true,
    },
    AppPathSignature {
        keywords: &["obs studio"],
        label: "OBS Studio Logs",
        path_template: r"%AppData%\obs-studio\logs",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["vlc media player"],
        label: "VLC Art Cache",
        path_template: r"%AppData%\vlc\art",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["topaz"],
        label: "Topaz Labs Cache",
        path_template: r"%LocalAppData%\Topaz Labs LLC\*\cache",
        shared_vendor_cache: true,
    },
    AppPathSignature {
        keywords: &["davinci resolve"],
        label: "DaVinci Resolve Logs",
        path_template: r"%AppData%\Blackmagic Design\DaVinci Resolve\Support\logs",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["movavi"],
        label: "Movavi Cache",
        path_template: r"%LocalAppData%\Movavi\*\cache",
        shared_vendor_cache: true,
    },
    AppPathSignature {
        keywords: &["overwolf"],
        label: "Overwolf BrowserCache",
        path_template: r"%LocalAppData%\Overwolf\BrowserCache",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["ea app", "ea desktop", "electronic arts"],
        label: "EA App Cache",
        path_template: r"%LocalAppData%\Electronic Arts\EA Desktop\cache",
        shared_vendor_cache: true,
    },
    AppPathSignature {
        keywords: &["ubisoft"],
        label: "Ubisoft Connect Cache",
        path_template: r"%LocalAppData%\Ubisoft Game Launcher\cache",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["gog galaxy"],
        label: "GOG Galaxy WebCache",
        path_template: r"%ProgramData%\GOG.com\Galaxy\webcache",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["riot client", "riot games", "valorant", "league of legends"],
        label: "Riot Games Logs",
        path_template: r"%LocalAppData%\Riot Games\*\Logs",
        shared_vendor_cache: true,
    },
    AppPathSignature {
        keywords: &["rockstar games"],
        label: "Rockstar Launcher Logs",
        path_template: r"%LocalAppData%\Rockstar Games\Launcher\logs",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["visual studio"],
        label: "Visual Studio Packages",
        path_template: r"%ProgramData%\Microsoft\VisualStudio\Packages",
        shared_vendor_cache: true,
    },
    AppPathSignature {
        keywords: &["jetbrains", "intellij", "pycharm", "webstorm", "clion", "rider"],
        label: "JetBrains Caches",
        path_template: r"%LocalAppData%\JetBrains\*\caches",
        shared_vendor_cache: true,
    },
    AppPathSignature {
        keywords: &["android studio"],
        label: "Android Studio Caches",
        path_template: r"%LocalAppData%\Google\AndroidStudio*\caches",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["telegram"],
        label: "Telegram Crash Dumps",
        path_template: r"%AppData%\Telegram Desktop\tdata\dumps",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["onedrive"],
        label: "OneDrive Logs",
        path_template: r"%LocalAppData%\Microsoft\OneDrive\logs",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["dr.web", "drweb", "cureit"],
        label: "Dr. Web CureIt! Logs",
        path_template: r"%UserProfile%\Doctor Web",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["qbittorrent"],
        label: "qBittorrent Logs",
        path_template: r"%LocalAppData%\qBittorrent\logs",
        shared_vendor_cache: false,
    },
    AppPathSignature {
        keywords: &["teamviewer"],
        label: "TeamViewer Logs",
        path_template: r"%LocalAppData%\TeamViewer\Logs",
        shared_vendor_cache: false,
    },
];

/// Returns matching existing extra cache/data directories from our embedded Winapp2
/// database for an app (used by Uninstaller & Disk Analyzer Smart Uninstall).
pub fn match_known_app_paths(app_name: &str, publisher: &str) -> Vec<KnownAppExtraPath> {
    let hay = format!("{} {}", app_name, publisher).to_lowercase();
    if hay.trim().is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for sig in APP_PATH_SIGNATURES {
        if !sig.keywords.iter().any(|kw| hay.contains(kw)) {
            continue;
        }
        for dir in expand_glob_dirs(sig.path_template) {
            if seen.insert(path_exclusion_key(&dir)) {
                out.push(KnownAppExtraPath {
                    path: dir,
                    label: sig.label,
                    shared_vendor_cache: sig.shared_vendor_cache,
                });
            }
        }
    }
    out
}

/// Zero-I/O path lookup returning `(category_label, advice, RiskLevel)` for Disk Analyzer's
/// left description panel when hovering folders covered by our Winapp2/Winsys database.
pub fn describe_winapp2_path(
    full_path_lower: &str,
    lang: Language,
) -> Option<(&'static str, &'static str, RiskLevel)> {
    const HINTS: &[(&str, &str, &str, &str, &str, RiskLevel)] = &[
        (
            r"serviceprofiles\localservice\appdata\local\temp",
            "Временные файлы служб (Winapp2)",
            "Service Profile Temp (Winapp2)",
            "Можно безопасно очистить во вкладке «Чистка» → Система и Windows.",
            "Safe to clean via Cleanup → System & Windows.",
            RiskLevel::Safe,
        ),
        (
            r"updateframework\ota-artifacts",
            "Пакеты обновлений NVIDIA App (Winapp2)",
            "NVIDIA App Update Packages (Winapp2)",
            "Скачанные архивы обновлений драйверов — безопасно чистятся в «Чистка» → Приложения и игры.",
            "Downloaded driver update packages — safe to clean in Cleanup → Apps & Games.",
            RiskLevel::Safe,
        ),
        (
            r"\.gradle\caches",
            "Кэш сборки Gradle (Winapp2)",
            "Gradle Build Cache (Winapp2)",
            "Безопасно чистится в «Чистка» → Приложения и игры (Developer Tools).",
            "Safe to clean in Cleanup → Apps & Games (Developer Tools).",
            RiskLevel::Safe,
        ),
        (
            r"\npm-cache",
            "Кэш пакетов npm (Winapp2)",
            "npm Package Cache (Winapp2)",
            "Безопасно чистится в «Чистка» → Приложения и игры (Developer Tools).",
            "Safe to clean in Cleanup → Apps & Games (Developer Tools).",
            RiskLevel::Safe,
        ),
        (
            r"nvidia app\cefcache",
            "Кэш интерфейса NVIDIA App (Winapp2)",
            "NVIDIA App CefCache (Winapp2)",
            "Безопасно чистится в «Чистка» → Приложения и игры.",
            "Safe to clean in Cleanup → Apps & Games.",
            RiskLevel::Safe,
        ),
        (
            r"nvidia overlay\cefcache",
            "Кэш NVIDIA Overlay (Winapp2)",
            "NVIDIA Overlay CefCache (Winapp2)",
            "Безопасно чистится в «Чистка» → Приложения и игры.",
            "Safe to clean in Cleanup → Apps & Games.",
            RiskLevel::Safe,
        ),
        (
            r"locallow\nvidia\dxcache",
            "Кэш шейдеров NVIDIA (Winapp2)",
            "NVIDIA Shader Cache (Winapp2)",
            "Безопасно чистится в «Чистка» → Система и Windows.",
            "Safe to clean in Cleanup → System & Windows.",
            RiskLevel::Safe,
        ),
        (
            r"locallow\nvidia\perdriverversion\dxcache",
            "Кэш шейдеров NVIDIA (Winapp2)",
            "NVIDIA Shader Cache (Winapp2)",
            "Безопасно чистится в «Чистка» → Система и Windows.",
            "Safe to clean in Cleanup → System & Windows.",
            RiskLevel::Safe,
        ),
        (
            r"\windows\assembly\temp",
            "Временные файлы .NET (Winsys)",
            ".NET Assembly Temp (Winsys)",
            "Безопасно чистится в «Чистка» → Система и Windows.",
            "Safe to clean in Cleanup → System & Windows.",
            RiskLevel::Safe,
        ),
        (
            r"\localstate\ebwebview",
            "Кэш виджетов WebView2 (Winapp2)",
            "Widgets WebView2 Cache (Winapp2)",
            "Безопасно чистится в «Чистка» → Система и Windows.",
            "Safe to clean in Cleanup → System & Windows.",
            RiskLevel::Safe,
        ),
        (
            r"capcut\user data\cache",
            "Кэш предпросмотра CapCut (Winapp2)",
            "CapCut Preview Cache (Winapp2)",
            "Безопасно чистится в «Чистка» → Приложения и игры (проекты защищены).",
            "Safe to clean in Cleanup → Apps & Games (projects protected).",
            RiskLevel::Safe,
        ),
        (
            r"centbrowser\user data",
            "Данные CentBrowser (Winapp2)",
            "CentBrowser Profile Data (Winapp2)",
            "Технический кэш безопасно чистится в «Чистка» → Интернет (пароли и куки защищены).",
            "Technical caches are safe to clean in Cleanup → Internet (logins protected).",
            RiskLevel::Caution,
        ),
        (
            r"steam\htmlcache",
            "Кэш браузера Steam (Winapp2)",
            "Steam Browser Cache (Winapp2)",
            "Безопасно чистится в «Чистка» → Приложения и игры.",
            "Safe to clean in Cleanup → Apps & Games.",
            RiskLevel::Safe,
        ),
        (
            r"discord\packages",
            "Пакеты обновлений Discord (Winapp2)",
            "Discord Update Packages (Winapp2)",
            "Безопасно чистится в «Чистка» → Приложения и игры.",
            "Safe to clean in Cleanup → Apps & Games.",
            RiskLevel::Safe,
        ),
        (
            r"locallow\microsoft\cryptneturlcache",
            "Кэш сертификатов Cryptnet (Winapp2)",
            "CryptnetUrlCache (Winapp2)",
            "Безопасно чистится в «Чистка» → Интернет.",
            "Safe to clean in Cleanup → Internet.",
            RiskLevel::Safe,
        ),
        (
            r"programdata\package cache",
            "Кэш установщиков Windows (Package Cache)",
            "Windows Installer Package Cache",
            "Высокий риск! Может сломать восстановление или удаление программ Visual C++ / MSI.",
            "High risk! May break Repair or Uninstall for Visual C++ / MSI apps.",
            RiskLevel::Danger,
        ),
        (
            r"programdata\microsoft\visualstudio\packages",
            "Пакеты установки Visual Studio",
            "Visual Studio Installation Packages",
            "Высокий риск! Может сломать «Изменить / Восстановить / Удалить» в Visual Studio Installer.",
            "High risk! May break Modify / Repair / Uninstall in Visual Studio Installer.",
            RiskLevel::Danger,
        ),
        (
            r"\.cache\clip",
            "Кэш ИИ-модели CLIP (Winapp2)",
            "CLIP AI Model Cache (Winapp2)",
            "Осторожно: после удаления модель придётся скачать заново.",
            "Caution: model weights will need to be re-downloaded.",
            RiskLevel::Caution,
        ),
        (
            r"\.cache\torch",
            "Кэш ИИ-моделей PyTorch (Winapp2)",
            "PyTorch Model Cache (Winapp2)",
            "Осторожно: после удаления веса моделей придётся скачать заново.",
            "Caution: model weights will need to be re-downloaded.",
            RiskLevel::Caution,
        ),
    ];

    for &(needle, cat_ru, cat_en, adv_ru, adv_en, risk) in HINTS {
        if full_path_lower.contains(needle) {
            return Some(match lang {
                Language::Ru => (cat_ru, adv_ru, risk),
                Language::En => (cat_en, adv_en, risk),
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn parses_winapp2_ini_snippet_correctly() {
        let snippet = r#"
; Comment line
[Example App *]
Section=Developer Tools
DetectFile=%LocalAppData%\Example
Detect=HKCU\Software\Example
FileKey1=%LocalAppData%\Example\Cache|*.*|REMOVESELF
FileKey2=%LocalAppData%\Example\Logs|*.log|RECURSE
ExcludeKey1=FILE|%LocalAppData%\Example\Cache\|keep.dat
"#;
        let parsed = parse_winapp2_ini_snippet(snippet);
        assert_eq!(parsed.len(), 1);
        let e = &parsed[0];
        assert_eq!(e.name, "Example App *");
        assert_eq!(e.section, "Developer Tools");
        assert_eq!(e.detect_files.len(), 1);
        assert_eq!(e.detect_regs.len(), 1);
        assert_eq!(e.file_keys.len(), 2);
        assert_eq!(e.file_keys[0].mode, FileKeyMode::RemoveSelf);
        assert_eq!(e.file_keys[1].file_mask, "*.log");
        assert_eq!(e.file_keys[1].mode, FileKeyMode::Recurse);
        assert_eq!(e.exclude_keys.len(), 1);
    }

    #[test]
    fn wildcard_matching_is_case_insensitive() {
        assert!(wildcard_match_ci("Adobe Photoshop *", "adobe photoshop 2026"));
        assert!(wildcard_match_ci("*.etl", "Trace01.ETL"));
        assert!(wildcard_match_ci("*backup*", "UXP.Backup_by_XpucT_PhotoshopApp"));
        assert!(!wildcard_match_ci("*.log", "notes.txt"));
        assert!(!wildcard_match_ci("Adobe Photoshop *", "Adobe Premiere 2026"));
    }

    #[test]
    fn safety_excludes_protect_sensitive_folders() {
        assert!(is_entry_excluded(
            Path::new(r"C:\Users\demo\AppData\Local\CapCut\User Data\Projects\my_video.json"),
            &["projects"]
        ));
        assert!(is_entry_excluded(
            Path::new(r"C:\Users\demo\AppData\Roaming\Adobe\UXP.Backup_by_XpucT_PhotoshopApp\a.dat"),
            ADOBE_EXCLUDES
        ));
        assert!(is_entry_excluded(
            Path::new(r"C:\Users\demo\.cache\codex-runtimes\bin\tool.exe"),
            &[]
        ));
        assert!(is_entry_excluded(
            Path::new(r"C:\Users\demo\AppData\Local\CentBrowser\User Data\Default\Extensions\abc.crx"),
            &[]
        ));
        assert!(is_entry_excluded(
            Path::new(r"C:\ProgramData\NVIDIA Corporation\NVIDIA App\UpdateFramework\plugins\x.dll"),
            &["plugins"]
        ));
        assert!(!is_entry_excluded(
            Path::new(r"C:\ProgramData\NVIDIA Corporation\NVIDIA App\UpdateFramework\ota-artifacts\drv.exe"),
            &["plugins", "registry", "status"]
        ));
    }

    #[test]
    fn winapp2_apply_respects_exclusions_and_removes_empty_dirs() {
        let root = make_temp_dir("trix_winapp2_apply");
        let sub = root.join("nested");
        let excluded_dir = root.join("Projects");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&excluded_dir).unwrap();

        let f_del = sub.join("cache.tmp");
        let f_keep = sub.join("keep.tmp");
        let f_proj = excluded_dir.join("video.proj");
        fs::write(&f_del, vec![1u8; 2048]).unwrap();
        fs::write(&f_keep, vec![2u8; 1024]).unwrap();
        fs::write(&f_proj, vec![3u8; 4096]).unwrap();

        let rule = Winapp2Rule {
            sub_name: "Test",
            path_template: "",
            file_mask: "*.tmp",
            mode: FileKeyMode::RemoveSelf,
            excludes: &["projects"],
            check_deletable: false,
        };

        let mut matched = Vec::new();
        let mut seen = HashSet::new();
        collect_rule_files(&root, &rule, &mut matched, &mut seen);
        assert_eq!(matched.len(), 2);

        let mut excluded = HashSet::new();
        excluded.insert(path_exclusion_key(&f_keep));
        for (p, _) in &matched {
            if !excluded.contains(&path_exclusion_key(p)) {
                remove_file_clearing_readonly(p).unwrap();
            }
        }
        assert!(!f_del.exists());
        assert!(f_keep.exists());
        assert!(f_proj.exists());

        remove_empty_subdirs_bottom_up(&root, false, rule.excludes);
        assert!(sub.exists()); // still holds keep.tmp
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn live_winapp2_scan_audit_readonly() {
        let ext_start = std::time::Instant::now();
        crate::tweaks::winapp2_db::refresh_external_db_scan();
        let ext_ms = ext_start.elapsed().as_millis();

        let all = crate::tweaks::all_tweaks();
        let mut safe_bytes = 0u64;
        let mut std_extra_bytes = 0u64;
        let mut aggr_extra_bytes = 0u64;
        let mut total_db_extra = 0u64;

        println!("\n=== LIVE CLEANUP AUDIT (READ-ONLY) ===");
        println!("  Bundled Winapp2 scan took: {ext_ms} ms");
        for t in &all {
            let m = t.meta();
            assert!(
                !m.name.starts_with("База Winapp"),
                "Unexpected raw DB row: {}",
                m.name
            );
            if m.section == CleanupSection::DiskOptimization
                || m.section == CleanupSection::Registry
            {
                continue;
            }
            let st = t.check_status();
            let b = match st {
                TweakStatus::Cleanable { bytes, .. }
                | TweakStatus::ShortcutsCleanable { bytes, .. } => bytes,
                _ => 0,
            };
            let (db_b, db_f) = crate::tweaks::winapp2_db::extra_bucket_stats(m.id);
            total_db_extra = total_db_extra.saturating_add(db_b);
            match m.recommended_preset {
                CleanupPreset::Safe => safe_bytes = safe_bytes.saturating_add(b),
                CleanupPreset::Standard => std_extra_bytes = std_extra_bytes.saturating_add(b),
                CleanupPreset::Aggressive => aggr_extra_bytes = aggr_extra_bytes.saturating_add(b),
            }
            if b >= 1024 * 1024 || db_f > 0 {
                let db_tag = if db_f > 0 {
                    format!("  [+DB: {} / {}]", format_bytes(db_b), db_f)
                } else {
                    String::new()
                };
                println!(
                    "  [{:?}/{:?}] {:>10}  {} ({}){db_tag}",
                    m.section,
                    m.recommended_preset,
                    format_bytes(b),
                    m.name,
                    m.id
                );
            }
        }
        let std_total = safe_bytes.saturating_add(std_extra_bytes);
        let aggr_total = std_total.saturating_add(aggr_extra_bytes);
        println!(
            "TOTALS -> Safe: {} | Standard: {} | Aggressive: {} | Integrated DB extra: {}",
            format_bytes(safe_bytes),
            format_bytes(std_total),
            format_bytes(aggr_total),
            format_bytes(total_db_extra)
        );
        assert!(std_total >= safe_bytes);
        assert!(aggr_total >= std_total);
    }

    #[test]
    fn matches_known_app_paths_and_describes_winapp2_paths() {
        let _ = match_known_app_paths("LDPlayer 9", "XuanZhi");
        let _ = match_known_app_paths("Visual Studio 2022", "Microsoft");
        let _ = match_known_app_paths("Steam", "Valve");

        let nv = describe_winapp2_path(
            r"c:\programdata\nvidia corporation\nvidia app\updateframework\ota-artifacts\drv",
            Language::Ru,
        )
        .expect("nvidia ota-artifacts hint");
        assert_eq!(nv.2, RiskLevel::Safe);

        let vs = describe_winapp2_path(
            r"c:\programdata\microsoft\visualstudio\packages\pkg1",
            Language::En,
        )
        .expect("vs packages hint");
        assert_eq!(vs.2, RiskLevel::Danger);

        let clip = describe_winapp2_path(r"c:\users\demo\.cache\clip\model.pt", Language::Ru)
            .expect("clip hint");
        assert_eq!(clip.2, RiskLevel::Caution);

        assert!(describe_winapp2_path(r"c:\users\demo\documents\report.docx", Language::Ru).is_none());
    }
}
