use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::tweaks::cleanup::{
    clean_directory_contents_with_exclusions, is_file_deletable, local_app_data,
    path_exclusion_key, program_files_x86, remove_file_clearing_readonly, roaming_app_data,
    scan_directory_entries_filtered, scan_directory_filtered,
};
use crate::tweaks::{
    format_bytes, ApplyReport, CleanupPreset, CleanupSection, InspectItem, RiskLevel, Tweak,
    TweakCategory, TweakMetadata, TweakStatus,
};

fn collect_chromium_cache_dirs(user_data: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if !user_data.exists() {
        return dirs;
    }

    for top in [
        "GrShaderCache",
        "ShaderCache",
        "GraphiteDawnCache",
        "DawnCache",
        "BrowserMetrics",
        "component_crx_cache",
        "extensions_crx_cache",
        "ProvenanceData",
        "Safe Browsing",
    ] {
        let p = user_data.join(top);
        if p.exists() {
            dirs.push(p);
        }
    }
    let crashpad_reports = user_data.join("Crashpad").join("reports");
    if crashpad_reports.exists() {
        dirs.push(crashpad_reports);
    }

    if let Ok(entries) = fs::read_dir(user_data) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "Default" || name.starts_with("Profile ") {
                let cache_data = path.join("Cache").join("Cache_Data");
                if cache_data.exists() {
                    dirs.push(cache_data);
                } else {
                    let legacy_cache = path.join("Cache");
                    if legacy_cache.exists() {
                        dirs.push(legacy_cache);
                    }
                }
                for sub in [
                    "Code Cache",
                    "GPUCache",
                    "GrShaderCache",
                    "ShaderCache",
                    "GraphiteDawnCache",
                    "DawnCache",
                    "DawnGraphiteCache",
                    "DawnWebGPUCache",
                    "Media Cache",
                    "component_crx_cache",
                ] {
                    let p = path.join(sub);
                    if p.exists() {
                        dirs.push(p);
                    }
                }
                for sw_sub in ["CacheStorage", "ScriptCache"] {
                    let p = path.join("Service Worker").join(sw_sub);
                    if p.exists() {
                        dirs.push(p);
                    }
                }
            }
        }
    }

    dirs
}

fn collect_electron_cache_dirs(root: &Path, include_vscode_extras: bool) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if !root.exists() {
        return dirs;
    }

    let cache_data = root.join("Cache").join("Cache_Data");
    if cache_data.exists() {
        dirs.push(cache_data);
    } else {
        let legacy = root.join("Cache");
        if legacy.exists() {
            dirs.push(legacy);
        }
    }

    for sub in [
        "Code Cache",
        "GPUCache",
        "GrShaderCache",
        "ShaderCache",
        "GraphiteDawnCache",
        "DawnCache",
        "DawnGraphiteCache",
        "DawnWebGPUCache",
        "CachedData",
    ] {
        let p = root.join(sub);
        if p.exists() {
            dirs.push(p);
        }
    }
    for sw_sub in ["CacheStorage", "ScriptCache"] {
        let p = root.join("Service Worker").join(sw_sub);
        if p.exists() {
            dirs.push(p);
        }
    }

    let crashpad = root.join("Crashpad").join("reports");
    if crashpad.exists() {
        dirs.push(crashpad);
    }

    if include_vscode_extras {
        for sub in ["CachedExtensionVSIXs", "logs"] {
            let p = root.join(sub);
            if p.exists() {
                dirs.push(p);
            }
        }
    }

    dirs
}

fn collect_firefox_cache_dirs(profiles_root: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if !profiles_root.exists() {
        return dirs;
    }
    if let Ok(entries) = fs::read_dir(profiles_root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let cache = path.join("cache2").join("entries");
                if cache.exists() {
                    dirs.push(cache);
                }
                for sub in [
                    "startupCache",
                    "safebrowsing",
                    "thumbnails",
                    "jumpListCache",
                    "shader-cache",
                ] {
                    let p = path.join(sub);
                    if p.exists() {
                        dirs.push(p);
                    }
                }
            }
        }
    }
    dirs
}

/// Discovers all Steam library roots from the registry / default install path and `libraryfolders.vdf`.
pub(crate) fn discover_steam_library_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut seen = HashSet::new();

    #[cfg(target_os = "windows")]
    {
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
        use winreg::RegKey;

        for (hive, subkey, val_name) in [
            (HKEY_CURRENT_USER, r"Software\Valve\Steam", "SteamPath"),
            (HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath"),
            (HKEY_LOCAL_MACHINE, r"SOFTWARE\Valve\Steam", "InstallPath"),
        ] {
            if let Ok(key) = RegKey::predef(hive).open_subkey_with_flags(subkey, KEY_READ) {
                if let Ok(path_str) = key.get_value::<String, _>(val_name) {
                    let p = PathBuf::from(path_str.replace('/', "\\"));
                    if p.is_dir() && seen.insert(path_exclusion_key(&p)) {
                        roots.push(p);
                    }
                }
            }
        }
    }

    let default_pf = program_files_x86().join("Steam");
    if default_pf.is_dir() && seen.insert(path_exclusion_key(&default_pf)) {
        roots.push(default_pf);
    }

    // Parse steamapps/libraryfolders.vdf from discovered primary Steam installs
    let base_roots = roots.clone();
    for base in base_roots {
        let vdf = base.join("steamapps").join("libraryfolders.vdf");
        let Ok(content) = fs::read_to_string(&vdf) else {
            continue;
        };
        for line in content.lines() {
            let trimmed = line.trim();
            if !trimmed.to_ascii_lowercase().starts_with("\"path\"") {
                continue;
            }
            let parts: Vec<&str> = trimmed.split('"').collect();
            if parts.len() >= 4 {
                let raw_path = parts[3].replace("\\\\", "\\");
                let lib = PathBuf::from(raw_path);
                if lib.is_dir() && seen.insert(path_exclusion_key(&lib)) {
                    roots.push(lib);
                }
            }
        }
    }
    roots
}

fn push_unique_paths(target: &mut Vec<PathBuf>, extra: Vec<PathBuf>) {
    let mut seen: HashSet<String> = target.iter().map(|p| path_exclusion_key(p)).collect();
    for p in extra {
        if seen.insert(path_exclusion_key(&p)) {
            target.push(p);
        }
    }
}

fn find_msix_package_dirs(prefix: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Some(local) = local_app_data() else {
        return found;
    };
    let packages = local.join("Packages");
    let Ok(entries) = fs::read_dir(&packages) else {
        return found;
    };
    let lower_prefix = prefix.to_ascii_lowercase();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name.starts_with(&lower_prefix) && entry.path().is_dir() {
            found.push(entry.path());
        }
    }
    found
}

fn collect_epic_cache_dirs(saved_dir: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if !saved_dir.exists() {
        return dirs;
    }
    if let Ok(entries) = fs::read_dir(saved_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if lower.starts_with("webcache") || lower == "logs" || lower == "crashes" {
                dirs.push(path);
            }
        }
    }
    dirs
}

#[derive(Clone, Copy)]
enum AppCacheKind {
    Chromium(&'static [&'static str]),
    Opera,
    Firefox,
    ElectronRoaming(&'static str, bool),
    Steam,
    EpicGames,
    BattleNet,
    Spotify,
    ChatGptDesktop,
    OpenAiCodexDesktop,
    GitHubCopilot,
    HuggingFaceCache,
}

impl AppCacheKind {
    fn resolve(self) -> (Option<PathBuf>, Vec<PathBuf>) {
        let local = local_app_data();
        let roaming = roaming_app_data();

        match self {
            AppCacheKind::Chromium(rel_parts) => {
                let Some(mut root) = local else {
                    return (None, Vec::new());
                };
                for part in rel_parts {
                    root = root.join(part);
                }
                if !root.exists() {
                    return (None, Vec::new());
                }
                let caches = collect_chromium_cache_dirs(&root);
                (Some(root), caches)
            }
            AppCacheKind::Opera => {
                let mut primary = None;
                let mut caches = Vec::new();
                if let Some(ref l) = local {
                    for variant in ["Opera Stable", "Opera GX Stable"] {
                        let base = l.join("Opera Software").join(variant);
                        if base.exists() {
                            if primary.is_none() {
                                primary = Some(base.clone());
                            }
                            for sub in [
                                PathBuf::from("Cache").join("Cache_Data"),
                                PathBuf::from("Cache"),
                                PathBuf::from("System Cache"),
                                PathBuf::from("Code Cache"),
                                PathBuf::from("GPUCache"),
                            ] {
                                let p = base.join(&sub);
                                if p.exists() {
                                    // Avoid adding parent Cache when Cache/Cache_Data already added
                                    if sub == Path::new("Cache")
                                        && base.join("Cache").join("Cache_Data").exists()
                                    {
                                        continue;
                                    }
                                    caches.push(p);
                                }
                            }
                        }
                    }
                }
                (primary, caches)
            }
            AppCacheKind::Firefox => {
                let mut primary = None;
                let mut caches = Vec::new();
                if let Some(root) = local.map(|p| p.join("Mozilla").join("Firefox").join("Profiles"))
                {
                    if root.exists() {
                        primary = Some(root.clone());
                        caches.extend(collect_firefox_cache_dirs(&root));
                    }
                }
                if let Some(roam_root) =
                    roaming.map(|p| p.join("Mozilla").join("Firefox").join("Profiles"))
                {
                    if roam_root.exists() {
                        if primary.is_none() {
                            primary = Some(roam_root.clone());
                        }
                        if let Ok(entries) = fs::read_dir(&roam_root) {
                            for entry in entries.flatten() {
                                let prof = entry.path();
                                if !prof.is_dir() {
                                    continue;
                                }
                                for rel in [
                                    PathBuf::from("datareporting").join("archived"),
                                    PathBuf::from("crashes").join("events"),
                                ] {
                                    let p = prof.join(rel);
                                    if p.exists() {
                                        caches.push(p);
                                    }
                                }
                            }
                        }
                    }
                }
                (primary, caches)
            }
            AppCacheKind::ElectronRoaming(folder, vscode_extras) => {
                let Some(root) = roaming.map(|p| p.join(folder)) else {
                    return (None, Vec::new());
                };
                if !root.exists() {
                    return (None, Vec::new());
                }
                let caches = collect_electron_cache_dirs(&root, vscode_extras);
                (Some(root), caches)
            }
            AppCacheKind::Steam => {
                let mut primary = None;
                let mut caches = Vec::new();
                if let Some(ref l) = local {
                    let html = l.join("Steam").join("htmlcache");
                    if html.exists() {
                        primary = Some(html.clone());
                        push_unique_paths(&mut caches, collect_electron_cache_dirs(&html, false));
                        push_unique_paths(&mut caches, collect_chromium_cache_dirs(&html));
                    }
                }
                for lib in discover_steam_library_roots() {
                    if primary.is_none() {
                        primary = Some(lib.clone());
                    }
                    let mut extra = Vec::new();
                    for sub in [
                        PathBuf::from("appcache").join("httpcache"),
                        PathBuf::from("logs"),
                        PathBuf::from("dumps"),
                        PathBuf::from("steamapps").join("shadercache"),
                    ] {
                        let p = lib.join(sub);
                        if p.exists() {
                            extra.push(p);
                        }
                    }
                    push_unique_paths(&mut caches, extra);
                }
                (primary, caches)
            }
            AppCacheKind::EpicGames => {
                let Some(saved) = local.map(|p| p.join("EpicGamesLauncher").join("Saved")) else {
                    return (None, Vec::new());
                };
                if !saved.exists() {
                    return (None, Vec::new());
                }
                let caches = collect_epic_cache_dirs(&saved);
                (Some(saved), caches)
            }
            AppCacheKind::BattleNet => {
                let mut primary = None;
                let mut caches = Vec::new();
                if let Some(ref l) = local {
                    let bnet = l.join("Battle.net").join("Cache");
                    if bnet.exists() {
                        primary = Some(bnet.clone());
                        caches.push(bnet);
                    }
                    let tel = l.join("Blizzard Entertainment").join("Telemetry");
                    if tel.exists() {
                        if primary.is_none() {
                            primary = Some(tel.clone());
                        }
                        caches.push(tel);
                    }
                }
                (primary, caches)
            }
            AppCacheKind::Spotify => {
                let Some(root) = local.map(|p| p.join("Spotify")) else {
                    return (None, Vec::new());
                };
                if !root.exists() {
                    return (None, Vec::new());
                }
                let mut caches = Vec::new();
                for sub in ["Data", "Storage"] {
                    let p = root.join(sub);
                    if p.exists() {
                        caches.push(p);
                    }
                }
                (Some(root), caches)
            }
            AppCacheKind::ChatGptDesktop => {
                let mut primary = None;
                let mut caches = Vec::new();
                for pkg in find_msix_package_dirs("OpenAI.ChatGPT-Desktop_") {
                    let chatgpt_dir = pkg.join("LocalCache").join("Roaming").join("ChatGPT");
                    if chatgpt_dir.exists() {
                        if primary.is_none() {
                            primary = Some(chatgpt_dir.clone());
                        }
                        caches.extend(collect_electron_cache_dirs(&chatgpt_dir, false));
                    }
                }
                if let Some(ref r) = roaming {
                    let standalone = r.join("ChatGPT");
                    if standalone.exists() {
                        if primary.is_none() {
                            primary = Some(standalone.clone());
                        }
                        caches.extend(collect_electron_cache_dirs(&standalone, false));
                    }
                }
                (primary, caches)
            }
            AppCacheKind::OpenAiCodexDesktop => {
                let mut primary = None;
                let mut caches = Vec::new();
                for pkg in find_msix_package_dirs("OpenAI.Codex_") {
                    let codex_roaming = pkg.join("LocalCache").join("Roaming").join("Codex");
                    if codex_roaming.exists() {
                        if primary.is_none() {
                            primary = Some(codex_roaming.clone());
                        }
                        caches.extend(collect_electron_cache_dirs(&codex_roaming, false));
                    }
                    let codex_logs = pkg
                        .join("LocalCache")
                        .join("Local")
                        .join("Codex")
                        .join("Logs");
                    if codex_logs.exists() {
                        if primary.is_none() {
                            primary = Some(codex_logs.clone());
                        }
                        caches.push(codex_logs);
                    }
                }
                (primary, caches)
            }
            AppCacheKind::GitHubCopilot => {
                let mut primary = None;
                let mut caches = Vec::new();
                if let Some(ref l) = local {
                    let p = l.join("github-copilot");
                    if p.exists() {
                        primary = Some(p.clone());
                        caches.push(p);
                    }
                }
                if let Some(ref r) = roaming {
                    let p = r.join("github-copilot");
                    if p.exists() {
                        if primary.is_none() {
                            primary = Some(p.clone());
                        }
                        caches.push(p);
                    }
                }
                (primary, caches)
            }
            AppCacheKind::HuggingFaceCache => {
                let Some(profile) = std::env::var_os("USERPROFILE").map(PathBuf::from) else {
                    return (None, Vec::new());
                };
                let hf = profile.join(".cache").join("huggingface");
                if !hf.exists() {
                    return (None, Vec::new());
                }
                (Some(hf.clone()), vec![hf])
            }
        }
    }
}

struct AppCacheTweak {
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
    kind: AppCacheKind,
}

impl Tweak for AppCacheTweak {
    fn meta(&self) -> TweakMetadata {
        let (primary, _) = self.kind.resolve();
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
            folder_path: primary,
            safe_for_select_all: self.risk == RiskLevel::Safe,
            recommended_preset: self.recommended_preset,
            hide_when_unavailable: true,
            reversible: false,
        }
    }

    fn check_status(&self) -> TweakStatus {
        let (primary, caches) = self.kind.resolve();
        let (ext_bytes, ext_files) = crate::tweaks::winapp2_db::extra_bucket_stats(self.id);
        if primary.is_none() && ext_files == 0 {
            return TweakStatus::Unavailable("Не установлено".to_string());
        }
        let mut total_bytes: u64 = 0;
        let mut total_files: usize = 0;
        for dir in caches {
            let (b, f) = scan_directory_filtered(&dir, None);
            total_bytes = total_bytes.saturating_add(b);
            total_files = total_files.saturating_add(f);
        }
        TweakStatus::Cleanable {
            bytes: total_bytes.saturating_add(ext_bytes),
            files: total_files.saturating_add(ext_files),
        }
    }

    fn apply(&self) -> Result<ApplyReport, String> {
        self.apply_with_exclusions(&HashSet::new())
    }

    fn apply_with_exclusions(&self, excluded: &HashSet<String>) -> Result<ApplyReport, String> {
        let (primary, caches) = self.kind.resolve();
        let (_, ext_files) = crate::tweaks::winapp2_db::extra_bucket_stats(self.id);
        if primary.is_none() && ext_files == 0 {
            return Err(format!("{}: приложение не найдено", self.name));
        }
        let mut freed_bytes: u64 = 0;
        let mut deleted_files: usize = 0;
        let mut skipped_files: usize = 0;

        for dir in caches {
            let (f, d, s) = clean_directory_contents_with_exclusions(&dir, None, excluded);
            freed_bytes = freed_bytes.saturating_add(f);
            deleted_files = deleted_files.saturating_add(d);
            skipped_files = skipped_files.saturating_add(s);
        }
        let (ext_freed, ext_del, ext_skip) =
            crate::tweaks::winapp2_db::apply_extra_bucket(self.id, excluded);
        freed_bytes = freed_bytes.saturating_add(ext_freed);
        deleted_files = deleted_files.saturating_add(ext_del);
        skipped_files = skipped_files.saturating_add(ext_skip);

        let mut msg = format!(
            "удалено {} ф., освобождено {}",
            deleted_files,
            format_bytes(freed_bytes)
        );
        if skipped_files > 0 {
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
        let (primary, caches) = self.kind.resolve();
        let mut entries: Vec<(PathBuf, u64, bool)> = Vec::new();
        if primary.is_some() {
            for dir in caches {
                for (p, b) in scan_directory_entries_filtered(&dir, None, false) {
                    let locked = !is_file_deletable(&p);
                    entries.push((p, b, locked));
                }
            }
        }
        entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        entries.truncate(4_000);
        let mut items: Vec<InspectItem> = entries
            .into_iter()
            .map(|(p, b, locked)| {
                let title = p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| p.to_string_lossy().into_owned());
                let category = p
                    .parent()
                    .and_then(|par| par.file_name())
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "Кэш".to_string());
                InspectItem {
                    key: path_exclusion_key(&p),
                    category,
                    title,
                    subtitle: p.to_string_lossy().into_owned(),
                    bytes: b,
                    note: if locked {
                        Some("Занято процессом".to_string())
                    } else {
                        None
                    },
                    toggleable: !locked,
                }
            })
            .collect();
        let mut seen_keys: HashSet<String> = items.iter().map(|i| i.key.clone()).collect();
        for ext_item in crate::tweaks::winapp2_db::extra_bucket_inspect_items(self.id) {
            if seen_keys.insert(ext_item.key.clone()) {
                items.push(ext_item);
            }
        }
        items.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.title.cmp(&b.title)));
        items.truncate(4_000);
        items
    }

    fn revert(&self) -> Result<ApplyReport, String> {
        Err("Удалённый кэш нельзя восстановить автоматически.".to_string())
    }
}

/// Optional Caution tweak cleaning browser History, Favicons, Top Sites, and
/// telemetry databases across detected Chromium/Firefox profiles.
/// STRICTLY NEVER touches `Cookies`, `Login Data`, `Bookmarks`, `places.sqlite`, or `Extensions`.
struct BrowserHistoryTelemetryTweak;

impl BrowserHistoryTelemetryTweak {
    fn collect_targets() -> Vec<(String, PathBuf, u64)> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let local = local_app_data();
        let roaming = roaming_app_data();

        const CHROMIUM_FILES: &[&str] = &[
            "History",
            "History-journal",
            "Visited Links",
            "Top Sites",
            "Top Sites-journal",
            "Favicons",
            "Favicons-journal",
            "Network Action Predictor",
            "Network Action Predictor-journal",
            "Reporting and NEL",
            "Reporting and NEL-journal",
        ];

        let chromium_roots: &[(&str, &[&str])] = &[
            ("Google Chrome", &["Google", "Chrome", "User Data"]),
            ("Microsoft Edge", &["Microsoft", "Edge", "User Data"]),
            ("CentBrowser", &["CentBrowser", "User Data"]),
            ("Brave", &["BraveSoftware", "Brave-Browser", "User Data"]),
            ("Yandex Browser", &["Yandex", "YandexBrowser", "User Data"]),
            ("Vivaldi", &["Vivaldi", "User Data"]),
        ];

        if let Some(ref l) = local {
            for &(browser_name, rel) in chromium_roots {
                let mut root = l.clone();
                for seg in rel {
                    root = root.join(seg);
                }
                if !root.is_dir() {
                    continue;
                }
                if let Ok(entries) = fs::read_dir(&root) {
                    for entry in entries.flatten() {
                        let prof = entry.path();
                        if !prof.is_dir() {
                            continue;
                        }
                        let pname = entry.file_name().to_string_lossy().into_owned();
                        if pname != "Default" && !pname.starts_with("Profile ") {
                            continue;
                        }
                        for &fname in CHROMIUM_FILES {
                            let p = prof.join(fname);
                            if p.is_file() && is_file_deletable(&p) && seen.insert(path_exclusion_key(&p)) {
                                let len = fs::symlink_metadata(&p).map(|m| m.len()).unwrap_or(0);
                                out.push((browser_name.to_string(), p, len));
                            }
                        }
                        let nel = prof.join("Network").join("Reporting and NEL");
                        if nel.is_file() && is_file_deletable(&nel) && seen.insert(path_exclusion_key(&nel)) {
                            let len = fs::symlink_metadata(&nel).map(|m| m.len()).unwrap_or(0);
                            out.push((browser_name.to_string(), nel, len));
                        }
                    }
                }
            }
        }

        // Firefox: ONLY favicons.sqlite / favicons.sqlite-wal (NEVER places.sqlite, which holds bookmarks!)
        if let Some(ref r) = roaming {
            let ff = r.join("Mozilla").join("Firefox").join("Profiles");
            if let Ok(entries) = fs::read_dir(&ff) {
                for entry in entries.flatten() {
                    let prof = entry.path();
                    if !prof.is_dir() {
                        continue;
                    }
                    for fname in ["favicons.sqlite", "favicons.sqlite-wal", "favicons.sqlite-shm"] {
                        let p = prof.join(fname);
                        if p.is_file() && is_file_deletable(&p) && seen.insert(path_exclusion_key(&p)) {
                            let len = fs::symlink_metadata(&p).map(|m| m.len()).unwrap_or(0);
                            out.push(("Mozilla Firefox".to_string(), p, len));
                        }
                    }
                }
            }
        }

        out
    }
}

impl Tweak for BrowserHistoryTelemetryTweak {
    fn meta(&self) -> TweakMetadata {
        TweakMetadata {
            id: "cleanup_browser_history_telemetry",
            name: "История, фавиконки и телеметрия браузеров",
            name_en: "Browser History, Favicons & Telemetry",
            category: TweakCategory::Cleanup,
            section: CleanupSection::Internet,
            risk: RiskLevel::Caution,
            description: "Очищает историю посещений, список частых сайтов, кэш фавиконок и отчёты телеметрии Chrome, Edge, CentBrowser, Brave, Yandex, Vivaldi и Firefox. Пароли, куки, закладки (places.sqlite) и расширения строго защищены.",
            description_en: "Cleans browsing history, Top Sites, favicons cache, and telemetry reports in Chrome, Edge, CentBrowser, Brave, Yandex, Vivaldi, and Firefox. Passwords, cookies, bookmarks (places.sqlite), and extensions are strictly protected.",
            warning: Some("Осторожно! Очистит историю посещений и временно сбросит значки сайтов (фавиконки). Не включается в «Безопасный» и «Стандартный»."),
            warning_en: Some("Caution! Clears browsing history and resets site favicons until revisited. Excluded from Safe and Standard presets."),
            requires: &[],
            conflicts_with: &[],
            folder_path: None,
            safe_for_select_all: false,
            recommended_preset: CleanupPreset::Aggressive,
            hide_when_unavailable: true,
            reversible: false,
        }
    }

    fn check_status(&self) -> TweakStatus {
        let items = Self::collect_targets();
        let (ext_bytes, ext_files) =
            crate::tweaks::winapp2_db::extra_bucket_stats("cleanup_browser_history_telemetry");
        if items.is_empty() && ext_files == 0 {
            return TweakStatus::Unavailable("Не обнаружено".to_string());
        }
        let bytes: u64 = items
            .iter()
            .map(|(_, _, b)| *b)
            .sum::<u64>()
            .saturating_add(ext_bytes);
        TweakStatus::Cleanable {
            bytes,
            files: items.len().saturating_add(ext_files),
        }
    }

    fn apply(&self) -> Result<ApplyReport, String> {
        self.apply_with_exclusions(&HashSet::new())
    }

    fn apply_with_exclusions(&self, excluded: &HashSet<String>) -> Result<ApplyReport, String> {
        let items = Self::collect_targets();
        let mut freed = 0u64;
        let mut deleted = 0usize;
        let mut skipped = 0usize;
        for (_, p, len) in items {
            if !excluded.is_empty() && excluded.contains(&path_exclusion_key(&p)) {
                continue;
            }
            match remove_file_clearing_readonly(&p) {
                Ok(()) => {
                    freed = freed.saturating_add(len);
                    deleted += 1;
                }
                Err(_) => skipped += 1,
            }
        }
        let (ext_freed, ext_del, ext_skip) = crate::tweaks::winapp2_db::apply_extra_bucket(
            "cleanup_browser_history_telemetry",
            excluded,
        );
        freed = freed.saturating_add(ext_freed);
        deleted = deleted.saturating_add(ext_del);
        skipped = skipped.saturating_add(ext_skip);
        let mut msg = format!("удалено {} ф., освобождено {}", deleted, format_bytes(freed));
        if skipped > 0 {
            msg.push_str(&format!(" (пропущено занятых: {skipped})"));
        }
        Ok(ApplyReport {
            tweak_id: "cleanup_browser_history_telemetry",
            tweak_name: "История, фавиконки и телеметрия браузеров",
            message: msg,
            freed_bytes: freed,
            skipped_files: skipped,
            success: true,
        })
    }

    fn inspect_items(&self) -> Vec<InspectItem> {
        let mut items = Self::collect_targets();
        items.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.1.cmp(&b.1)));
        let mut out: Vec<InspectItem> = items
            .into_iter()
            .map(|(cat, p, b)| InspectItem {
                key: path_exclusion_key(&p),
                category: cat,
                title: p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                subtitle: p.to_string_lossy().into_owned(),
                bytes: b,
                note: Some("История / фавиконки".to_string()),
                toggleable: true,
            })
            .collect();
        let mut seen_keys: HashSet<String> = out.iter().map(|i| i.key.clone()).collect();
        for ext_item in crate::tweaks::winapp2_db::extra_bucket_inspect_items(
            "cleanup_browser_history_telemetry",
        ) {
            if seen_keys.insert(ext_item.key.clone()) {
                out.push(ext_item);
            }
        }
        out.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.title.cmp(&b.title)));
        out.truncate(4_000);
        out
    }

    fn revert(&self) -> Result<ApplyReport, String> {
        Err("Удалённую историю браузера нельзя восстановить.".to_string())
    }
}

pub fn app_cache_tweaks() -> Vec<Arc<dyn Tweak>> {
    vec![
        // --- Internet / Browsers ---
        Arc::new(AppCacheTweak {
            id: "cleanup_app_chrome",
            name: "Кэш Google Chrome",
            name_en: "Google Chrome Cache",
            section: CleanupSection::Internet,
            recommended_preset: CleanupPreset::Safe,
            risk: RiskLevel::Safe,
            description: "Очищает технический кэш страниц, Service Worker, метрик, компонентов CRX, Crashpad и шейдеров во всех профилях Chrome. Пароли, закладки, куки, расширения и история НЕ трогаются.",
            description_en: "Cleans page, Service Worker, metrics, CRX component, Crashpad, and GPU shader caches across all Chrome profiles. Passwords, bookmarks, cookies, extensions, and history are untouched.",
            warning: "Безопасно. Для более полной очистки желательно закрыть браузер перед применением.",
            warning_en: "Safe. Close Chrome beforehand so locked cache files can also be removed.",
            kind: AppCacheKind::Chromium(&["Google", "Chrome", "User Data"]),
        }),
        Arc::new(AppCacheTweak {
            id: "cleanup_app_edge",
            name: "Кэш Microsoft Edge",
            name_en: "Microsoft Edge Cache",
            section: CleanupSection::Internet,
            recommended_preset: CleanupPreset::Safe,
            risk: RiskLevel::Safe,
            description: "Очищает технический кэш страниц, Service Worker, BrowserMetrics, component_crx_cache, ProvenanceData и шейдеров во всех профилях Microsoft Edge. Пароли, куки, расширения и история НЕ затрагиваются.",
            description_en: "Cleans page, Service Worker, BrowserMetrics, component_crx_cache, ProvenanceData, and GPU shader caches across all Microsoft Edge profiles. Passwords, cookies, extensions, and history are untouched.",
            warning: "Безопасно. Занятые открытым браузером файлы будут пропущены.",
            warning_en: "Safe. Files locked by a running Edge instance are skipped.",
            kind: AppCacheKind::Chromium(&["Microsoft", "Edge", "User Data"]),
        }),
        Arc::new(AppCacheTweak {
            id: "cleanup_app_centbrowser",
            name: "Кэш CentBrowser",
            name_en: "CentBrowser Cache",
            section: CleanupSection::Internet,
            recommended_preset: CleanupPreset::Standard,
            risk: RiskLevel::Safe,
            description: "Очищает технический кэш страниц, Code Cache, Media Cache, Service Worker, component_crx_cache, Crashpad и GPU-кэш во всех профилях CentBrowser. Пароли, куки, закладки, расширения и история НЕ трогаются.",
            description_en: "Cleans page, Code Cache, Media Cache, Service Worker, component_crx_cache, Crashpad, and GPU caches across all CentBrowser profiles. Passwords, cookies, bookmarks, extensions, and history are untouched.",
            warning: "Безопасно. Для максимальной очистки закройте CentBrowser перед применением.",
            warning_en: "Safe. Close CentBrowser before applying for the most complete cleanup.",
            kind: AppCacheKind::Chromium(&["CentBrowser", "User Data"]),
        }),
        Arc::new(AppCacheTweak {
            id: "cleanup_app_yandex",
            name: "Кэш Яндекс Браузера",
            name_en: "Yandex Browser Cache",
            section: CleanupSection::Internet,
            recommended_preset: CleanupPreset::Safe,
            risk: RiskLevel::Safe,
            description: "Очищает кэш страниц, Service Worker, компонентов и шейдеров во всех профилях Яндекс Браузера без удаления паролей, закладок, расширений и куки.",
            description_en: "Cleans page, Service Worker, component, and shader caches across all Yandex Browser profiles without touching passwords, bookmarks, extensions, or cookies.",
            warning: "Безопасно. Закройте браузер для максимальной очистки.",
            warning_en: "Safe. Close the browser for the most complete cleanup.",
            kind: AppCacheKind::Chromium(&["Yandex", "YandexBrowser", "User Data"]),
        }),
        Arc::new(AppCacheTweak {
            id: "cleanup_app_brave",
            name: "Кэш Brave Browser",
            name_en: "Brave Browser Cache",
            section: CleanupSection::Internet,
            recommended_preset: CleanupPreset::Safe,
            risk: RiskLevel::Safe,
            description: "Очищает технический кэш страниц, Service Worker, компонентов и шейдеров Brave. Пароли, закладки, расширения и сессии не удаляются.",
            description_en: "Cleans Brave page, Service Worker, component, and shader caches. Passwords, bookmarks, extensions, and sessions remain intact.",
            warning: "Безопасно. Закройте Brave перед очисткой, если он открыт.",
            warning_en: "Safe. Close Brave before cleaning if it is running.",
            kind: AppCacheKind::Chromium(&["BraveSoftware", "Brave-Browser", "User Data"]),
        }),
        Arc::new(AppCacheTweak {
            id: "cleanup_app_opera",
            name: "Кэш Opera / Opera GX",
            name_en: "Opera / Opera GX Cache",
            section: CleanupSection::Internet,
            recommended_preset: CleanupPreset::Safe,
            risk: RiskLevel::Safe,
            description: "Очищает технический кэш Opera и Opera GX без удаления паролей, закладок и открытых вкладок.",
            description_en: "Cleans Opera and Opera GX technical caches without removing passwords, bookmarks, or open tabs.",
            warning: "Безопасно. Закройте браузер перед очисткой для лучшего результата.",
            warning_en: "Safe. Close Opera before cleaning for best results.",
            kind: AppCacheKind::Opera,
        }),
        Arc::new(AppCacheTweak {
            id: "cleanup_app_vivaldi",
            name: "Кэш Vivaldi",
            name_en: "Vivaldi Cache",
            section: CleanupSection::Internet,
            recommended_preset: CleanupPreset::Safe,
            risk: RiskLevel::Safe,
            description: "Очищает кэш страниц, Service Worker, компонентов и GPU-кэш Vivaldi. Логины, закладки, расширения и история не затрагиваются.",
            description_en: "Cleans Vivaldi page, Service Worker, component, and GPU caches. Logins, bookmarks, extensions, and history are untouched.",
            warning: "Безопасно. Занятые открытым браузером файлы пропускаются.",
            warning_en: "Safe. Files locked by a running browser are skipped.",
            kind: AppCacheKind::Chromium(&["Vivaldi", "User Data"]),
        }),
        Arc::new(AppCacheTweak {
            id: "cleanup_app_firefox",
            name: "Кэш Mozilla Firefox",
            name_en: "Mozilla Firefox Cache",
            section: CleanupSection::Internet,
            recommended_preset: CleanupPreset::Safe,
            risk: RiskLevel::Safe,
            description: "Очищает cache2\\entries, startupCache, safebrowsing, thumbnails и jumpListCache во всех профилях Firefox. Пароли, куки, расширения и закладки НЕ трогаются.",
            description_en: "Cleans cache2\\entries, startupCache, safebrowsing, thumbnails, and jumpListCache across all Firefox profiles. Passwords, cookies, extensions, and bookmarks are untouched.",
            warning: "Безопасно. Желательно закрыть Firefox перед применением.",
            warning_en: "Safe. Close Firefox beforehand for best results.",
            kind: AppCacheKind::Firefox,
        }),
        // --- Apps & Games ---
        Arc::new(AppCacheTweak {
            id: "cleanup_app_discord",
            name: "Кэш Discord",
            name_en: "Discord Cache",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Safe,
            risk: RiskLevel::Safe,
            description: "Удаляет кэшированные картинки, гифки и скрипты Discord (Cache, Code Cache, GPUCache). Вход в аккаунт и настройки сохраняются.",
            description_en: "Removes cached images, GIFs, and scripts from Discord (Cache, Code Cache, GPUCache). Account login and settings stay intact.",
            warning: "Безопасно. Если Discord открыт, часть файлов может быть занята и пропущена.",
            warning_en: "Safe. Some files may be skipped if Discord is currently open.",
            kind: AppCacheKind::ElectronRoaming("discord", false),
        }),
        Arc::new(AppCacheTweak {
            id: "cleanup_app_steam",
            name: "Кэш Steam",
            name_en: "Steam Cache",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Safe,
            risk: RiskLevel::Safe,
            description: "Очищает кэш встроенного браузера магазина Steam (htmlcache включая Default\\Cache, Code Cache, Service Worker, httpcache), логи и дампы. Игры, сохранения и вход не трогает.",
            description_en: "Cleans Steam's built-in store browser cache (htmlcache including Default\\Cache, Code Cache, Service Worker, httpcache), logs, and crash dumps. Games, saves, and login are untouched.",
            warning: "Безопасно. Закройте Steam перед очисткой, чтобы освободить все файлы кэша.",
            warning_en: "Safe. Close Steam before cleaning to free locked cache files.",
            kind: AppCacheKind::Steam,
        }),
        Arc::new(AppCacheTweak {
            id: "cleanup_app_epic",
            name: "Кэш Epic Games Launcher",
            name_en: "Epic Games Launcher Cache",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Safe,
            risk: RiskLevel::Safe,
            description: "Удаляет веб-кэш магазина (webcache), логи и отчёты о сбоях Epic Games Launcher. Игры и аккаунт не затрагиваются.",
            description_en: "Removes Epic Games Launcher webcache, logs, and crash reports. Games and login stay intact.",
            warning: "Безопасно. Закройте Epic Games Launcher перед очисткой.",
            warning_en: "Safe. Close Epic Games Launcher before cleaning.",
            kind: AppCacheKind::EpicGames,
        }),
        Arc::new(AppCacheTweak {
            id: "cleanup_app_battlenet",
            name: "Кэш Battle.net",
            name_en: "Battle.net Cache",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Safe,
            risk: RiskLevel::Safe,
            description: "Удаляет кэш лаунчера Battle.net и временные файлы телеметрии Blizzard. Игры и вход не затрагиваются.",
            description_en: "Removes Battle.net launcher cache and temporary telemetry files. Games and login remain untouched.",
            warning: "Безопасно. Занятые открытым лаунчером файлы пропускаются.",
            warning_en: "Safe. Files locked by a running launcher are skipped.",
            kind: AppCacheKind::BattleNet,
        }),
        Arc::new(AppCacheTweak {
            id: "cleanup_app_vscode",
            name: "Кэш Visual Studio Code",
            name_en: "Visual Studio Code Cache",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Safe,
            risk: RiskLevel::Safe,
            description: "Очищает технический кэш VS Code (Cache, Code Cache, GPUCache, CachedData, логи). Настройки, проекты и расширения сохраняются.",
            description_en: "Cleans VS Code technical caches (Cache, Code Cache, GPUCache, CachedData, logs). Settings, projects, and extensions stay intact.",
            warning: "Безопасно. При открытом VS Code часть файлов будет пропущена.",
            warning_en: "Safe. Locked files are skipped if VS Code is open.",
            kind: AppCacheKind::ElectronRoaming("Code", true),
        }),
        Arc::new(AppCacheTweak {
            id: "cleanup_app_cursor",
            name: "Кэш Cursor",
            name_en: "Cursor Cache",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Safe,
            risk: RiskLevel::Safe,
            description: "Очищает только технический кэш Cursor (Cache, Code Cache, GPUCache, CachedData, логи). Настройки, аккаунт и чаты не трогает.",
            description_en: "Cleans only Cursor technical caches (Cache, Code Cache, GPUCache, CachedData, logs). Settings, login, and chats stay intact.",
            warning: "Безопасно. Занятые открытым редактором файлы пропускаются.",
            warning_en: "Safe. Locked files are skipped if Cursor is open.",
            kind: AppCacheKind::ElectronRoaming("Cursor", true),
        }),
        Arc::new(AppCacheTweak {
            id: "cleanup_app_antigravity",
            name: "Кэш Antigravity",
            name_en: "Antigravity Cache",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Safe,
            risk: RiskLevel::Safe,
            description: "Очищает только технический кэш интерфейса и шейдеров Antigravity (Cache, Code Cache, GPUCache, GrShaderCache, логи). Диалоги, настройки и вход НЕ трогаются.",
            description_en: "Cleans only Antigravity UI and GPU shader caches (Cache, Code Cache, GPUCache, GrShaderCache, logs). Chats, settings, and login are untouched.",
            warning: "Безопасно. Если Antigravity открыт прямо сейчас, занятые файлы будут пропущены.",
            warning_en: "Safe. Files locked by a running Antigravity instance are skipped.",
            kind: AppCacheKind::ElectronRoaming("Antigravity", true),
        }),
        Arc::new(AppCacheTweak {
            id: "cleanup_app_spotify",
            name: "Кэш Spotify",
            name_en: "Spotify Cache",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Safe,
            risk: RiskLevel::Safe,
            description: "Очищает кэш прослушанных треков и обложек (Spotify\\Data и Storage). Аккаунт и плейлисты не удаляются.",
            description_en: "Cleans streamed track and cover caches (Spotify\\Data and Storage). Account and playlists stay intact.",
            warning: "Безопасно. Загруженные для офлайн-прослушивания треки могут перекачаться заново.",
            warning_en: "Safe. Offline-downloaded tracks may re-download afterwards.",
            kind: AppCacheKind::Spotify,
        }),
        Arc::new(AppCacheTweak {
            id: "cleanup_app_chatgpt",
            name: "Кэш ChatGPT Desktop",
            name_en: "ChatGPT Desktop Cache",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Safe,
            risk: RiskLevel::Safe,
            description: "Очищает только кэш интерфейса и скриптов ChatGPT Desktop (Cache, Code Cache, GPUCache). Аккаунт, сессия и переписки НЕ трогаются.",
            description_en: "Cleans only ChatGPT Desktop UI/script caches (Cache, Code Cache, GPUCache). Login, sessions, and conversations are untouched.",
            warning: "Безопасно. Закройте ChatGPT Desktop перед очисткой, чтобы освободить все файлы.",
            warning_en: "Safe. Close ChatGPT Desktop before cleaning to free locked files.",
            kind: AppCacheKind::ChatGptDesktop,
        }),
        Arc::new(AppCacheTweak {
            id: "cleanup_app_codex",
            name: "Кэш OpenAI Codex Desktop",
            name_en: "OpenAI Codex Desktop Cache",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Safe,
            risk: RiskLevel::Safe,
            description: "Очищает технический кэш, отчёты Crashpad и логи OpenAI Codex (Cache, GPUCache, Crashpad, Logs). Аккаунт, сессии и локальные данные не трогаются.",
            description_en: "Cleans OpenAI Codex technical cache, Crashpad dumps, and logs (Cache, GPUCache, Crashpad, Logs). Login, sessions, and app data stay intact.",
            warning: "Безопасно. Закройте Codex перед очисткой, чтобы освободить занятые файлы.",
            warning_en: "Safe. Close Codex before cleaning to free locked files.",
            kind: AppCacheKind::OpenAiCodexDesktop,
        }),
        Arc::new(AppCacheTweak {
            id: "cleanup_app_copilot",
            name: "Кэш GitHub Copilot",
            name_en: "GitHub Copilot Cache",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Safe,
            risk: RiskLevel::Safe,
            description: "Очищает локальный кэш и временные файлы расширения/агента GitHub Copilot.",
            description_en: "Cleans local cache and temporary files of GitHub Copilot.",
            warning: "Безопасно. Аккаунт и настройки редактора не затрагиваются.",
            warning_en: "Safe. Your account and editor settings remain untouched.",
            kind: AppCacheKind::GitHubCopilot,
        }),
        Arc::new(BrowserHistoryTelemetryTweak),
        Arc::new(AppCacheTweak {
            id: "cleanup_app_huggingface",
            name: "Кэш моделей Hugging Face",
            name_en: "Hugging Face Models Cache",
            section: CleanupSection::AppsAndBrowsers,
            recommended_preset: CleanupPreset::Aggressive,
            risk: RiskLevel::Caution,
            description: "Очищает папку ~/.cache/huggingface со скачанными весами, токенизаторами и кэшем моделей ИИ.",
            description_en: "Cleans ~/.cache/huggingface containing downloaded AI model weights, tokenizers, and hub caches.",
            warning: "Осторожно! Приложениям с локальными ИИ-моделями придётся заново скачать удалённые веса из интернета. Не отмечается в «Безопасном» и «Стандартном».",
            warning_en: "Caution! Apps using local AI models will have to re-download deleted weights from the internet. Excluded from Safe and Standard presets.",
            kind: AppCacheKind::HuggingFaceCache,
        }),
    ]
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
    fn chromium_collector_only_picks_cache_subdirs() {
        let root = make_temp_dir("trix_chromium_test");
        let default_prof = root.join("Default");
        let cache_data = default_prof.join("Cache").join("Cache_Data");
        let media_cache = default_prof.join("Media Cache");
        let sw_cache = default_prof.join("Service Worker").join("CacheStorage");
        let metrics = root.join("BrowserMetrics");
        let crx_cache = root.join("component_crx_cache");
        let cookies_dir = default_prof.join("Network");
        let extensions_dir = default_prof.join("Extensions");
        let local_storage = default_prof.join("Local Storage");
        fs::create_dir_all(&cache_data).unwrap();
        fs::create_dir_all(&media_cache).unwrap();
        fs::create_dir_all(&sw_cache).unwrap();
        fs::create_dir_all(&metrics).unwrap();
        fs::create_dir_all(&crx_cache).unwrap();
        fs::create_dir_all(&cookies_dir).unwrap();
        fs::create_dir_all(&extensions_dir).unwrap();
        fs::create_dir_all(&local_storage).unwrap();

        let collected = collect_chromium_cache_dirs(&root);
        assert!(collected.contains(&cache_data));
        assert!(collected.contains(&media_cache));
        assert!(collected.contains(&sw_cache));
        assert!(collected.contains(&metrics));
        assert!(collected.contains(&crx_cache));
        assert!(!collected.contains(&cookies_dir));
        assert!(!collected.contains(&extensions_dir));
        assert!(!collected.contains(&local_storage));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn firefox_collector_picks_extended_caches_only() {
        let root = make_temp_dir("trix_firefox_test");
        let prof = root.join("abcd.default-release");
        let cache2 = prof.join("cache2").join("entries");
        let startup = prof.join("startupCache");
        let safebrowsing = prof.join("safebrowsing");
        let bookmarks = prof.join("bookmarkbackups");
        fs::create_dir_all(&cache2).unwrap();
        fs::create_dir_all(&startup).unwrap();
        fs::create_dir_all(&safebrowsing).unwrap();
        fs::create_dir_all(&bookmarks).unwrap();

        let collected = collect_firefox_cache_dirs(&root);
        assert!(collected.contains(&cache2));
        assert!(collected.contains(&startup));
        assert!(collected.contains(&safebrowsing));
        assert!(!collected.contains(&bookmarks));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn steam_htmlcache_picks_nested_chromium_default_cache() {
        let html = make_temp_dir("trix_steam_htmlcache_test");
        let nested_cache = html.join("Default").join("Cache").join("Cache_Data");
        let nested_code = html.join("Default").join("Code Cache");
        let top_gpu = html.join("GPUCache");
        fs::create_dir_all(&nested_cache).unwrap();
        fs::create_dir_all(&nested_code).unwrap();
        fs::create_dir_all(&top_gpu).unwrap();

        let mut caches = Vec::new();
        push_unique_paths(&mut caches, collect_electron_cache_dirs(&html, false));
        push_unique_paths(&mut caches, collect_chromium_cache_dirs(&html));
        assert!(caches.contains(&nested_cache));
        assert!(caches.contains(&nested_code));
        assert!(caches.contains(&top_gpu));

        let _ = fs::remove_dir_all(&html);
    }

    #[test]
    fn electron_collector_never_picks_session_storage() {
        let root = make_temp_dir("trix_electron_test");
        let cache = root.join("Cache").join("Cache_Data");
        let gpu = root.join("GPUCache");
        let idb = root.join("IndexedDB");
        let ls = root.join("Local Storage");
        fs::create_dir_all(&cache).unwrap();
        fs::create_dir_all(&gpu).unwrap();
        fs::create_dir_all(&idb).unwrap();
        fs::create_dir_all(&ls).unwrap();

        let collected = collect_electron_cache_dirs(&root, false);
        assert!(collected.contains(&cache));
        assert!(collected.contains(&gpu));
        assert!(!collected.contains(&idb));
        assert!(!collected.contains(&ls));

        let _ = fs::remove_dir_all(&root);
    }
}
