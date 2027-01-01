use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::tweaks::app_caches::discover_steam_library_roots;
use crate::tweaks::cleanup::{
    hidden_command, is_reparse_or_symlink, local_app_data, path_exclusion_key, roaming_app_data,
    system_drive,
};
use crate::tweaks::{
    format_bytes, ApplyReport, CleanupPreset, CleanupSection, InspectItem, RiskLevel, Tweak,
    TweakCategory, TweakMetadata, TweakStatus,
};

pub const HIBERNATION_TWEAK_ID: &str = "roomy_hibernation";
pub const STEAM_UNPLAYED_TWEAK_ID: &str = "roomy_steam_unplayed";
pub const APPDATA_ORPHANS_TWEAK_ID: &str = "roomy_appdata_orphans";

const UNPLAYED_STEAM_DAYS: u64 = 60; // 2+ months
const ORPHAN_APPDATA_DAYS: u64 = 90; // 3+ months
const ORPHAN_MIN_BYTES: u64 = 1024 * 1024; // 1 MB minimum to avoid noisy empty stubs

// ---------------------------------------------------------------------------
// 1. Hibernation file (`hiberfil.sys`) — reversible via `powercfg /h on`
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
fn query_file_size_no_open(path: &Path) -> Option<u64> {
    use core::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    struct Win32FindDataW {
        dw_file_attributes: u32,
        ft_creation_time: FileTime,
        ft_last_access_time: FileTime,
        ft_last_write_time: FileTime,
        n_file_size_high: u32,
        n_file_size_low: u32,
        dw_reserved0: u32,
        dw_reserved1: u32,
        c_file_name: [u16; 260],
        c_alternate_file_name: [u16; 14],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn FindFirstFileW(
            lp_file_name: *const u16,
            lp_find_file_data: *mut Win32FindDataW,
        ) -> *mut c_void;
        fn FindClose(h_find_file: *mut c_void) -> i32;
    }

    // FindFirstFileW reads directory entry metadata ($I30) without opening the locked
    // kernel-owned file (GetFileAttributesExW fails with ERROR_SHARING_VIOLATION on hiberfil.sys).
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut data: Win32FindDataW = unsafe { std::mem::zeroed() };
    let invalid = (-1isize) as *mut c_void;
    let handle = unsafe { FindFirstFileW(wide.as_ptr(), &mut data) };
    if handle.is_null() || handle == invalid {
        return None;
    }
    unsafe {
        let _ = FindClose(handle);
    }
    let size = ((data.n_file_size_high as u64) << 32) | (data.n_file_size_low as u64);
    Some(size)
}

#[cfg(not(target_os = "windows"))]
fn query_file_size_no_open(path: &Path) -> Option<u64> {
    fs::symlink_metadata(path).ok().map(|m| m.len())
}

struct HibernationCleanupTweak;

impl HibernationCleanupTweak {
    fn hiberfil_path() -> PathBuf {
        PathBuf::from(format!("{}\\hiberfil.sys", system_drive()))
    }
}

impl Tweak for HibernationCleanupTweak {
    fn meta(&self) -> TweakMetadata {
        TweakMetadata {
            id: HIBERNATION_TWEAK_ID,
            name: "Файл гибернации (hiberfil.sys)",
            name_en: "Hibernation File (hiberfil.sys)",
            category: TweakCategory::Cleanup,
            section: CleanupSection::BigSavers,
            risk: RiskLevel::Caution,
            description: "Скрытый системный файл размером с часть ОЗУ, который Windows держит для режима гибернации и «Быстрого запуска». Отключается штатной командой powercfg /h off и в любой момент возвращается кнопкой «Откатить».",
            description_en: "Hidden system file sized proportionally to RAM used by Hibernation and Fast Startup. Safely disabled via `powercfg /h off` and fully reversible anytime via Revert.",
            warning: Some("Отключит режим гибернации и «Быстрый запуск» (Fast Startup) Windows — ПК будет запускаться на 2–4 секунды дольше, но всегда начисто. Можно включить обратно кнопкой «Откатить»."),
            warning_en: Some("Disables Hibernation and Windows Fast Startup (boot may take 2–4 seconds longer, always clean). Fully reversible via Revert."),
            requires: &[],
            conflicts_with: &[],
            folder_path: None,
            safe_for_select_all: false,
            recommended_preset: CleanupPreset::Aggressive,
            hide_when_unavailable: false,
            reversible: true,
        }
    }

    fn check_status(&self) -> TweakStatus {
        let p = Self::hiberfil_path();
        match query_file_size_no_open(&p) {
            Some(bytes) if bytes > 0 => TweakStatus::Cleanable { bytes, files: 1 },
            _ => TweakStatus::Applied,
        }
    }

    fn apply(&self) -> Result<ApplyReport, String> {
        let before = query_file_size_no_open(&Self::hiberfil_path()).unwrap_or(0);
        let out = hidden_command("powercfg.exe")
            .args(["/h", "off"])
            .output()
            .map_err(|e| format!("Не удалось запустить powercfg: {e}"))?;
        if !out.status.success() {
            let code = out.status.code().unwrap_or(-1);
            return Err(format!(
                "powercfg /h off завершился с ошибкой (код {code}) — нужны права администратора"
            ));
        }
        let after = query_file_size_no_open(&Self::hiberfil_path()).unwrap_or(0);
        let freed = before.saturating_sub(after);
        Ok(ApplyReport {
            tweak_id: HIBERNATION_TWEAK_ID,
            tweak_name: "Файл гибернации (hiberfil.sys)",
            message: format!(
                "гибернация отключена, освобождено {}",
                format_bytes(freed)
            ),
            freed_bytes: freed,
            skipped_files: 0,
            success: true,
        })
    }

    fn revert(&self) -> Result<ApplyReport, String> {
        let out = hidden_command("powercfg.exe")
            .args(["/h", "on"])
            .output()
            .map_err(|e| format!("Не удалось запустить powercfg: {e}"))?;
        if !out.status.success() {
            let code = out.status.code().unwrap_or(-1);
            return Err(format!("powercfg /h on завершился с ошибкой (код {code})"));
        }
        Ok(ApplyReport {
            tweak_id: HIBERNATION_TWEAK_ID,
            tweak_name: "Файл гибернации (hiberfil.sys)",
            message: "гибернация и Быстрый запуск снова включены (powercfg /h on)".to_string(),
            freed_bytes: 0,
            skipped_files: 0,
            success: true,
        })
    }

    fn inspect_items(&self) -> Vec<InspectItem> {
        let p = Self::hiberfil_path();
        let Some(bytes) = query_file_size_no_open(&p) else {
            return Vec::new();
        };
        if bytes == 0 {
            return Vec::new();
        }
        vec![InspectItem {
            key: "roomy:hiberfil".to_string(),
            category: "Гибернация Windows".to_string(),
            title: "hiberfil.sys".to_string(),
            subtitle: format!(
                "{} — отключается через powercfg /h off (обратимо через «Откатить»)",
                p.display()
            ),
            bytes,
            note: Some("Обратимо".to_string()),
            toggleable: false,
        }]
    }
}

// ---------------------------------------------------------------------------
// 2. Unplayed Steam Games (2+ months) — opens official Steam uninstall dialog
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct SteamGameManifest {
    pub appid: String,
    pub name: String,
    pub size_on_disk: u64,
    pub last_played: u64,
    pub install_path: PathBuf,
}

pub fn parse_steam_acf_manifest(content: &str, library_steamapps: &Path) -> Option<SteamGameManifest> {
    let mut appid = String::new();
    let mut name = String::new();
    let mut installdir = String::new();
    let mut size_on_disk: u64 = 0;
    let mut last_played: u64 = 0;

    for raw in content.lines() {
        let line = raw.trim();
        let parts: Vec<&str> = line.split('"').collect();
        if parts.len() < 4 {
            continue;
        }
        let k = parts[1];
        let v = parts[3];
        match k {
            "appid" if appid.is_empty() => appid = v.to_string(),
            "name" if name.is_empty() => name = v.to_string(),
            "installdir" if installdir.is_empty() => installdir = v.to_string(),
            "SizeOnDisk" => size_on_disk = v.parse::<u64>().unwrap_or(0),
            "LastPlayed" => last_played = v.parse::<u64>().unwrap_or(0),
            _ => {}
        }
    }

    if appid.is_empty() || name.is_empty() || size_on_disk == 0 {
        return None;
    }

    // Skip Steam redistributables & Proton/runtime support tools
    const SKIP_APPIDS: &[&str] = &["228980", "1070560", "1391110", "1628350", "1493710", "1887720"];
    if SKIP_APPIDS.contains(&appid.as_str()) {
        return None;
    }
    let low_name = name.to_ascii_lowercase();
    if low_name.contains("steamworks common")
        || low_name.contains("steam linux runtime")
        || low_name.starts_with("proton ")
    {
        return None;
    }

    let install_path = if installdir.is_empty() {
        library_steamapps.join("common")
    } else {
        library_steamapps.join("common").join(installdir)
    };

    Some(SteamGameManifest {
        appid,
        name,
        size_on_disk,
        last_played,
        install_path,
    })
}

fn scan_unplayed_steam_games() -> Vec<SteamGameManifest> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cutoff = now.saturating_sub(UNPLAYED_STEAM_DAYS * 86_400);
    let mut games = Vec::new();
    let mut seen_ids = HashSet::new();

    for lib in discover_steam_library_roots() {
        let steamapps = lib.join("steamapps");
        let Ok(entries) = fs::read_dir(&steamapps) else {
            continue;
        };
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if !fname.starts_with("appmanifest_") || !fname.ends_with(".acf") {
                continue;
            }
            let Ok(content) = fs::read_to_string(entry.path()) else {
                continue;
            };
            let Some(m) = parse_steam_acf_manifest(&content, &steamapps) else {
                continue;
            };
            if m.size_on_disk < 50 * 1024 * 1024 {
                continue;
            }
            if m.last_played == 0 || m.last_played > cutoff {
                continue;
            }
            if seen_ids.insert(m.appid.clone()) {
                games.push(m);
            }
        }
    }
    games.sort_by(|a, b| b.size_on_disk.cmp(&a.size_on_disk));
    games
}

struct SteamUnplayedGamesTweak;

impl Tweak for SteamUnplayedGamesTweak {
    fn meta(&self) -> TweakMetadata {
        TweakMetadata {
            id: STEAM_UNPLAYED_TWEAK_ID,
            name: "Игры Steam, в которые давно не играли (2+ мес.)",
            name_en: "Unplayed Steam Games (2+ months)",
            category: TweakCategory::Cleanup,
            section: CleanupSection::BigSavers,
            risk: RiskLevel::Caution,
            description: "Находит установленные игры во всех библиотеках Steam, которые не запускались более 2 месяцев. Нажмите ☰, чтобы просмотреть список игр и отметить ненужные. Удаление запускается безопасно через штатное окно Steam (steam://uninstall/...).",
            description_en: "Finds installed games across all Steam libraries not played for 2+ months. Click ☰ to review the list and pick games to remove. Uninstallation opens safely via Steam's built-in dialog (steam://uninstall/...).",
            warning: Some("На ваше усмотрение! Файлы игр НЕ удаляются в обход Steam — программа лишь откроет штатное подтверждение удаления в Steam для отмеченных игр. Вы всегда сможете скачать их снова."),
            warning_en: Some("Review before acting! Game files are NEVER deleted behind Steam's back — this opens Steam's official uninstall confirmation for checked games. You can re-download them anytime."),
            requires: &[],
            conflicts_with: &[],
            folder_path: discover_steam_library_roots().into_iter().next(),
            safe_for_select_all: false,
            recommended_preset: CleanupPreset::Aggressive,
            hide_when_unavailable: true,
            reversible: false,
        }
    }

    fn check_status(&self) -> TweakStatus {
        let games = scan_unplayed_steam_games();
        if games.is_empty() {
            return TweakStatus::Unavailable("Не найдено".to_string());
        }
        let bytes: u64 = games.iter().map(|g| g.size_on_disk).sum();
        TweakStatus::Cleanable {
            bytes,
            files: games.len(),
        }
    }

    fn apply(&self) -> Result<ApplyReport, String> {
        self.apply_with_exclusions(&HashSet::new())
    }

    fn apply_with_exclusions(&self, excluded: &HashSet<String>) -> Result<ApplyReport, String> {
        let games = scan_unplayed_steam_games();
        let chosen: Vec<SteamGameManifest> = games
            .into_iter()
            .filter(|g| !excluded.contains(&format!("steam_game:{}", g.appid)))
            .collect();
        if chosen.is_empty() {
            return Ok(ApplyReport {
                tweak_id: STEAM_UNPLAYED_TWEAK_ID,
                tweak_name: "Игры Steam (2+ мес.)",
                message: "все игры исключены из списка".to_string(),
                freed_bytes: 0,
                skipped_files: 0,
                success: true,
            });
        }
        // Launch official Steam uninstall URI for up to 5 games cleanly (never blind rm -rf!)
        let mut launched = 0usize;
        for g in chosen.iter().take(5) {
            let uri = format!("steam://uninstall/{}", g.appid);
            if hidden_command("cmd").args(["/c", "start", "", &uri]).spawn().is_ok() {
                launched += 1;
            }
        }
        let msg = if chosen.len() > 5 {
            format!(
                "открыто окон удаления Steam: {launched} (ещё {} выберите через ☰)",
                chosen.len() - 5
            )
        } else {
            format!("открыто подтверждение удаления в Steam ({launched} игр)")
        };
        Ok(ApplyReport {
            tweak_id: STEAM_UNPLAYED_TWEAK_ID,
            tweak_name: "Игры Steam (2+ мес.)",
            message: msg,
            freed_bytes: 0,
            skipped_files: 0,
            success: true,
        })
    }

    fn inspect_items(&self) -> Vec<InspectItem> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        scan_unplayed_steam_games()
            .into_iter()
            .map(|g| {
                let months = now.saturating_sub(g.last_played) / (30 * 86_400);
                InspectItem {
                    key: format!("steam_game:{}", g.appid),
                    category: format!("Steam (~{} мес. назад)", months.max(2)),
                    title: g.name,
                    subtitle: format!("AppID {} • {}", g.appid, g.install_path.display()),
                    bytes: g.size_on_disk,
                    note: Some("Через Steam".to_string()),
                    toggleable: true,
                }
            })
            .collect()
    }

    fn revert(&self) -> Result<ApplyReport, String> {
        Err("Удалённые игры можно скачать заново в библиотеке Steam.".to_string())
    }
}

// ---------------------------------------------------------------------------
// 3. Stale Orphan AppData Folders (3+ months untouched, not installed)
// ---------------------------------------------------------------------------

const APPDATA_SYSTEM_AND_SHARED_WHITELIST: &[&str] = &[
    "microsoft",
    "windows",
    "packages",
    "temp",
    "crashdumps",
    "d3dscache",
    "elevateddiagnostics",
    "connecteddevicesplatform",
    "comms",
    "peerdistrepub",
    "placeholdertilelogofolder",
    "publishers",
    "virtualstore",
    "programs",
    "low",
    "identities",
    "history",
    "cache",
    "squirreltemp",
    "cef",
    "nvidia",
    "nvidia corporation",
    "amd",
    "ati",
    "intel",
    "realtek",
    "google",
    "mozilla",
    "adobe",
    "apple computer",
    "valve",
    "steam",
    "discord",
    "telegram desktop",
    "jetbrains",
    "nuget",
    "pip",
    "uv",
    "npm-cache",
    "yarn",
    "pnpm",
    "pnpm-cache",
    "electron",
    "electron-builder",
    "go-build",
    "python",
    "github-copilot",
    "openai",
    "anthropic",
    "cursor",
    "antigravity",
    "code",
    "centbrowser",
    "opera software",
    "bravesoftware",
    "vivaldi",
    "yandex",
    "obs-studio",
    "vlc",
    "capcut",
    "topaz labs llc",
    "blackmagic design",
    "movavi",
    "epicgameslauncher",
    "battle.net",
    "blizzard entertainment",
    "electronic arts",
    "ubisoft game launcher",
    "riot games",
    "rockstar games",
    "overwolf",
    "spotify",
    "qbittorrent",
    "teamviewer",
    "winrar",
    "7-zip",
    "trixwintweaker",
    "dxgi",
    "glcache",
    "dxcache",
    "fontconfig",
    "gtk-3.0",
    "qtproject",
];

fn normalize_match_token(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn measure_dir_size_and_latest_mtime(root: &Path) -> (u64, u64) {
    let mut total_bytes = 0u64;
    let mut newest_secs = fs::symlink_metadata(root)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut visited = 0usize;
    let mut stack: Vec<(PathBuf, u8)> = vec![(root.to_path_buf(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > 4_000 {
                return (total_bytes, newest_secs);
            }
            let p = entry.path();
            if is_reparse_or_symlink(&p) {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if let Ok(mod_t) = meta.modified() {
                if let Ok(dur) = mod_t.duration_since(UNIX_EPOCH) {
                    newest_secs = newest_secs.max(dur.as_secs());
                }
            }
            if meta.is_dir() {
                if depth < 4 {
                    stack.push((p, depth + 1));
                }
            } else if meta.is_file() {
                total_bytes = total_bytes.saturating_add(meta.len());
            }
        }
    }
    (total_bytes, newest_secs)
}

#[derive(Debug, Clone)]
struct AppDataOrphan {
    name: String,
    scope: &'static str,
    path: PathBuf,
    bytes: u64,
    age_months: u64,
}

fn scan_appdata_orphans() -> Vec<AppDataOrphan> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cutoff = now.saturating_sub(ORPHAN_APPDATA_DAYS * 86_400);

    // Build normalized tokens from ALL installed applications (reusing our Uninstaller inventory!)
    let apps = crate::uninstaller::scan_installed_apps();
    let mut installed_tokens: Vec<String> = Vec::with_capacity(apps.len() * 3);
    for app in &apps {
        if app.is_leftover_only {
            continue;
        }
        for raw in [
            Some(app.name.as_str()),
            Some(app.publisher.as_str()),
            app.install_location
                .as_ref()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str()),
        ]
        .into_iter()
        .flatten()
        {
            let tok = normalize_match_token(raw);
            if tok.len() >= 3 {
                installed_tokens.push(tok);
            }
        }
    }

    let mut roots: Vec<(&'static str, PathBuf)> = Vec::new();
    if let Some(l) = local_app_data() {
        roots.push(("AppData\\Local", l));
    }
    if let Some(r) = roaming_app_data() {
        roots.push(("AppData\\Roaming", r));
    }

    let mut orphans = Vec::new();
    for (scope, root) in roots {
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_dir() || is_reparse_or_symlink(&p) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let low = name.to_ascii_lowercase();
            if low.starts_with('.')
                || low.starts_with('@')
                || low.starts_with('{')
                || APPDATA_SYSTEM_AND_SHARED_WHITELIST.contains(&low.as_str())
            {
                continue;
            }
            let dir_tok = normalize_match_token(&name);
            if dir_tok.len() < 3 {
                continue;
            }
            let matched_installed = installed_tokens.iter().any(|tok| {
                tok == &dir_tok
                    || (dir_tok.len() >= 5 && tok.contains(&dir_tok))
                    || (tok.len() >= 5 && dir_tok.contains(tok))
            });
            if matched_installed {
                continue;
            }

            let (bytes, newest_mtime) = measure_dir_size_and_latest_mtime(&p);
            if bytes < ORPHAN_MIN_BYTES || newest_mtime == 0 || newest_mtime > cutoff {
                continue;
            }
            let age_months = (now.saturating_sub(newest_mtime) / (30 * 86_400)).max(3);
            orphans.push(AppDataOrphan {
                name,
                scope,
                path: p,
                bytes,
                age_months,
            });
        }
    }

    orphans.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    orphans
}

#[cfg(target_os = "windows")]
fn move_path_to_recycle_bin(path: &Path) -> bool {
    use core::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    const FO_DELETE: u32 = 3;
    const FOF_SILENT: u16 = 0x0004;
    const FOF_NOCONFIRMATION: u16 = 0x0010;
    const FOF_ALLOWUNDO: u16 = 0x0040;
    const FOF_NOERRORUI: u16 = 0x0400;

    #[repr(C)]
    struct ShFileOpStructW {
        hwnd: *mut c_void,
        w_func: u32,
        p_from: *const u16,
        p_to: *const u16,
        f_flags: u16,
        f_any_operations_aborted: i32,
        h_name_mappings: *mut c_void,
        lpsz_progress_title: *const u16,
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHFileOperationW(lp_file_op: *mut ShFileOpStructW) -> i32;
    }

    let mut from: Vec<u16> = path.as_os_str().encode_wide().collect();
    from.push(0);
    from.push(0);
    let mut op = ShFileOpStructW {
        hwnd: ptr::null_mut(),
        w_func: FO_DELETE,
        p_from: from.as_ptr(),
        p_to: ptr::null(),
        f_flags: FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI,
        f_any_operations_aborted: 0,
        h_name_mappings: ptr::null_mut(),
        lpsz_progress_title: ptr::null(),
    };
    let res = unsafe { SHFileOperationW(&mut op) };
    res == 0 && op.f_any_operations_aborted == 0 && !path.exists()
}

#[cfg(not(target_os = "windows"))]
fn move_path_to_recycle_bin(_path: &Path) -> bool {
    false
}

struct AppDataOrphansTweak;

impl Tweak for AppDataOrphansTweak {
    fn meta(&self) -> TweakMetadata {
        TweakMetadata {
            id: APPDATA_ORPHANS_TWEAK_ID,
            name: "Остатки удалённых программ в AppData (3+ мес.)",
            name_en: "Stale AppData Leftovers (3+ months)",
            category: TweakCategory::Cleanup,
            section: CleanupSection::BigSavers,
            risk: RiskLevel::Caution,
            description: "Находит папки в AppData\\Local и AppData\\Roaming (>1 МБ), которые не связаны ни с одной установленной программой и не изменялись более 3 месяцев. Системные папки Windows, драйверы и крупные вендоры защищены белым списком.",
            description_en: "Finds folders in AppData\\Local and AppData\\Roaming (>1 MB) not linked to any installed app and untouched for 3+ months. Windows, drivers, and major vendor folders are whitelisted.",
            warning: Some("На ваше усмотрение! Портативные программы или старые игры иногда хранят здесь сохранения и настройки. Обязательно проверьте список ☰ перед очисткой — удаление идёт безопасно в Корзину."),
            warning_en: Some("Review carefully! Portable apps or older games may keep saves/settings here. Always inspect the ☰ list first — selected folders are moved safely to the Recycle Bin."),
            requires: &[],
            conflicts_with: &[],
            folder_path: roaming_app_data(),
            safe_for_select_all: false,
            recommended_preset: CleanupPreset::Aggressive,
            hide_when_unavailable: true,
            reversible: false,
        }
    }

    fn check_status(&self) -> TweakStatus {
        let orphans = scan_appdata_orphans();
        if orphans.is_empty() {
            return TweakStatus::Unavailable("Не найдено".to_string());
        }
        let bytes: u64 = orphans.iter().map(|o| o.bytes).sum();
        TweakStatus::Cleanable {
            bytes,
            files: orphans.len(),
        }
    }

    fn apply(&self) -> Result<ApplyReport, String> {
        self.apply_with_exclusions(&HashSet::new())
    }

    fn apply_with_exclusions(&self, excluded: &HashSet<String>) -> Result<ApplyReport, String> {
        let orphans = scan_appdata_orphans();
        let mut freed = 0u64;
        let mut moved = 0usize;
        let mut skipped = 0usize;

        for o in orphans {
            let key = path_exclusion_key(&o.path);
            if !excluded.is_empty() && excluded.contains(&key) {
                continue;
            }
            if move_path_to_recycle_bin(&o.path) {
                freed = freed.saturating_add(o.bytes);
                moved += 1;
            } else {
                skipped += 1;
            }
        }

        let mut msg = format!(
            "перемещено в Корзину папок: {moved} ({})",
            format_bytes(freed)
        );
        if skipped > 0 {
            msg.push_str(&format!(" (пропущено: {skipped})"));
        }
        Ok(ApplyReport {
            tweak_id: APPDATA_ORPHANS_TWEAK_ID,
            tweak_name: "Остатки удалённых программ в AppData (3+ мес.)",
            message: msg,
            freed_bytes: freed,
            skipped_files: skipped,
            success: true,
        })
    }

    fn inspect_items(&self) -> Vec<InspectItem> {
        scan_appdata_orphans()
            .into_iter()
            .map(|o| InspectItem {
                key: path_exclusion_key(&o.path),
                category: format!("{} ({} мес.)", o.scope, o.age_months),
                title: o.name,
                subtitle: o.path.to_string_lossy().into_owned(),
                bytes: o.bytes,
                note: Some("В Корзину".to_string()),
                toggleable: true,
            })
            .collect()
    }

    fn revert(&self) -> Result<ApplyReport, String> {
        Err("Папки перемещены в Корзину — их можно восстановить прямо оттуда.".to_string())
    }
}

pub fn roomy_extra_tweaks() -> Vec<Arc<dyn Tweak>> {
    vec![
        Arc::new(HibernationCleanupTweak),
        Arc::new(SteamUnplayedGamesTweak),
        Arc::new(AppDataOrphansTweak),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_steam_acf_manifest_and_skips_redistributables() {
        let sample = r#"
"AppState"
{
	"appid"		"730"
	"name"		"Counter-Strike 2"
	"installdir"		"Counter-Strike Global Offensive"
	"LastPlayed"		"1700000000"
	"SizeOnDisk"		"38000000000"
}
"#;
        let parsed = parse_steam_acf_manifest(sample, Path::new(r"D:\Steam\steamapps"))
            .expect("should parse game");
        assert_eq!(parsed.appid, "730");
        assert_eq!(parsed.name, "Counter-Strike 2");
        assert_eq!(parsed.size_on_disk, 38_000_000_000);
        assert_eq!(parsed.last_played, 1_700_000_000);

        let redist = r#"
"AppState"
{
	"appid"		"228980"
	"name"		"Steamworks Common Redistributables"
	"SizeOnDisk"		"500000000"
	"LastPlayed"		"1700000000"
}
"#;
        assert!(parse_steam_acf_manifest(redist, Path::new(r"D:\Steam\steamapps")).is_none());
    }
}
