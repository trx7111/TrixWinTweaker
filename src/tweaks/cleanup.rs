use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::tweaks::cleanmgr_com;
use crate::tweaks::{
    format_bytes, ApplyReport, CleanupPreset, CleanupSection, InspectItem, RiskLevel, Tweak,
    TweakCategory, TweakMetadata, TweakStatus,
};

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(target_os = "windows")]
const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
#[cfg(target_os = "windows")]
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
#[cfg(target_os = "windows")]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
#[cfg(target_os = "windows")]
const DELETE_ACCESS: u32 = 0x0001_0000;
#[cfg(target_os = "windows")]
const FILE_WRITE_DATA: u32 = 0x0000_0002;
#[cfg(target_os = "windows")]
const FILE_SHARE_ALL: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;
#[cfg(target_os = "windows")]
const OPEN_EXISTING: u32 = 3;
#[cfg(target_os = "windows")]
const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 0x0000_0004;

#[cfg(target_os = "windows")]
const SHERB_NOCONFIRMATION: u32 = 0x0000_0001;
#[cfg(target_os = "windows")]
const SHERB_NOPROGRESSUI: u32 = 0x0000_0002;
#[cfg(target_os = "windows")]
const SHERB_NOSOUND: u32 = 0x0000_0004;
#[cfg(target_os = "windows")]
const DRIVE_FIXED: u32 = 3;

#[derive(Debug, Clone)]
pub struct DriveInfo {
    pub letter: char,
    pub label: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct FileFilter {
    pub prefix: &'static str,
    pub suffix: &'static str,
}

impl FileFilter {
    fn matches(self, file_name: &str) -> bool {
        let lower = file_name.to_ascii_lowercase();
        lower.starts_with(self.prefix) && lower.ends_with(self.suffix)
    }
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct ShQueryRbInfo {
    cb_size: u32,
    i64_size: i64,
    i64_num_items: i64,
}

#[cfg(target_os = "windows")]
#[link(name = "shell32")]
extern "system" {
    fn SHQueryRecycleBinW(psz_root_path: *const u16, p_sh_query_rb_info: *mut ShQueryRbInfo)
        -> i32;
    fn SHEmptyRecycleBinW(hwnd: *mut core::ffi::c_void, psz_root_path: *const u16, dw_flags: u32)
        -> i32;
}

#[cfg(target_os = "windows")]
#[link(name = "kernel32")]
extern "system" {
    fn GetLogicalDrives() -> u32;
    fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
    fn GetVolumeInformationW(
        lp_root_path_name: *const u16,
        lp_volume_name_buffer: *mut u16,
        n_volume_name_size: u32,
        lp_volume_serial_number: *mut u32,
        lp_maximum_component_length: *mut u32,
        lp_file_system_flags: *mut u32,
        lp_file_system_name_buffer: *mut u16,
        n_file_system_name_size: u32,
    ) -> i32;
    fn GetDiskFreeSpaceExW(
        lp_directory_name: *const u16,
        lp_free_bytes_available_to_caller: *mut u64,
        lp_total_number_of_bytes: *mut u64,
        lp_total_number_of_free_bytes: *mut u64,
    ) -> i32;
    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: u32,
        dw_share_mode: u32,
        lp_security_attributes: *const core::ffi::c_void,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: *mut core::ffi::c_void,
    ) -> *mut core::ffi::c_void;
    fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
    fn MoveFileExW(
        lp_existing_file_name: *const u16,
        lp_new_file_name: *const u16,
        dw_flags: u32,
    ) -> i32;
}

pub(crate) fn hidden_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

pub(crate) fn is_reparse_or_symlink(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Checks whether a file can actually be deleted right now without modifying or deleting it.
/// Filters out files held exclusively by running processes (ERROR_SHARING_VIOLATION),
/// protected by SYSTEM/TrustedInstaller ACLs (ERROR_ACCESS_DENIED), or marked read-only.
pub fn is_file_deletable(path: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::fs::MetadataExt;

        if let Ok(meta) = fs::symlink_metadata(path) {
            if (meta.file_attributes() & FILE_ATTRIBUTE_READONLY) != 0 {
                return false;
            }
        }

        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.len() >= 250 {
            let starts_with_drive = wide.len() >= 3
                && wide[0] < 128
                && (wide[0] as u8).is_ascii_alphabetic()
                && wide[1] == b':' as u16
                && wide[2] == b'\\' as u16;
            let has_forward_slash = wide.contains(&(b'/' as u16));
            if starts_with_drive && !has_forward_slash {
                let mut prefixed = Vec::with_capacity(wide.len() + 5);
                prefixed.extend_from_slice(&[
                    b'\\' as u16,
                    b'\\' as u16,
                    b'?' as u16,
                    b'\\' as u16,
                ]);
                prefixed.extend_from_slice(&wide);
                wide = prefixed;
            }
        }
        wide.push(0);

        let is_exec_image = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| {
                e.eq_ignore_ascii_case("dll")
                    || e.eq_ignore_ascii_case("exe")
                    || e.eq_ignore_ascii_case("ocx")
                    || e.eq_ignore_ascii_case("pyd")
            })
            .unwrap_or(false);
        let desired_access = if is_exec_image {
            DELETE_ACCESS | FILE_WRITE_DATA
        } else {
            DELETE_ACCESS
        };

        unsafe {
            let handle = CreateFileW(
                wide.as_ptr(),
                desired_access,
                FILE_SHARE_ALL,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            );
            let invalid = (-1isize) as *mut core::ffi::c_void;
            if handle == invalid || handle.is_null() {
                return false;
            }
            CloseHandle(handle);
            true
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = path;
        true
    }
}

#[cfg(target_os = "windows")]
fn existing_pending_reboot_deletions() -> std::collections::HashSet<String> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;

    let mut set = std::collections::HashSet::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(key) = hklm.open_subkey_with_flags(
        r"SYSTEM\CurrentControlSet\Control\Session Manager",
        KEY_READ,
    ) else {
        return set;
    };
    let Ok(entries): Result<Vec<String>, _> = key.get_value("PendingFileRenameOperations") else {
        return set;
    };
    for line in entries {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let normalized = trimmed
            .strip_prefix(r"\??\")
            .unwrap_or(trimmed)
            .to_ascii_lowercase();
        set.insert(normalized);
    }
    set
}

#[cfg(target_os = "windows")]
fn schedule_file_delete_on_reboot(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    unsafe { MoveFileExW(wide.as_ptr(), ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) != 0 }
}

pub(crate) fn path_exclusion_key(path: &Path) -> String {
    path.to_string_lossy().to_ascii_lowercase()
}

pub(crate) fn any_excluded_under_dirs(dirs: &[PathBuf], excluded: &HashSet<String>) -> bool {
    if excluded.is_empty() || dirs.is_empty() {
        return false;
    }
    let prefixes: Vec<String> = dirs
        .iter()
        .map(|d| {
            let mut s = path_exclusion_key(d);
            if !s.ends_with('\\') {
                s.push('\\');
            }
            s
        })
        .collect();
    excluded
        .iter()
        .any(|k| prefixes.iter().any(|p| k.starts_with(p)))
}

pub(crate) fn file_inspect_item(path: &Path, bytes: u64, note: Option<String>) -> InspectItem {
    let title = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned());
    let folder_name = path
        .parent()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "Файл".to_string());
    let category = match &note {
        Some(n) => format!("{folder_name} ({n})"),
        None => folder_name,
    };
    InspectItem {
        key: path_exclusion_key(path),
        category,
        title,
        subtitle: path.to_string_lossy().into_owned(),
        bytes,
        note,
        toggleable: true,
    }
}

/// Attempts direct deletion first, then uses Microsoft's official `MoveFileExW`
/// (`MOVEFILE_DELAY_UNTIL_REBOOT`) for still-locked files inside safe log folders
/// (such as `Defender\Support` and `Windows\Panther`) so Windows deletes them
/// cleanly on next startup before services lock them.
/// Returns `(freed_now_bytes, scheduled_bytes, scheduled_count)`.
/// Schedules still-locked files inside safe temp/log/cache directories for deletion
/// on the next reboot via Windows `MoveFileExW` (`MOVEFILE_DELAY_UNTIL_REBOOT`).
/// Returns `(scheduled_bytes, scheduled_count)`.
pub(crate) fn schedule_locked_files_on_reboot(
    dirs: &[PathBuf],
    excluded: &HashSet<String>,
) -> (u64, usize) {
    #[cfg(target_os = "windows")]
    {
        let mut already_scheduled = existing_pending_reboot_deletions();
        let mut scheduled_bytes = 0u64;
        let mut scheduled_count = 0usize;

        for root in dirs {
            if !root.exists() || is_reparse_or_symlink(root) {
                continue;
            }
            let mut stack = vec![root.clone()];
            while let Some(dir) = stack.pop() {
                let Ok(entries) = fs::read_dir(&dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let p = entry.path();
                    if is_reparse_or_symlink(&p) {
                        continue;
                    }
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if ft.is_dir() {
                        stack.push(p);
                    } else if ft.is_file() {
                        let norm = path_exclusion_key(&p);
                        if !excluded.is_empty() && excluded.contains(&norm) {
                            continue;
                        }
                        let len = fs::symlink_metadata(&p).map(|m| m.len()).unwrap_or(0);
                        if already_scheduled.contains(&norm) {
                            scheduled_bytes = scheduled_bytes.saturating_add(len);
                            scheduled_count = scheduled_count.saturating_add(1);
                            continue;
                        }
                        if schedule_file_delete_on_reboot(&p) {
                            already_scheduled.insert(norm);
                            scheduled_bytes = scheduled_bytes.saturating_add(len);
                            scheduled_count = scheduled_count.saturating_add(1);
                        }
                    }
                }
            }
        }

        (scheduled_bytes, scheduled_count)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (dirs, excluded);
        (0, 0)
    }
}

fn clean_or_schedule_on_reboot_filtered(
    dirs: &[PathBuf],
    excluded: &HashSet<String>,
) -> (u64, u64, usize) {
    #[cfg(target_os = "windows")]
    {
        let mut already_scheduled = existing_pending_reboot_deletions();
        let mut freed_now = 0u64;
        let mut scheduled_bytes = 0u64;
        let mut scheduled_count = 0usize;

        for root in dirs {
            if !root.exists() || is_reparse_or_symlink(root) {
                continue;
            }
            let mut stack = vec![root.clone()];
            while let Some(dir) = stack.pop() {
                let Ok(entries) = fs::read_dir(&dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let p = entry.path();
                    if is_reparse_or_symlink(&p) {
                        continue;
                    }
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if ft.is_dir() {
                        stack.push(p);
                    } else if ft.is_file() {
                        let norm = path_exclusion_key(&p);
                        if !excluded.is_empty() && excluded.contains(&norm) {
                            continue;
                        }
                        let len = fs::symlink_metadata(&p).map(|m| m.len()).unwrap_or(0);
                        if fs::remove_file(&p).is_ok() {
                            freed_now = freed_now.saturating_add(len);
                            continue;
                        }
                        if already_scheduled.contains(&norm) {
                            scheduled_bytes = scheduled_bytes.saturating_add(len);
                            scheduled_count = scheduled_count.saturating_add(1);
                            continue;
                        }
                        if schedule_file_delete_on_reboot(&p) {
                            already_scheduled.insert(norm);
                            scheduled_bytes = scheduled_bytes.saturating_add(len);
                            scheduled_count = scheduled_count.saturating_add(1);
                        }
                    }
                }
            }
        }

        (freed_now, scheduled_bytes, scheduled_count)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (dirs, excluded);
        (0, 0, 0)
    }
}

pub(crate) fn system_drive() -> String {
    std::env::var("SystemDrive")
        .ok()
        .filter(|s| s.len() >= 2 && s.ends_with(':'))
        .unwrap_or_else(|| "C:".to_string())
}

pub(crate) fn windows_dir() -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

pub(crate) fn user_profile() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE").map(PathBuf::from)
}

pub(crate) fn local_app_data() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
}

pub(crate) fn roaming_app_data() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(PathBuf::from)
}

pub(crate) fn program_data() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

pub(crate) fn program_files() -> PathBuf {
    std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
}

pub(crate) fn program_files_x86() -> PathBuf {
    std::env::var_os("ProgramFiles(x86)")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files (x86)"))
}

pub(crate) fn remove_file_clearing_readonly(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            if let Ok(meta) = fs::symlink_metadata(path) {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(path, perms);
                    return fs::remove_file(path);
                }
            }
            Err(first_err)
        }
    }
}

#[allow(dead_code)]
pub fn scan_directory(path: &Path) -> (u64, usize) {
    scan_directory_filtered(path, None)
}

pub fn scan_directory_filtered(path: &Path, filter: Option<FileFilter>) -> (u64, usize) {
    scan_directory_impl(path, filter, true)
}

pub fn scan_directory_raw(path: &Path, filter: Option<FileFilter>) -> (u64, usize) {
    scan_directory_impl(path, filter, false)
}

fn scan_directory_impl(
    path: &Path,
    filter: Option<FileFilter>,
    only_deletable: bool,
) -> (u64, usize) {
    if !path.exists() || is_reparse_or_symlink(path) {
        return (0, 0);
    }

    let mut total_bytes: u64 = 0;
    let mut file_count: usize = 0;
    let mut stack = vec![path.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };

        for entry in entries.flatten() {
            let entry_path = entry.path();
            if is_reparse_or_symlink(&entry_path) {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                if filter.is_none() {
                    stack.push(entry_path);
                }
            } else if ft.is_file() {
                if let Some(f) = filter {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if !f.matches(&name) {
                        continue;
                    }
                }
                if only_deletable && !is_file_deletable(&entry_path) {
                    continue;
                }
                if let Ok(meta) = entry.metadata() {
                    total_bytes = total_bytes.saturating_add(meta.len());
                }
                file_count = file_count.saturating_add(1);
            }
        }
    }

    (total_bytes, file_count)
}

pub fn scan_directory_entries_filtered(
    path: &Path,
    filter: Option<FileFilter>,
    only_deletable: bool,
) -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    if !path.exists() || is_reparse_or_symlink(path) {
        return out;
    }

    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let entry_path = entry.path();
            if is_reparse_or_symlink(&entry_path) {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                if filter.is_none() {
                    stack.push(entry_path);
                }
            } else if ft.is_file() {
                if let Some(f) = filter {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if !f.matches(&name) {
                        continue;
                    }
                }
                if only_deletable && !is_file_deletable(&entry_path) {
                    continue;
                }
                let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
                out.push((entry_path, len));
            }
        }
    }
    out
}

#[allow(dead_code)]
pub fn clean_directory_contents(path: &Path) -> (u64, usize, usize) {
    clean_directory_contents_filtered(path, None)
}

#[allow(dead_code)]
pub fn clean_directory_contents_filtered(
    path: &Path,
    filter: Option<FileFilter>,
) -> (u64, usize, usize) {
    clean_directory_contents_with_exclusions(path, filter, &HashSet::new())
}

pub fn clean_directory_contents_with_exclusions(
    path: &Path,
    filter: Option<FileFilter>,
    excluded: &HashSet<String>,
) -> (u64, usize, usize) {
    if !path.exists() || is_reparse_or_symlink(path) {
        return (0, 0, 0);
    }

    let mut freed_bytes: u64 = 0;
    let mut deleted_files: usize = 0;
    let mut skipped_files: usize = 0;

    clean_dir_inner(
        path,
        true,
        filter,
        excluded,
        &mut freed_bytes,
        &mut deleted_files,
        &mut skipped_files,
    );

    (freed_bytes, deleted_files, skipped_files)
}

fn clean_dir_inner(
    dir: &Path,
    is_root: bool,
    filter: Option<FileFilter>,
    excluded: &HashSet<String>,
    freed_bytes: &mut u64,
    deleted_files: &mut usize,
    skipped_files: &mut usize,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        if !is_root {
            *skipped_files = skipped_files.saturating_add(1);
        }
        return;
    };

    for entry in entries.flatten() {
        let entry_path = entry.path();
        if is_reparse_or_symlink(&entry_path) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            *skipped_files = skipped_files.saturating_add(1);
            continue;
        };

        if ft.is_dir() {
            if filter.is_none() {
                clean_dir_inner(
                    &entry_path,
                    false,
                    None,
                    excluded,
                    freed_bytes,
                    deleted_files,
                    skipped_files,
                );
                let _ = fs::remove_dir(&entry_path);
            }
        } else if ft.is_file() {
            if let Some(f) = filter {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !f.matches(&name) {
                    continue;
                }
            }
            if !excluded.is_empty() && excluded.contains(&path_exclusion_key(&entry_path)) {
                continue;
            }
            let size = fs::symlink_metadata(&entry_path)
                .map(|m| m.len())
                .unwrap_or(0);
            match remove_file_clearing_readonly(&entry_path) {
                Ok(()) => {
                    *freed_bytes = freed_bytes.saturating_add(size);
                    *deleted_files = deleted_files.saturating_add(1);
                }
                Err(_) => {
                    *skipped_files = skipped_files.saturating_add(1);
                }
            }
        }
    }
}

pub fn open_folder_in_explorer(path: &Path) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if raw.starts_with("shell:") {
        return Command::new("explorer.exe")
            .arg(raw.as_ref())
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Не удалось открыть {raw}: {e}"));
    }

    if !path.exists() {
        return Err(format!("Папка не найдена: {}", path.display()));
    }
    Command::new("explorer.exe")
        .arg(path)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Не удалось открыть папку {}: {e}", path.display()))
}

pub fn is_running_as_admin() -> bool {
    #[cfg(target_os = "windows")]
    {
        hidden_command("net")
            .arg("session")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

pub fn query_recycle_bin() -> (u64, usize) {
    #[cfg(target_os = "windows")]
    unsafe {
        let mut info = ShQueryRbInfo {
            cb_size: std::mem::size_of::<ShQueryRbInfo>() as u32,
            i64_size: 0,
            i64_num_items: 0,
        };
        let hr = SHQueryRecycleBinW(ptr::null(), &mut info);
        if hr == 0 {
            (info.i64_size.max(0) as u64, info.i64_num_items.max(0) as usize)
        } else {
            (0, 0)
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        (0, 0)
    }
}

fn empty_recycle_bin() -> Result<(u64, usize), String> {
    let (bytes_before, items_before) = query_recycle_bin();
    if items_before == 0 {
        return Ok((0, 0));
    }

    #[cfg(target_os = "windows")]
    unsafe {
        let hr = SHEmptyRecycleBinW(
            ptr::null_mut(),
            ptr::null(),
            SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND,
        );
        if hr != 0 {
            return Err(format!("Не удалось очистить Корзину (код {hr:#X})"));
        }
        Ok((bytes_before, items_before))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = bytes_before;
        Err("Доступно только в Windows".to_string())
    }
}

pub fn list_fixed_drives() -> Vec<DriveInfo> {
    let mut drives = Vec::new();
    #[cfg(target_os = "windows")]
    unsafe {
        let mask = GetLogicalDrives();
        for i in 0u32..26 {
            if (mask & (1 << i)) == 0 {
                continue;
            }
            let letter = (b'A' + i as u8) as char;
            let root: Vec<u16> = format!("{letter}:\\\0").encode_utf16().collect();
            if GetDriveTypeW(root.as_ptr()) != DRIVE_FIXED {
                continue;
            }

            let mut vol_name = [0u16; 261];
            let mut label = String::new();
            let ok_info = GetVolumeInformationW(
                root.as_ptr(),
                vol_name.as_mut_ptr(),
                vol_name.len() as u32,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                0,
            );
            if ok_info != 0 {
                let len = vol_name.iter().position(|&c| c == 0).unwrap_or(0);
                label = String::from_utf16_lossy(&vol_name[..len]).trim().to_string();
            }

            let mut free_avail = 0u64;
            let mut total_bytes = 0u64;
            let mut total_free = 0u64;
            let ok_space = GetDiskFreeSpaceExW(
                root.as_ptr(),
                &mut free_avail,
                &mut total_bytes,
                &mut total_free,
            );
            let free_bytes = if ok_space != 0 { total_free } else { 0 };
            let total = if ok_space != 0 { total_bytes } else { 0 };

            drives.push(DriveInfo {
                letter,
                label,
                total_bytes: total,
                free_bytes,
            });
        }
    }
    drives
}

pub fn optimize_drive(letter: char) -> Result<String, String> {
    let target = format!("{letter}:");
    let output = hidden_command("defrag.exe")
        .args([target.as_str(), "/O"])
        .output()
        .map_err(|e| format!("Не удалось запустить defrag.exe для {target}: {e}"))?;

    if !output.status.success() {
        let code = output.status.code().unwrap_or(-1);
        return Err(format!("ошибка оптимизации диска {target} (код {code})"));
    }

    Ok(format!("Диск {target} оптимизирован"))
}

pub(crate) fn is_service_running(service_name: &str) -> bool {
    let Ok(out) = hidden_command("sc").args(["query", service_name]).output() else {
        return false;
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout.contains("RUNNING")
}

pub(crate) fn stop_service_and_wait(service_name: &str, timeout: Duration) -> bool {
    let _ = hidden_command("sc").args(["stop", service_name]).output();
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !is_service_running(service_name) {
            return true;
        }
        thread::sleep(Duration::from_millis(250));
    }
    !is_service_running(service_name)
}

pub(crate) fn start_service(service_name: &str) {
    let _ = hidden_command("sc").args(["start", service_name]).output();
}

pub fn parse_trim_query_output(output: &str) -> Option<bool> {
    let mut fallback = None;
    for line in output.lines() {
        let lower = line.to_ascii_lowercase();
        if !lower.contains("disabledeletenotify") {
            continue;
        }
        let value = line
            .split('=')
            .nth(1)
            .and_then(|s| s.split_whitespace().next());
        let parsed = match value {
            Some("0") => Some(true),
            Some("1") => Some(false),
            _ => None,
        };
        if lower.contains("ntfs") {
            return parsed;
        }
        if fallback.is_none() {
            fallback = parsed;
        }
    }
    fallback
}

pub fn count_vss_shadows(output: &str) -> usize {
    output
        .lines()
        .filter(|line| line.to_ascii_lowercase().contains("harddiskvolumeshadowcopy"))
        .count()
}

pub fn parse_vss_used_bytes(output: &str) -> u64 {
    for line in output.lines() {
        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        let lhs_lower = lhs.to_lowercase();
        if !lhs_lower.contains("used") && !lhs_lower.contains("использовано") {
            continue;
        }
        let mut tokens = rhs.split_whitespace();
        let Some(num_raw) = tokens.next() else {
            continue;
        };
        let unit_raw = tokens.next().unwrap_or("").to_lowercase();
        let normalized = num_raw.replace(',', ".");
        let Ok(value) = normalized.parse::<f64>() else {
            continue;
        };
        let mult: f64 = if unit_raw.starts_with("tb") || unit_raw.starts_with("тб") {
            1024.0 * 1024.0 * 1024.0 * 1024.0
        } else if unit_raw.starts_with("gb") || unit_raw.starts_with("гб") {
            1024.0 * 1024.0 * 1024.0
        } else if unit_raw.starts_with("mb") || unit_raw.starts_with("мб") {
            1024.0 * 1024.0
        } else if unit_raw.starts_with("kb") || unit_raw.starts_with("кб") {
            1024.0
        } else {
            1.0
        };
        return (value.max(0.0) * mult).round() as u64;
    }
    0
}

struct FolderCleanupTweak {
    id: &'static str,
    name: &'static str,
    name_en: &'static str,
    risk: RiskLevel,
    description: &'static str,
    description_en: &'static str,
    warning: Option<&'static str>,
    warning_en: Option<&'static str>,
    paths: Vec<PathBuf>,
    filter: Option<FileFilter>,
    cleanmgr_keys: &'static [&'static str],
    hide_when_unavailable: bool,
    stop_service: Option<&'static str>,
}

impl FolderCleanupTweak {
    fn primary_path(&self) -> Option<PathBuf> {
        self.paths
            .iter()
            .find(|p| p.exists())
            .cloned()
            .or_else(|| self.paths.first().cloned())
    }
}

impl Tweak for FolderCleanupTweak {
    fn meta(&self) -> TweakMetadata {
        let section = if self.id == "cleanup_inet_cache" {
            CleanupSection::Internet
        } else {
            CleanupSection::System
        };
        TweakMetadata {
            id: self.id,
            name: self.name,
            name_en: self.name_en,
            category: TweakCategory::Cleanup,
            section,
            risk: self.risk,
            description: self.description,
            description_en: self.description_en,
            warning: self.warning,
            warning_en: self.warning_en,
            requires: &[],
            conflicts_with: &[],
            folder_path: self.primary_path(),
            safe_for_select_all: self.risk == RiskLevel::Safe,
            recommended_preset: if self.risk == RiskLevel::Safe {
                CleanupPreset::Safe
            } else {
                CleanupPreset::Aggressive
            },
            hide_when_unavailable: self.hide_when_unavailable,
            reversible: false,
        }
    }

    fn check_status(&self) -> TweakStatus {
        let mut any_exists = false;
        let mut dir_bytes: u64 = 0;
        let mut dir_files: usize = 0;

        for path in &self.paths {
            if path.exists() {
                any_exists = true;
                let (b, f) = scan_directory_filtered(path, self.filter);
                dir_bytes = dir_bytes.saturating_add(b);
                dir_files = dir_files.saturating_add(f);
            }
        }

        let (com_bytes, com_avail) = if self.cleanmgr_keys.is_empty() {
            (0, false)
        } else {
            cleanmgr_com::get_space_used_many(self.cleanmgr_keys)
        };

        if !any_exists && !com_avail {
            return TweakStatus::Unavailable("Папка не найдена".to_string());
        }

        let bytes = dir_bytes.max(com_bytes);
        let files = if com_bytes > dir_bytes { 0 } else { dir_files };
        TweakStatus::Cleanable { bytes, files }
    }

    fn apply(&self) -> Result<ApplyReport, String> {
        self.apply_with_exclusions(&HashSet::new())
    }

    fn apply_with_exclusions(&self, excluded: &HashSet<String>) -> Result<ApplyReport, String> {
        let existing: Vec<&PathBuf> = self.paths.iter().filter(|p| p.exists()).collect();
        if existing.is_empty() && self.cleanmgr_keys.is_empty() {
            return Err(format!("{}: папки не найдены", self.name));
        }

        // 1. First invoke Windows' official Disk Cleanup COM handlers unless user explicitly
        // excluded individual files inside this folder (so exclusions are strictly respected).
        let has_user_exclusions = any_excluded_under_dirs(&self.paths, excluded);
        let mut freed_bytes: u64 = 0;
        let mut com_error: Option<String> = None;
        if !self.cleanmgr_keys.is_empty() && !has_user_exclusions {
            match cleanmgr_com::purge_handlers(self.cleanmgr_keys) {
                Ok(com_freed) => freed_bytes = freed_bytes.saturating_add(com_freed),
                Err(err) => com_error = Some(err),
            }
        }

        // 2. Then safely remove any remaining unlocked files directly in the target folders.
        let mut deleted_files: usize = 0;
        let mut skipped_files: usize = 0;
        if !existing.is_empty() {
            let service_was_running = self.stop_service.map(is_service_running).unwrap_or(false);
            if service_was_running {
                if let Some(svc) = self.stop_service {
                    let _ = stop_service_and_wait(svc, Duration::from_secs(5));
                }
            }

            for path in existing {
                let (f, d, s) =
                    clean_directory_contents_with_exclusions(path, self.filter, excluded);
                freed_bytes = freed_bytes.saturating_add(f);
                deleted_files = deleted_files.saturating_add(d);
                skipped_files = skipped_files.saturating_add(s);
            }

            if service_was_running {
                if let Some(svc) = self.stop_service {
                    start_service(svc);
                }
            }
        } else if let Some(err) = com_error {
            return Err(err);
        }

        let mut scheduled_reboot = 0usize;
        if skipped_files > 0
            && matches!(self.id, "cleanup_user_temp" | "cleanup_windows_temp")
        {
            let existing_owned: Vec<PathBuf> =
                self.paths.iter().filter(|p| p.exists()).cloned().collect();
            let (_, sched_cnt) = schedule_locked_files_on_reboot(&existing_owned, excluded);
            scheduled_reboot = sched_cnt;
        }

        let mut msg = if deleted_files > 0 {
            format!(
                "удалено {} ф., освобождено {}",
                deleted_files,
                format_bytes(freed_bytes)
            )
        } else if freed_bytes > 0 {
            format!("освобождено {}", format_bytes(freed_bytes))
        } else {
            "уже чисто".to_string()
        };
        if scheduled_reboot > 0 {
            msg.push_str(&format!(" (на перезагрузку: {scheduled_reboot})"));
        } else if skipped_files > 0 && freed_bytes == 0 {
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
        let mut entries: Vec<(PathBuf, u64, bool)> = Vec::new();
        for path in &self.paths {
            if path.exists() {
                for (p, b) in scan_directory_entries_filtered(path, self.filter, false) {
                    let locked = !is_file_deletable(&p);
                    entries.push((p, b, locked));
                }
            }
        }
        entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        entries.truncate(4_000);

        let mut out: Vec<InspectItem> = entries
            .into_iter()
            .map(|(p, b, locked)| {
                let note = if locked {
                    Some("Занято процессом".to_string())
                } else {
                    None
                };
                let mut item = file_inspect_item(&p, b, note);
                if locked {
                    item.toggleable = false;
                }
                item
            })
            .collect();

        if !self.cleanmgr_keys.is_empty() {
            let (com_bytes, _) = cleanmgr_com::get_space_used_many(self.cleanmgr_keys);
            let dir_sum: u64 = out
                .iter()
                .filter(|i| i.toggleable)
                .map(|i| i.bytes)
                .sum();
            if com_bytes > dir_sum {
                out.push(InspectItem {
                    key: format!("com:{}", self.id),
                    category: "Очистка диска".to_string(),
                    title: format!("Обработчик Windows: {}", self.cleanmgr_keys.join(", ")),
                    subtitle: "Управляется системным COM-обработчиком Очистки диска Windows (Explorer / DoSvc / WinINet)".to_string(),
                    bytes: com_bytes.saturating_sub(dir_sum),
                    note: Some("COM-служба".to_string()),
                    toggleable: false,
                });
            }
        }
        out
    }

    fn revert(&self) -> Result<ApplyReport, String> {
        Err("Удалённые временные файлы нельзя восстановить автоматически.".to_string())
    }
}

struct CleanmgrCleanupTweak {
    id: &'static str,
    name: &'static str,
    name_en: &'static str,
    risk: RiskLevel,
    description: &'static str,
    description_en: &'static str,
    warning: Option<&'static str>,
    warning_en: Option<&'static str>,
    handler_keys: &'static [&'static str],
    folder_path: Option<PathBuf>,
    reboot_delete_dirs: Vec<PathBuf>,
    hide_when_zero: bool,
    force_dism_resetbase: bool,
}

impl Tweak for CleanmgrCleanupTweak {
    fn meta(&self) -> TweakMetadata {
        TweakMetadata {
            id: self.id,
            name: self.name,
            name_en: self.name_en,
            category: TweakCategory::Cleanup,
            section: CleanupSection::System,
            risk: self.risk,
            description: self.description,
            description_en: self.description_en,
            warning: self.warning,
            warning_en: self.warning_en,
            requires: &[],
            conflicts_with: &[],
            folder_path: self.folder_path.clone(),
            safe_for_select_all: self.risk == RiskLevel::Safe,
            recommended_preset: if self.risk == RiskLevel::Safe {
                CleanupPreset::Safe
            } else {
                CleanupPreset::Aggressive
            },
            hide_when_unavailable: self.hide_when_zero,
            reversible: false,
        }
    }

    fn check_status(&self) -> TweakStatus {
        let (bytes, avail) = cleanmgr_com::get_space_used_many(self.handler_keys);
        if !avail {
            if self.force_dism_resetbase {
                let temp_dir = windows_dir().join("WinSxS").join("Temp");
                let (b, f) = scan_directory_raw(&temp_dir, None);
                if b > 0 {
                    return TweakStatus::Cleanable { bytes: b, files: f };
                }
                return TweakStatus::SystemAction("DISM");
            }
            return TweakStatus::Unavailable("Недоступно".to_string());
        }
        if self.hide_when_zero && bytes == 0 {
            return TweakStatus::Unavailable("Пусто".to_string());
        }
        TweakStatus::Cleanable { bytes, files: 0 }
    }

    fn apply(&self) -> Result<ApplyReport, String> {
        self.apply_with_exclusions(&HashSet::new())
    }

    fn apply_with_exclusions(&self, excluded: &HashSet<String>) -> Result<ApplyReport, String> {
        let has_user_exclusions = any_excluded_under_dirs(&self.reboot_delete_dirs, excluded);
        let (before_bytes, _) = cleanmgr_com::get_space_used_many(self.handler_keys);
        let com_res = if has_user_exclusions {
            Ok(0)
        } else {
            cleanmgr_com::purge_handlers(self.handler_keys)
        };

        let mut freed = match &com_res {
            Ok(f) => *f,
            Err(_) => 0,
        };

        // For Windows Update Cleanup: Windows 11 24H2/25H2's standard CleanupWizard often skips
        // superseded packages newer than 30 days. Run official DISM /StartComponentCleanup /ResetBase
        // when Update Cleanup still leaves reclaimable packages.
        if self.force_dism_resetbase {
            let (after_com, _) = cleanmgr_com::get_space_used_many(self.handler_keys);
            if after_com > 0 || com_res.is_err() {
                let output = hidden_command("dism.exe")
                    .args([
                        "/Online",
                        "/Cleanup-Image",
                        "/StartComponentCleanup",
                        "/ResetBase",
                    ])
                    .output()
                    .map_err(|e| format!("Не удалось запустить dism.exe: {e}"))?;

                let (after_dism, _) = cleanmgr_com::get_space_used_many(self.handler_keys);
                let delta = before_bytes.saturating_sub(after_dism);
                freed = freed.max(delta);

                if !output.status.success() {
                    if com_res.is_err() && freed == 0 {
                        let code = output.status.code().unwrap_or(-1);
                        return Err(format!(
                            "DISM /ResetBase завершился с кодом {code} (возможно, требуется перезагрузка ПК)"
                        ));
                    }
                }

                let msg = if freed > 0 && after_dism > 0 {
                    format!(
                        "освобождено {} (DISM /ResetBase; {} зарезервировано базой Windows)",
                        format_bytes(freed),
                        format_bytes(after_dism)
                    )
                } else if freed > 0 {
                    format!("освобождено {} (DISM /ResetBase)", format_bytes(freed))
                } else if after_dism > 0 {
                    format!(
                        "DISM /ResetBase выполнен ({} зарезервировано контрольной точкой Windows 11)",
                        format_bytes(after_dism)
                    )
                } else {
                    "хранилище обновлений WinSxS полностью очищено".to_string()
                };

                return Ok(ApplyReport {
                    tweak_id: self.id,
                    tweak_name: self.name,
                    message: msg,
                    freed_bytes: freed,
                    skipped_files: 0,
                    success: true,
                });
            }
        }

        if let Err(err) = com_res {
            if self.reboot_delete_dirs.is_empty() {
                return Err(err);
            }
        }

        // For Defender\Support & Windows\Panther: locked log files (ERROR_SHARING_VIOLATION)
        // are scheduled via official MoveFileExW(MOVEFILE_DELAY_UNTIL_REBOOT) for next boot.
        let (extra_now, sched_bytes, sched_count) = if !self.reboot_delete_dirs.is_empty() {
            clean_or_schedule_on_reboot_filtered(&self.reboot_delete_dirs, excluded)
        } else {
            (0, 0, 0)
        };
        freed = freed.saturating_add(extra_now);

        let msg = if sched_count > 0 {
            if freed > 0 {
                format!(
                    "освобождено {}; ещё {} ({} ф.) удалятся при перезагрузке",
                    format_bytes(freed),
                    format_bytes(sched_bytes),
                    sched_count
                )
            } else {
                format!(
                    "{} ({} ф.) поставлены на удаление при перезагрузке",
                    format_bytes(sched_bytes),
                    sched_count
                )
            }
        } else if freed > 0 {
            format!("освобождено {}", format_bytes(freed))
        } else {
            "уже чисто".to_string()
        };

        Ok(ApplyReport {
            tweak_id: self.id,
            tweak_name: self.name,
            message: msg,
            freed_bytes: freed,
            skipped_files: 0,
            success: true,
        })
    }

    fn inspect_items(&self) -> Vec<InspectItem> {
        if !self.reboot_delete_dirs.is_empty() {
            let mut entries = Vec::new();
            for dir in &self.reboot_delete_dirs {
                if dir.exists() {
                    entries.extend(scan_directory_entries_filtered(dir, None, false));
                }
            }
            entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            return entries
                .into_iter()
                .map(|(p, b)| {
                    let note = if is_file_deletable(&p) {
                        None
                    } else {
                        Some("При перезагрузке".to_string())
                    };
                    file_inspect_item(&p, b, note)
                })
                .collect();
        }

        let (bytes, _) = cleanmgr_com::get_space_used_many(self.handler_keys);
        let mut out = Vec::new();
        for &hk in self.handler_keys {
            let h_bytes = cleanmgr_com::get_space_used(hk).unwrap_or(0);
            if h_bytes > 0 || self.handler_keys.len() == 1 {
                let subtitle = if self.force_dism_resetbase {
                    "Официальный COM-обработчик Windows + DISM /StartComponentCleanup /ResetBase"
                        .to_string()
                } else {
                    "Официальный системный обработчик Очистки диска Windows (IEmptyVolumeCache)"
                        .to_string()
                };
                out.push(InspectItem {
                    key: format!("cleanmgr:{hk}"),
                    category: "Очистка диска".to_string(),
                    title: format!("Обработчик Windows: {hk}"),
                    subtitle,
                    bytes: if h_bytes > 0 { h_bytes } else { bytes },
                    note: Some("Системная служба".to_string()),
                    toggleable: false,
                });
            }
        }
        out
    }

    fn revert(&self) -> Result<ApplyReport, String> {
        Err("Удалённые системные файлы очистки диска нельзя восстановить.".to_string())
    }
}

struct RecycleBinCleanupTweak;

impl Tweak for RecycleBinCleanupTweak {
    fn meta(&self) -> TweakMetadata {
        TweakMetadata {
            id: "cleanup_recycle_bin",
            name: "Корзина",
            name_en: "Recycle Bin",
            category: TweakCategory::Cleanup,
            section: CleanupSection::System,
            risk: RiskLevel::Caution,
            description: "Очищает Корзину на всех локальных дисках с помощью встроенной функции Windows.",
            description_en: "Empties the Recycle Bin on all local drives using the built-in Windows API.",
            warning: Some("Файлы из Корзины будут удалены безвозвратно. Пункт не отмечается кнопкой «Выбрать всё»."),
            warning_en: Some("Files in the Recycle Bin will be permanently deleted. Not included in Select All."),
            requires: &[],
            conflicts_with: &[],
            folder_path: Some(PathBuf::from("shell:RecycleBinFolder")),
            safe_for_select_all: false,
            recommended_preset: CleanupPreset::Aggressive,
            hide_when_unavailable: false,
            reversible: false,
        }
    }

    fn check_status(&self) -> TweakStatus {
        let (bytes, files) = query_recycle_bin();
        TweakStatus::Cleanable { bytes, files }
    }

    fn apply(&self) -> Result<ApplyReport, String> {
        let (freed_bytes, deleted_items) = empty_recycle_bin()?;
        let msg = if deleted_items == 0 {
            "Корзина уже пуста".to_string()
        } else {
            format!(
                "удалено {} объектов, освобождено {}",
                deleted_items,
                format_bytes(freed_bytes)
            )
        };
        Ok(ApplyReport {
            tweak_id: "cleanup_recycle_bin",
            tweak_name: "Корзина",
            message: msg,
            freed_bytes,
            skipped_files: 0,
            success: true,
        })
    }

    fn revert(&self) -> Result<ApplyReport, String> {
        Err("Файлы, удалённые из Корзины, нельзя восстановить автоматически.".to_string())
    }

    fn inspect_items(&self) -> Vec<InspectItem> {
        let (bytes, files) = query_recycle_bin();
        if files == 0 && bytes == 0 {
            return Vec::new();
        }
        vec![InspectItem {
            key: "sys:recycle_bin".to_string(),
            category: "Корзина".to_string(),
            title: format!("Объектов в Корзине: {files}"),
            subtitle: "Корзина на всех локальных дисках (нажмите иконку папки, чтобы открыть Корзину в Проводнике)".to_string(),
            bytes,
            note: Some("Системное действие".to_string()),
            toggleable: false,
        }]
    }
}

struct DnsFlushTweak;

impl Tweak for DnsFlushTweak {
    fn meta(&self) -> TweakMetadata {
        TweakMetadata {
            id: "cleanup_dns_cache",
            name: "Сброс кэша DNS",
            name_en: "Flush DNS Cache",
            category: TweakCategory::Cleanup,
            section: CleanupSection::Internet,
            risk: RiskLevel::Safe,
            description: "Очищает локальный кэш DNS Windows (ipconfig /flushdns). Помогает, если сайты открываются по устаревшим адресам.",
            description_en: "Clears Windows' local DNS resolver cache (ipconfig /flushdns). Helpful when websites resolve to stale addresses.",
            warning: Some("Безопасно. Выполняется мгновенно и не разрывает текущие подключения."),
            warning_en: Some("Safe. Runs instantly without dropping active connections."),
            requires: &[],
            conflicts_with: &[],
            folder_path: None,
            safe_for_select_all: true,
            recommended_preset: CleanupPreset::Safe,
            hide_when_unavailable: false,
            reversible: false,
        }
    }

    fn check_status(&self) -> TweakStatus {
        TweakStatus::SystemAction("DNS")
    }

    fn apply(&self) -> Result<ApplyReport, String> {
        let output = hidden_command("ipconfig.exe")
            .arg("/flushdns")
            .output()
            .map_err(|e| format!("Не удалось запустить ipconfig: {e}"))?;
        if !output.status.success() {
            return Err("ipconfig /flushdns завершился с ошибкой".to_string());
        }
        Ok(ApplyReport {
            tweak_id: "cleanup_dns_cache",
            tweak_name: "Сброс кэша DNS",
            message: "кэш DNS успешно очищен".to_string(),
            freed_bytes: 0,
            skipped_files: 0,
            success: true,
        })
    }

    fn revert(&self) -> Result<ApplyReport, String> {
        Err("Кэш DNS заполняется системой автоматически.".to_string())
    }

    fn inspect_items(&self) -> Vec<InspectItem> {
        vec![InspectItem {
            key: "sys:dns".to_string(),
            category: "Сеть / DNS".to_string(),
            title: "ipconfig.exe /flushdns".to_string(),
            subtitle: "Сброс кэша DNS-резолвера в оперативной памяти Windows".to_string(),
            bytes: 0,
            note: Some("Команда Windows".to_string()),
            toggleable: false,
        }]
    }
}

struct SystemLogsCleanupTweak;

impl SystemLogsCleanupTweak {
    fn is_log_ext(path: &Path) -> bool {
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| {
                e.eq_ignore_ascii_case("log")
                    || e.eq_ignore_ascii_case("etl")
                    || e.eq_ignore_ascii_case("old")
                    || e.eq_ignore_ascii_case("cab")
            })
            .unwrap_or(false)
    }

    fn collect_log_files(&self) -> Vec<(PathBuf, u64)> {
        let win = windows_dir();
        let mut files: Vec<(PathBuf, u64)> = Vec::new();

        // 1. Recursive safe log directories (only log/etl/old/cab files!)
        let mut recursive_dirs = vec![
            win.join("Logs"),
            win.join("Debug"),
            win.join("Performance").join("WinSAT"),
            win.join("SoftwareDistribution").join("DataStore").join("Logs"),
            win.join("System32").join("LogFiles").join("HTTPERR"),
            win.join("System32").join("LogFiles").join("Firewall"),
            win.join("System32").join("LogFiles").join("Srt"),
            win.join("System32").join("LogFiles").join("Scm"),
        ];
        if let Some(local) = local_app_data() {
            recursive_dirs.push(local.join("Microsoft").join("CLR_v4.0"));
            recursive_dirs.push(local.join("Microsoft").join("CLR_v4.0_32"));
        }

        for root in recursive_dirs {
            if !root.exists() || is_reparse_or_symlink(&root) {
                continue;
            }
            let mut stack = vec![root];
            while let Some(dir) = stack.pop() {
                let Ok(entries) = fs::read_dir(&dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let p = entry.path();
                    if is_reparse_or_symlink(&p) {
                        continue;
                    }
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if ft.is_dir() {
                        stack.push(p);
                    } else if ft.is_file() && Self::is_log_ext(&p) && is_file_deletable(&p) {
                        let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
                        files.push((p, len));
                    }
                }
            }
        }

        // 2. Non-recursive filtered directories (setupapi.*.log, ngen*.log)
        let filtered_dirs: [(PathBuf, &str, &str); 3] = [
            (win.join("INF"), "setupapi.", ".log"),
            (
                win.join("Microsoft.NET")
                    .join("Framework")
                    .join("v4.0.30319"),
                "ngen",
                ".log",
            ),
            (
                win.join("Microsoft.NET")
                    .join("Framework64")
                    .join("v4.0.30319"),
                "ngen",
                ".log",
            ),
        ];
        for (dir, prefix, suffix) in filtered_dirs {
            if let Ok(entries) = fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if !p.is_file() || is_reparse_or_symlink(&p) {
                        continue;
                    }
                    let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    if name.starts_with(prefix) && name.ends_with(suffix) && is_file_deletable(&p) {
                        let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
                        files.push((p, len));
                    }
                }
            }
        }

        // 3. Specific safe standalone Windows log files
        let direct_files = [
            win.join("setupact.log"),
            win.join("setuperr.log"),
            win.join("PFRO.log"),
            win.join("WindowsUpdate.log"),
            win.join("SoftwareDistribution").join("ReportingEvents.log"),
            win.join("ServiceProfiles")
                .join("NetworkService")
                .join("AppData")
                .join("Local")
                .join("Temp")
                .join("MpCmdRun.log"),
        ];
        for p in direct_files {
            if p.is_file() && !is_reparse_or_symlink(&p) && is_file_deletable(&p) {
                let len = fs::symlink_metadata(&p).map(|m| m.len()).unwrap_or(0);
                files.push((p, len));
            }
        }

        files
    }
}

impl Tweak for SystemLogsCleanupTweak {
    fn meta(&self) -> TweakMetadata {
        TweakMetadata {
            id: "cleanup_windows_logs",
            name: "Логи работы системы и обновлений",
            name_en: "System & Windows Update Logs",
            category: TweakCategory::Cleanup,
            section: CleanupSection::System,
            risk: RiskLevel::Safe,
            description: "Очищает журналы Windows (Windows\\Logs включая MeasuredBoot, WinREAgent, CBS, DISM; INF\\setupapi.*.log; Debug; .NET ngen; SoftwareDistribution\\Logs). Занятые файлы безопасно пропускаются.",
            description_en: "Cleans Windows logs (Windows\\Logs including MeasuredBoot, WinREAgent, CBS, DISM; INF\\setupapi.*.log; Debug; .NET ngen; SoftwareDistribution\\Logs). Locked active files are skipped.",
            warning: Some("Безопасно. Активные файлы журналов, используемые системой прямо сейчас, автоматически пропускаются."),
            warning_en: Some("Safe. Active log files currently locked by Windows are automatically skipped."),
            requires: &[],
            conflicts_with: &[],
            folder_path: Some(windows_dir().join("Logs")),
            safe_for_select_all: true,
            recommended_preset: CleanupPreset::Safe,
            hide_when_unavailable: false,
            reversible: false,
        }
    }

    fn check_status(&self) -> TweakStatus {
        let files = self.collect_log_files();
        let count = files.len();
        let bytes: u64 = files.iter().map(|(_, b)| *b).sum();
        TweakStatus::Cleanable {
            bytes,
            files: count,
        }
    }

    fn apply(&self) -> Result<ApplyReport, String> {
        self.apply_with_exclusions(&HashSet::new())
    }

    fn apply_with_exclusions(&self, excluded: &HashSet<String>) -> Result<ApplyReport, String> {
        let files = self.collect_log_files();
        let mut freed_bytes = 0u64;
        let mut deleted = 0usize;
        let mut skipped = 0usize;

        for (path, len) in files {
            if !excluded.is_empty() && excluded.contains(&path_exclusion_key(&path)) {
                continue;
            }
            match fs::remove_file(&path) {
                Ok(()) => {
                    freed_bytes = freed_bytes.saturating_add(len);
                    deleted += 1;
                }
                Err(_) => {
                    skipped += 1;
                }
            }
        }

        let mut msg = format!(
            "удалено {} ф., освобождено {}",
            deleted,
            format_bytes(freed_bytes)
        );
        if skipped > 0 {
            msg.push_str(&format!(" (пропущено занятых: {skipped})"));
        }

        Ok(ApplyReport {
            tweak_id: "cleanup_windows_logs",
            tweak_name: "Логи работы системы и обновлений",
            message: msg,
            freed_bytes,
            skipped_files: skipped,
            success: true,
        })
    }

    fn inspect_items(&self) -> Vec<InspectItem> {
        let mut files = self.collect_log_files();
        files.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        files
            .into_iter()
            .map(|(p, b)| file_inspect_item(&p, b, None))
            .collect()
    }

    fn revert(&self) -> Result<ApplyReport, String> {
        Err("Удалённые файлы журналов нельзя восстановить автоматически.".to_string())
    }
}

struct EventLogsCleanupTweak;

impl EventLogsCleanupTweak {
    fn logs_dir() -> PathBuf {
        windows_dir().join("System32").join("winevt").join("Logs")
    }

    fn scan_evtx_entries() -> Vec<(PathBuf, u64)> {
        let dir = Self::logs_dir();
        if !dir.is_dir() {
            return Vec::new();
        }
        scan_directory_entries_filtered(
            &dir,
            Some(FileFilter {
                prefix: "",
                suffix: ".evtx",
            }),
            false,
        )
    }
}

impl Tweak for EventLogsCleanupTweak {
    fn meta(&self) -> TweakMetadata {
        TweakMetadata {
            id: "cleanup_event_logs",
            name: "Журналы событий Windows (Event Viewer)",
            name_en: "Windows Event Viewer Logs",
            category: TweakCategory::Cleanup,
            section: CleanupSection::System,
            risk: RiskLevel::Caution,
            description: "Очищает накопленные системные журналы событий Windows (.evtx в System32\\winevt\\Logs: Приложение, Система, Установка и др.) через встроенную утилиту wevtutil.",
            description_en: "Clears accumulated Windows Event Viewer logs (.evtx in System32\\winevt\\Logs: Application, System, Setup, etc.) via built-in wevtutil.",
            warning: Some("После очистки исчезнет история прошлых ошибок в «Просмотре событий» — может усложнить диагностику, если на ПК есть сбои."),
            warning_en: Some("Removes past diagnostic history from Event Viewer, which may make troubleshooting recent issues harder."),
            requires: &[],
            conflicts_with: &[],
            folder_path: Some(Self::logs_dir()),
            safe_for_select_all: false,
            recommended_preset: CleanupPreset::Aggressive,
            hide_when_unavailable: false,
            reversible: false,
        }
    }

    fn check_status(&self) -> TweakStatus {
        let entries = Self::scan_evtx_entries();
        if entries.is_empty() {
            return TweakStatus::SystemAction("EventLogs");
        }
        let bytes: u64 = entries.iter().map(|(_, b)| *b).sum();
        TweakStatus::Cleanable {
            bytes,
            files: entries.len(),
        }
    }

    fn apply(&self) -> Result<ApplyReport, String> {
        let before_bytes: u64 = Self::scan_evtx_entries().iter().map(|(_, b)| *b).sum();
        let list_out = hidden_command("wevtutil.exe")
            .arg("el")
            .output()
            .map_err(|e| format!("Не удалось запустить wevtutil: {e}"))?;
        if !list_out.status.success() {
            return Err("Не удалось получить список журналов событий (нужны права администратора)".to_string());
        }
        let channels = String::from_utf8_lossy(&list_out.stdout);
        let mut cleared = 0usize;
        for ch in channels.lines().map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok(res) = hidden_command("wevtutil.exe").args(["cl", ch]).output() {
                if res.status.success() {
                    cleared += 1;
                }
            }
        }
        let after_bytes: u64 = Self::scan_evtx_entries().iter().map(|(_, b)| *b).sum();
        let freed_bytes = before_bytes.saturating_sub(after_bytes);
        Ok(ApplyReport {
            tweak_id: "cleanup_event_logs",
            tweak_name: "Журналы событий Windows (Event Viewer)",
            message: format!(
                "очищено журналов: {cleared}, освобождено {}",
                format_bytes(freed_bytes)
            ),
            freed_bytes,
            skipped_files: 0,
            success: true,
        })
    }

    fn revert(&self) -> Result<ApplyReport, String> {
        Err("Очищенные журналы событий нельзя восстановить.".to_string())
    }

    fn inspect_items(&self) -> Vec<InspectItem> {
        let mut entries = Self::scan_evtx_entries();
        if entries.is_empty() {
            return vec![InspectItem {
                key: "sys:event_logs".to_string(),
                category: "Журналы событий".to_string(),
                title: "wevtutil.exe cl <channel>".to_string(),
                subtitle: "Очистка всех журналов событий Windows (Приложение, Система, Установка и др.)".to_string(),
                bytes: 0,
                note: Some("Команда Windows".to_string()),
                toggleable: false,
            }];
        }
        entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        entries
            .into_iter()
            .map(|(p, b)| {
                let mut item = file_inspect_item(&p, b, Some("wevtutil".to_string()));
                item.category = "Журналы событий".to_string();
                item.toggleable = false;
                item
            })
            .collect()
    }
}

/// Safely cleans ONLY Windows FontCache `*.dat` files by temporarily pausing and
/// restarting the `FontCache` service (just like `wuauserv` for Windows Update).
struct FontCacheCleanupTweak;

impl FontCacheCleanupTweak {
    fn cache_dir() -> PathBuf {
        windows_dir()
            .join("ServiceProfiles")
            .join("LocalService")
            .join("AppData")
            .join("Local")
            .join("FontCache")
    }

    fn filter() -> FileFilter {
        FileFilter {
            prefix: "",
            suffix: ".dat",
        }
    }
}

impl Tweak for FontCacheCleanupTweak {
    fn meta(&self) -> TweakMetadata {
        TweakMetadata {
            id: "cleanup_windows_font_cache",
            name: "Кэш шрифтов Windows (FontCache)",
            name_en: "Windows Font Cache (FontCache)",
            category: TweakCategory::Cleanup,
            section: CleanupSection::System,
            risk: RiskLevel::Safe,
            description: "Очищает файлы кэша шрифтов (*.dat) в ServiceProfiles\\LocalService\\AppData\\Local\\FontCache. Перед удалением служба FontCache временно останавливается и сразу запускается обратно.",
            description_en: "Cleans Windows Font Cache (*.dat) in ServiceProfiles\\LocalService\\AppData\\Local\\FontCache. Temporarily pauses and restarts the FontCache service during cleanup.",
            warning: Some("Безопасно. Windows автоматически пересоберёт кэш шрифтов при следующем запуске программ."),
            warning_en: Some("Safe. Windows automatically rebuilds the font cache on demand."),
            requires: &[],
            conflicts_with: &[],
            folder_path: Some(Self::cache_dir()),
            safe_for_select_all: true,
            recommended_preset: CleanupPreset::Standard,
            hide_when_unavailable: true,
            reversible: false,
        }
    }

    fn check_status(&self) -> TweakStatus {
        let dir = Self::cache_dir();
        if !dir.is_dir() {
            return TweakStatus::Unavailable("Папка не найдена".to_string());
        }
        let (bytes, files) = scan_directory_raw(&dir, Some(Self::filter()));
        TweakStatus::Cleanable { bytes, files }
    }

    fn apply(&self) -> Result<ApplyReport, String> {
        self.apply_with_exclusions(&HashSet::new())
    }

    fn apply_with_exclusions(&self, excluded: &HashSet<String>) -> Result<ApplyReport, String> {
        let dir = Self::cache_dir();
        if !dir.is_dir() {
            return Err("Папка FontCache не найдена".to_string());
        }
        let svc_was_running = is_service_running("FontCache");
        if svc_was_running {
            let _ = stop_service_and_wait("FontCache", Duration::from_secs(4));
        }
        let (freed, deleted, skipped) =
            clean_directory_contents_with_exclusions(&dir, Some(Self::filter()), excluded);
        let mut scheduled_reboot = 0usize;
        if skipped > 0 {
            let (_, cnt) = schedule_locked_files_on_reboot(std::slice::from_ref(&dir), excluded);
            scheduled_reboot = cnt;
        }
        if svc_was_running {
            start_service("FontCache");
        }
        let mut msg = format!("удалено {} ф., освобождено {}", deleted, format_bytes(freed));
        if scheduled_reboot > 0 {
            msg.push_str(&format!(" (на перезагрузку: {scheduled_reboot})"));
        } else if skipped > 0 {
            msg.push_str(&format!(" (пропущено занятых: {skipped})"));
        }
        Ok(ApplyReport {
            tweak_id: "cleanup_windows_font_cache",
            tweak_name: "Кэш шрифтов Windows (FontCache)",
            message: msg,
            freed_bytes: freed,
            skipped_files: skipped,
            success: true,
        })
    }

    fn inspect_items(&self) -> Vec<InspectItem> {
        let dir = Self::cache_dir();
        if !dir.is_dir() {
            return Vec::new();
        }
        let mut entries = scan_directory_entries_filtered(&dir, Some(Self::filter()), false);
        entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        entries
            .into_iter()
            .map(|(p, b)| {
                let mut item = file_inspect_item(&p, b, Some("FontCache".to_string()));
                item.category = "Windows FontCache".to_string();
                item
            })
            .collect()
    }

    fn revert(&self) -> Result<ApplyReport, String> {
        Err("Windows пересоздаёт кэш шрифтов автоматически.".to_string())
    }
}

/// Strictly targets ONLY orphaned temporary `MSI*.tmp-*` folders and `*.tmp` files
/// inside `C:\Windows\Installer`. NEVER touches active `.msi`, `.msp`, `.mst`,
/// `{GUID}` icon/cache dirs, or `$PatchCache$`.
struct InstallerTempCleanupTweak;

pub(crate) fn collect_installer_temp_files(installer_dir: &Path) -> (Vec<(PathBuf, u64)>, Vec<PathBuf>) {
    let mut files = Vec::new();
    let mut temp_dirs = Vec::new();
    if !installer_dir.is_dir() || is_reparse_or_symlink(installer_dir) {
        return (files, temp_dirs);
    }
    let Ok(entries) = fs::read_dir(installer_dir) else {
        return (files, temp_dirs);
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if is_reparse_or_symlink(&p) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if ft.is_dir() {
            // ONLY orphaned Windows Installer scratch folders like `MSI260C.tmp-` or `MSI67C0.tmp-0`
            if name.starts_with("msi") && name.contains(".tmp") {
                temp_dirs.push(p.clone());
                for (fp, len) in scan_directory_entries_filtered(&p, None, true) {
                    files.push((fp, len));
                }
            }
        } else if ft.is_file() && name.ends_with(".tmp") && is_file_deletable(&p) {
            let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
            files.push((p, len));
        }
    }
    (files, temp_dirs)
}

impl Tweak for InstallerTempCleanupTweak {
    fn meta(&self) -> TweakMetadata {
        TweakMetadata {
            id: "cleanup_windows_installer_tmp",
            name: "Временные папки Windows Installer (MSI*.tmp)",
            name_en: "Windows Installer Temp Folders (MSI*.tmp)",
            category: TweakCategory::Cleanup,
            section: CleanupSection::System,
            risk: RiskLevel::Safe,
            description: "Удаляет только зависшие временные папки MSI*.tmp-* и файлы *.tmp внутри C:\\Windows\\Installer, оставшиеся после прерванных установок. Рабочие пакеты .msi/.msp и папки программ строго защищены.",
            description_en: "Removes ONLY orphaned MSI*.tmp-* scratch folders and *.tmp files inside C:\\Windows\\Installer left by aborted setups. Active .msi/.msp packages and product folders are strictly untouched.",
            warning: Some("Безопасно. Активные установочные пакеты Windows (.msi, .msp, $PatchCache$, {GUID}) не затрагиваются."),
            warning_en: Some("Safe. Active Windows Installer databases (.msi, .msp, $PatchCache$, {GUID}) are strictly preserved."),
            requires: &[],
            conflicts_with: &[],
            folder_path: Some(windows_dir().join("Installer")),
            safe_for_select_all: true,
            recommended_preset: CleanupPreset::Standard,
            hide_when_unavailable: true,
            reversible: false,
        }
    }

    fn check_status(&self) -> TweakStatus {
        let dir = windows_dir().join("Installer");
        if !dir.is_dir() {
            return TweakStatus::Unavailable("Папка не найдена".to_string());
        }
        let (files, _) = collect_installer_temp_files(&dir);
        if files.is_empty() {
            return TweakStatus::Unavailable("Чисто".to_string());
        }
        let bytes: u64 = files.iter().map(|(_, b)| *b).sum();
        TweakStatus::Cleanable {
            bytes,
            files: files.len(),
        }
    }

    fn apply(&self) -> Result<ApplyReport, String> {
        self.apply_with_exclusions(&HashSet::new())
    }

    fn apply_with_exclusions(&self, excluded: &HashSet<String>) -> Result<ApplyReport, String> {
        let dir = windows_dir().join("Installer");
        let (files, temp_dirs) = collect_installer_temp_files(&dir);
        let mut freed = 0u64;
        let mut deleted = 0usize;
        let mut skipped = 0usize;
        for (p, len) in files {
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
        for td in temp_dirs {
            if !any_excluded_under_dirs(std::slice::from_ref(&td), excluded) {
                let _ = fs::remove_dir_all(&td);
            }
        }
        let mut msg = format!("удалено {} ф., освобождено {}", deleted, format_bytes(freed));
        if skipped > 0 {
            msg.push_str(&format!(" (пропущено занятых: {skipped})"));
        }
        Ok(ApplyReport {
            tweak_id: "cleanup_windows_installer_tmp",
            tweak_name: "Временные папки Windows Installer (MSI*.tmp)",
            message: msg,
            freed_bytes: freed,
            skipped_files: skipped,
            success: true,
        })
    }

    fn inspect_items(&self) -> Vec<InspectItem> {
        let dir = windows_dir().join("Installer");
        let (mut files, _) = collect_installer_temp_files(&dir);
        files.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        files.truncate(4_000);
        files
            .into_iter()
            .map(|(p, b)| file_inspect_item(&p, b, None))
            .collect()
    }

    fn revert(&self) -> Result<ApplyReport, String> {
        Err("Временные папки установщика нельзя восстановить.".to_string())
    }
}

struct RestorePointsCleanupTweak;

impl Tweak for RestorePointsCleanupTweak {
    fn meta(&self) -> TweakMetadata {
        TweakMetadata {
            id: "cleanup_restore_points",
            name: "Прежние точки восстановления Windows",
            name_en: "Old Windows Restore Points",
            category: TweakCategory::Cleanup,
            section: CleanupSection::System,
            risk: RiskLevel::Danger,
            description: "Удаляет все теневые копии и точки восстановления системы на системном диске (vssadmin delete shadows). Иногда освобождает 5–30 ГБ.",
            description_en: "Deletes all System Restore shadow copies on the system drive (vssadmin delete shadows). Can free 5–30 GB.",
            warning: Some("Высокий риск! После удаления вы НЕ сможете откатить Windows назад через «Восстановление системы», если что-то пойдёт не так."),
            warning_en: Some("High risk! Deleting shadow copies permanently removes your ability to roll back Windows via System Restore."),
            requires: &[],
            conflicts_with: &[],
            folder_path: None,
            safe_for_select_all: false,
            recommended_preset: CleanupPreset::Aggressive,
            hide_when_unavailable: false,
            reversible: false,
        }
    }

    fn check_status(&self) -> TweakStatus {
        let drive = system_drive();
        let for_arg = format!("/for={drive}");
        let shadows_out = hidden_command("vssadmin.exe")
            .args(["list", "shadows", &for_arg])
            .output();
        let storage_out = hidden_command("vssadmin.exe")
            .args(["list", "shadowstorage", &for_arg])
            .output();

        let count = shadows_out
            .ok()
            .map(|o| count_vss_shadows(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or(0);
        let bytes = storage_out
            .ok()
            .map(|o| parse_vss_used_bytes(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or(0);

        TweakStatus::Cleanable {
            bytes,
            files: count,
        }
    }

    fn apply(&self) -> Result<ApplyReport, String> {
        let drive = system_drive();
        let for_arg = format!("/for={drive}");
        let (bytes_before, count_before) = match self.check_status() {
            TweakStatus::Cleanable { bytes, files } => (bytes, files),
            _ => (0, 0),
        };
        if count_before == 0 && bytes_before == 0 {
            return Ok(ApplyReport {
                tweak_id: "cleanup_restore_points",
                tweak_name: "Прежние точки восстановления Windows",
                message: "точек восстановления не найдено".to_string(),
                freed_bytes: 0,
                skipped_files: 0,
                success: true,
            });
        }

        let output = hidden_command("vssadmin.exe")
            .args(["delete", "shadows", &for_arg, "/all", "/quiet"])
            .output()
            .map_err(|e| format!("Не удалось запустить vssadmin: {e}"))?;
        if !output.status.success() {
            let code = output.status.code().unwrap_or(-1);
            return Err(format!("vssadmin завершился с ошибкой (код {code})"));
        }

        Ok(ApplyReport {
            tweak_id: "cleanup_restore_points",
            tweak_name: "Прежние точки восстановления Windows",
            message: format!(
                "удалено точек: {count_before}, освобождено ~{}",
                format_bytes(bytes_before)
            ),
            freed_bytes: bytes_before,
            skipped_files: 0,
            success: true,
        })
    }

    fn revert(&self) -> Result<ApplyReport, String> {
        Err("Удалённые точки восстановления нельзя вернуть.".to_string())
    }

    fn inspect_items(&self) -> Vec<InspectItem> {
        match self.check_status() {
            TweakStatus::Cleanable { bytes, files } if files > 0 || bytes > 0 => {
                vec![InspectItem {
                    key: "sys:restore_points".to_string(),
                    category: "Теневые копии".to_string(),
                    title: format!("Теневые копии системного диска: {files} шт."),
                    subtitle: "Удаляются командой vssadmin delete shadows /all /quiet (необратимо)".to_string(),
                    bytes,
                    note: Some("Высокий риск".to_string()),
                    toggleable: false,
                }]
            }
            _ => Vec::new(),
        }
    }
}

struct EnableTrimTweak;

impl Tweak for EnableTrimTweak {
    fn meta(&self) -> TweakMetadata {
        TweakMetadata {
            id: "tweak_enable_trim",
            name: "Включить TRIM для SSD (DisableDeleteNotify = 0)",
            name_en: "Enable TRIM for SSD (DisableDeleteNotify = 0)",
            category: TweakCategory::Cleanup,
            section: CleanupSection::DiskOptimization,
            risk: RiskLevel::Safe,
            description: "Разрешает Windows отправлять SSD-накопителю команду TRIM при удалении файлов. Это помогает SSD сохранять скорость записи и дольше служить. На Windows 10/11 обычно уже включено.",
            description_en: "Allows Windows to send TRIM commands to SSDs when deleting files, maintaining write speed and drive longevity. Usually already enabled on Windows 10/11.",
            warning: Some("Применять нужно только если TRIM выключен. При откате команда вернёт DisableDeleteNotify = 1 (выключит TRIM)."),
            warning_en: Some("Only needed if TRIM is disabled. Reverting sets DisableDeleteNotify = 1 (disables TRIM)."),
            requires: &[],
            conflicts_with: &[],
            folder_path: None,
            safe_for_select_all: false,
            recommended_preset: CleanupPreset::Safe,
            hide_when_unavailable: false,
            reversible: true,
        }
    }

    fn check_status(&self) -> TweakStatus {
        let Ok(output) = hidden_command("fsutil")
            .args(["behavior", "query", "DisableDeleteNotify"])
            .output()
        else {
            return TweakStatus::Unavailable("Не удалось запустить fsutil".to_string());
        };
        if !output.status.success() {
            return TweakStatus::Unavailable("Нужны права администратора".to_string());
        }
        let text = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        match parse_trim_query_output(&text) {
            Some(true) => TweakStatus::Applied,
            Some(false) => TweakStatus::NotApplied,
            None => TweakStatus::Unavailable("Не удалось распознать ответ fsutil".to_string()),
        }
    }

    fn apply(&self) -> Result<ApplyReport, String> {
        let output = hidden_command("fsutil")
            .args(["behavior", "set", "DisableDeleteNotify", "0"])
            .output()
            .map_err(|e| format!("Не удалось запустить fsutil: {e}"))?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let out = String::from_utf8_lossy(&output.stdout).trim().to_string();
            return Err(format!(
                "fsutil завершился с ошибкой: {}",
                if err.is_empty() { out } else { err }
            ));
        }
        Ok(ApplyReport {
            tweak_id: "tweak_enable_trim",
            tweak_name: "Включить TRIM для SSD",
            message: "TRIM включён (DisableDeleteNotify = 0)".to_string(),
            freed_bytes: 0,
            skipped_files: 0,
            success: true,
        })
    }

    fn revert(&self) -> Result<ApplyReport, String> {
        let output = hidden_command("fsutil")
            .args(["behavior", "set", "DisableDeleteNotify", "1"])
            .output()
            .map_err(|e| format!("Не удалось запустить fsutil: {e}"))?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let out = String::from_utf8_lossy(&output.stdout).trim().to_string();
            return Err(format!(
                "fsutil завершился с ошибкой: {}",
                if err.is_empty() { out } else { err }
            ));
        }
        Ok(ApplyReport {
            tweak_id: "tweak_enable_trim",
            tweak_name: "Включить TRIM для SSD",
            message: "Откат выполнен: TRIM отключён (DisableDeleteNotify = 1)".to_string(),
            freed_bytes: 0,
            skipped_files: 0,
            success: true,
        })
    }
}

pub fn cleanup_tweaks() -> Vec<Arc<dyn Tweak>> {
    let win = windows_dir();
    let local = local_app_data();
    let roaming = roaming_app_data();
    let pdata = program_data();
    let pf = program_files();
    let sys_drive_root = PathBuf::from(format!("{}\\", system_drive()));

    let mut wer_paths = vec![
        pdata.join("Microsoft").join("Windows").join("WER").join("ReportArchive"),
        pdata.join("Microsoft").join("Windows").join("WER").join("ReportQueue"),
    ];
    if let Some(ref l) = local {
        wer_paths.push(l.join("Microsoft").join("Windows").join("WER").join("ReportArchive"));
        wer_paths.push(l.join("Microsoft").join("Windows").join("WER").join("ReportQueue"));
    }

    let d3ds_paths: Vec<PathBuf> = local.iter().map(|p| p.join("D3DSCache")).collect();
    let explorer_paths: Vec<PathBuf> = local
        .iter()
        .map(|p| p.join("Microsoft").join("Windows").join("Explorer"))
        .collect();
    let inet_paths: Vec<PathBuf> = local
        .iter()
        .map(|p| p.join("Microsoft").join("Windows").join("INetCache"))
        .collect();
    let crash_dump_paths: Vec<PathBuf> = local.iter().map(|p| p.join("CrashDumps")).collect();
    let ms_store_paths: Vec<PathBuf> = local
        .iter()
        .map(|p| {
            p.join("Packages")
                .join("Microsoft.WindowsStore_8wekyb3d8bbwe")
                .join("LocalCache")
        })
        .collect();

    let mut nvidia_cache_paths = Vec::new();
    if let Some(ref l) = local {
        nvidia_cache_paths.push(l.join("NVIDIA").join("DXCache"));
        nvidia_cache_paths.push(l.join("NVIDIA").join("GLCache"));
        nvidia_cache_paths.push(l.join("NVIDIA").join("OptixCache"));
        nvidia_cache_paths.push(l.join("NVIDIA Corporation").join("NV_Cache"));
    }
    if let Some(ref r) = roaming {
        nvidia_cache_paths.push(r.join("NVIDIA").join("ComputeCache"));
    }
    if let Some(up) = user_profile() {
        let local_low = up.join("AppData").join("LocalLow").join("NVIDIA");
        nvidia_cache_paths.push(local_low.join("DXCache"));
        nvidia_cache_paths.push(local_low.join("GLCache"));
        nvidia_cache_paths.push(local_low.join("OptixCache"));
        nvidia_cache_paths.push(local_low.join("PerDriverVersion").join("DXCache"));
        nvidia_cache_paths.push(local_low.join("PerDriverVersion").join("GLCache"));
    }
    nvidia_cache_paths.push(pdata.join("NVIDIA Corporation").join("NV_Cache"));
    let nvidia_backup_paths = vec![
        sys_drive_root.join("NVIDIA"),
        pf.join("NVIDIA Corporation").join("Installer2"),
    ];

    let mut amd_cache_paths = Vec::new();
    if let Some(ref l) = local {
        amd_cache_paths.push(l.join("AMD").join("DxCache"));
        amd_cache_paths.push(l.join("AMD").join("GLCache"));
    }

    let recent_paths: Vec<PathBuf> = roaming
        .iter()
        .map(|p| p.join("Microsoft").join("Windows").join("Recent"))
        .collect();

    vec![
        // --- Safe System cleanups ---
        Arc::new(FolderCleanupTweak {
            id: "cleanup_user_temp",
            name: "Временные файлы пользователя",
            name_en: "User Temporary Files",
            risk: RiskLevel::Safe,
            description: "Папка %TEMP% текущего пользователя. Здесь программы хранят временный кэш, логи установщиков и распакованные архивы.",
            description_en: "Current user's %TEMP% folder where apps store temporary cache, installer logs, and extracted archives.",
            warning: Some("Безопасно. Файлы, занятые работающими сейчас программами, будут автоматически пропущены."),
            warning_en: Some("Safe. Files currently in use by running apps are automatically skipped."),
            paths: vec![std::env::temp_dir()],
            filter: None,
            cleanmgr_keys: &[],
            hide_when_unavailable: false,
            stop_service: None,
        }),
        Arc::new(FolderCleanupTweak {
            id: "cleanup_windows_temp",
            name: "Системные временные файлы",
            name_en: "System Temporary Files",
            risk: RiskLevel::Safe,
            description: "Папки Windows\\Temp, SystemTemp, System32\\LogFiles, WDF и HiveUpload — очищает напрямую и через официальный обработчик «Временные файлы» из Очистки диска Windows.",
            description_en: "Windows\\Temp, SystemTemp, System32\\LogFiles, WDF, and HiveUpload — cleans directly and via Windows Disk Cleanup's official Temporary Files handler.",
            warning: Some("Безопасно. Используемые системой файлы автоматически пропускаются."),
            warning_en: Some("Safe. Files currently locked by Windows are skipped automatically."),
            paths: vec![win.join("Temp"), win.join("SystemTemp")],
            filter: None,
            cleanmgr_keys: &["Temporary Files"],
            hide_when_unavailable: false,
            stop_service: None,
        }),
        Arc::new(FolderCleanupTweak {
            id: "cleanup_windows_update",
            name: "Кэш обновлений Windows",
            name_en: "Windows Update Cache",
            risk: RiskLevel::Safe,
            description: "Скачанные пакеты Центра обновления Windows (SoftwareDistribution\\Download). После установки обновлений они больше не нужны.",
            description_en: "Downloaded Windows Update packages (SoftwareDistribution\\Download). Safe to remove once updates are installed.",
            warning: Some("Если обновление качается прямо сейчас, очистка его прервёт. Перед удалением служба wuauserv временно останавливается и затем запускается обратно (если была включена)."),
            warning_en: Some("If an update is downloading right now, this cancels it. The wuauserv service is temporarily paused and restarted if it was running."),
            paths: vec![win.join("SoftwareDistribution").join("Download")],
            filter: None,
            cleanmgr_keys: &[],
            hide_when_unavailable: false,
            stop_service: Some("wuauserv"),
        }),
        Arc::new(FolderCleanupTweak {
            id: "cleanup_delivery_optimization",
            name: "Файлы оптимизации доставки",
            name_en: "Delivery Optimization Files",
            risk: RiskLevel::Safe,
            description: "Кэш раздачи и загрузки обновлений Windows (Delivery Optimization). Очищается через официальный COM-обработчик службы DoSvc — точно так же, как в «Очистке диска» Windows.",
            description_en: "Windows Delivery Optimization cache. Cleaned via Microsoft's official DoSvc Disk Cleanup COM handler, matching cleanmgr.exe.",
            warning: Some("Безопасно. Очищает защищённый кэш службы DoSvc штатным способом без отключения служб."),
            warning_en: Some("Safe. Cleans DoSvc's protected cache via the official Windows handler without killing services."),
            paths: vec![win
                .join("ServiceProfiles")
                .join("NetworkService")
                .join("AppData")
                .join("Local")
                .join("Microsoft")
                .join("Windows")
                .join("DeliveryOptimization")
                .join("Cache")],
            filter: None,
            cleanmgr_keys: &["Delivery Optimization Files"],
            hide_when_unavailable: false,
            stop_service: None,
        }),
        Arc::new(CleanmgrCleanupTweak {
            id: "cleanup_defender_cache",
            name: "Служебные файлы Microsoft Defender",
            name_en: "Microsoft Defender Non-Critical Files",
            risk: RiskLevel::Safe,
            description: "Очищает некритичные диагностические журналы и временные копии Microsoft Defender (Support, LocalCopy) через обработчик Очистки диска. Занятые антивирусом старые логи ставятся в очередь на безопасное удаление при перезагрузке.",
            description_en: "Cleans non-critical Microsoft Defender diagnostic logs and temp copies (Support, LocalCopy). Logs locked by MsMpEng are scheduled via MoveFileExW for clean removal on next reboot.",
            warning: Some("Безопасно. Антивирусная защита, базы сигнатур, настройки и карантин НЕ затрагиваются."),
            warning_en: Some("Safe. Real-time protection, virus definitions, settings, and quarantine are untouched."),
            handler_keys: &["Windows Defender"],
            folder_path: Some(pdata.join("Microsoft").join("Windows Defender").join("Support")),
            reboot_delete_dirs: vec![
                pdata.join("Microsoft").join("Windows Defender").join("Support"),
                pdata.join("Microsoft").join("Windows Defender").join("LocalCopy"),
            ],
            hide_when_zero: false,
            force_dism_resetbase: false,
        }),
        Arc::new(CleanmgrCleanupTweak {
            id: "cleanup_windows_upgrade_logs",
            name: "Файлы журналов обновления Windows",
            name_en: "Windows Upgrade & Setup Log Files",
            risk: RiskLevel::Safe,
            description: "Удаляет старые журналы обновления, установки и сброса Windows (Windows\\Panther и Setup Logs). Занятые сейчас файлы ставятся в очередь на удаление при перезагрузке.",
            description_en: "Removes old Windows upgrade, setup, and reset log files (Windows\\Panther & Setup Logs). Currently locked log files are queued for removal on next reboot.",
            warning: Some("Безопасно. Нужны только для диагностики, если последнее крупное обновление Windows завершилось ошибкой."),
            warning_en: Some("Safe. Only needed for troubleshooting if a recent Windows feature upgrade failed."),
            handler_keys: &[
                "Windows Upgrade Log Files",
                "Setup Log Files",
                "Windows Reset Log Files",
            ],
            folder_path: Some(win.join("Panther")),
            reboot_delete_dirs: vec![win.join("Panther")],
            hide_when_zero: false,
            force_dism_resetbase: false,
        }),
        Arc::new(FolderCleanupTweak {
            id: "cleanup_directx_cache",
            name: "Кэш шейдеров DirectX",
            name_en: "DirectX Shader Cache",
            risk: RiskLevel::Safe,
            description: "Скомпилированные шейдеры игр и приложений (D3DSCache + официальный обработчик DirectX из Очистки диска). Windows создаст их заново при необходимости.",
            description_en: "Compiled shaders for games and apps (D3DSCache + official Disk Cleanup DirectX handler). Windows regenerates them automatically.",
            warning: Some("Безопасно. В некоторых играх при первом запуске после очистки возможны короткие фризы, пока шейдеры пересоздаются."),
            warning_en: Some("Safe. Some games may experience brief stutters on first launch while shaders recompile."),
            paths: d3ds_paths,
            filter: None,
            cleanmgr_keys: &["D3D Shader Cache"],
            hide_when_unavailable: false,
            stop_service: None,
        }),
        Arc::new(FolderCleanupTweak {
            id: "cleanup_nvidia_cache",
            name: "Кэш шейдеров NVIDIA",
            name_en: "NVIDIA Shader Cache",
            risk: RiskLevel::Safe,
            description: "Кэш шейдеров DirectX/OpenGL драйвера NVIDIA (DXCache, GLCache, NV_Cache). Часто занимает сотни мегабайт.",
            description_en: "NVIDIA driver DirectX/OpenGL shader caches (DXCache, GLCache, NV_Cache). Often grows to hundreds of megabytes.",
            warning: Some("Безопасно. Античиты не затрагивает; игры заново скомпилируют нужные шейдеры при первом запуске."),
            warning_en: Some("Safe. Does not affect anti-cheats; games recompile shaders as needed on first launch."),
            paths: nvidia_cache_paths,
            filter: None,
            cleanmgr_keys: &[],
            hide_when_unavailable: true,
            stop_service: None,
        }),
        Arc::new(FolderCleanupTweak {
            id: "cleanup_amd_cache",
            name: "Кэш шейдеров AMD",
            name_en: "AMD Shader Cache",
            risk: RiskLevel::Safe,
            description: "Кэш шейдеров драйвера AMD (DxCache, GLCache).",
            description_en: "AMD driver shader caches (DxCache, GLCache).",
            warning: Some("Безопасно. Игры автоматически пересоберут шейдеры при первом запуске."),
            warning_en: Some("Safe. Games automatically rebuild shaders on first launch."),
            paths: amd_cache_paths,
            filter: None,
            cleanmgr_keys: &[],
            hide_when_unavailable: true,
            stop_service: None,
        }),
        Arc::new(FolderCleanupTweak {
            id: "cleanup_thumbnails",
            name: "Эскизы проводника (Thumbnails)",
            name_en: "Explorer Thumbnails",
            risk: RiskLevel::Safe,
            description: "Кэш миниатюр изображений и видео (thumbcache_*.db). Использует официальный обработчик Проводника из Очистки диска, поэтому очищает даже занятые файлы эскизов.",
            description_en: "Image and video thumbnail cache (thumbcache_*.db). Uses Windows Shell's official Disk Cleanup handler to purge even Explorer-locked caches.",
            warning: Some("Безопасно. Windows автоматически пересоздаст миниатюры при открытии папок с фото и видео."),
            warning_en: Some("Safe. Windows automatically rebuilds thumbnails when you open media folders."),
            paths: explorer_paths.clone(),
            filter: Some(FileFilter {
                prefix: "thumbcache_",
                suffix: ".db",
            }),
            cleanmgr_keys: &["Thumbnail Cache"],
            hide_when_unavailable: false,
            stop_service: None,
        }),
        Arc::new(FolderCleanupTweak {
            id: "cleanup_icon_cache",
            name: "Кэш значков Проводника",
            name_en: "Explorer Icon Cache",
            risk: RiskLevel::Safe,
            description: "Удаляет кэш иконок (iconcache_*.db). Помогает, если значки на рабочем столе или панели задач отображаются некорректно.",
            description_en: "Removes icon cache files (iconcache_*.db). Helpful if desktop or taskbar icons appear broken.",
            warning: Some("Безопасно. Полностью иконки обновятся после перезапуска Проводника или перезагрузки ПК."),
            warning_en: Some("Safe. Icons refresh fully after restarting Explorer or rebooting."),
            paths: explorer_paths,
            filter: Some(FileFilter {
                prefix: "iconcache_",
                suffix: ".db",
            }),
            cleanmgr_keys: &[],
            hide_when_unavailable: false,
            stop_service: None,
        }),
        Arc::new(FolderCleanupTweak {
            id: "cleanup_inet_cache",
            name: "Временные файлы интернета",
            name_en: "Temporary Internet Files",
            risk: RiskLevel::Safe,
            description: "Системный кэш WinINet / INetCache — очищается через официальный обработчик Очистки диска Windows и напрямую по папке.",
            description_en: "System WinINet / INetCache — cleaned via Windows Disk Cleanup's official handler and direct folder sweep.",
            warning: Some("Безопасно. Не затрагивает сохранённые пароли и вкладки в браузерах."),
            warning_en: Some("Safe. Does not affect saved browser passwords or open tabs."),
            paths: inet_paths,
            filter: None,
            cleanmgr_keys: &["Internet Cache Files"],
            hide_when_unavailable: false,
            stop_service: None,
        }),
        Arc::new(FolderCleanupTweak {
            id: "cleanup_ms_store_cache",
            name: "Кэш Microsoft Store",
            name_en: "Microsoft Store Cache",
            risk: RiskLevel::Safe,
            description: "Локальный кэш магазина Microsoft Store (LocalCache). Помогает, если Store зависает или разросся.",
            description_en: "Local cache of the Microsoft Store app (LocalCache). Helpful when the Store slows down or bloats.",
            warning: Some("Безопасно. Установленные приложения и аккаунт Microsoft не затрагиваются."),
            warning_en: Some("Safe. Installed apps and your Microsoft account are untouched."),
            paths: ms_store_paths,
            filter: None,
            cleanmgr_keys: &[],
            hide_when_unavailable: true,
            stop_service: None,
        }),
        Arc::new(FolderCleanupTweak {
            id: "cleanup_crash_dumps",
            name: "Отчёты о сбоях программ (CrashDumps)",
            name_en: "App Crash Dumps (CrashDumps)",
            risk: RiskLevel::Safe,
            description: "Дампы памяти, которые Windows сохраняет при вылете игр и приложений (%LOCALAPPDATA%\\CrashDumps).",
            description_en: "Memory dumps saved by Windows when games or apps crash (%LOCALAPPDATA%\\CrashDumps).",
            warning: Some("Безопасно. Нужны только разработчикам для отладки вылетов."),
            warning_en: Some("Safe. Only needed if you are debugging recent app crashes."),
            paths: crash_dump_paths,
            filter: None,
            cleanmgr_keys: &[],
            hide_when_unavailable: false,
            stop_service: None,
        }),
        Arc::new(FolderCleanupTweak {
            id: "cleanup_wer",
            name: "Отчёты об ошибках Windows (WER)",
            name_en: "Windows Error Reports (WER)",
            risk: RiskLevel::Safe,
            description: "Архивы и очередь отчётов о сбоях программ Windows Error Reporting (ProgramData, AppData и обработчик Очистки диска).",
            description_en: "Archived and queued Windows Error Reporting crash logs via ProgramData, AppData, and Disk Cleanup's official handler.",
            warning: Some("Безопасно. Нужны только при анализе старых ошибок программ."),
            warning_en: Some("Safe. Only needed when troubleshooting past app crashes."),
            paths: wer_paths,
            filter: None,
            cleanmgr_keys: &["Windows Error Reporting Files"],
            hide_when_unavailable: false,
            stop_service: None,
        }),
        Arc::new(SystemLogsCleanupTweak),
        Arc::new(FontCacheCleanupTweak),
        Arc::new(InstallerTempCleanupTweak),
        Arc::new(FolderCleanupTweak {
            id: "cleanup_live_kernel_reports",
            name: "Дампы и отчёты ядра",
            name_en: "Live Kernel Reports",
            risk: RiskLevel::Safe,
            description: "Файлы диагностики сбоев ядра и видеодрайвера (LiveKernelReports). Иногда могут весить несколько гигабайт.",
            description_en: "Kernel and GPU driver diagnostic dumps (LiveKernelReports). Can sometimes grow to several gigabytes.",
            warning: Some("Безопасно. Эти файлы нужны только если вы прямо сейчас разбираете причину синего экрана или вылета драйвера."),
            warning_en: Some("Safe. Only needed if you are actively diagnosing a BSOD or driver crash."),
            paths: vec![win.join("LiveKernelReports")],
            filter: None,
            cleanmgr_keys: &[],
            hide_when_unavailable: false,
            stop_service: None,
        }),
        Arc::new(FolderCleanupTweak {
            id: "cleanup_minidump",
            name: "Дампы сбоев системы (Minidump / BSOD)",
            name_en: "System Error Crash Dumps (Minidump / BSOD)",
            risk: RiskLevel::Safe,
            description: "Короткие и полные дампы памяти после синих экранов (BSOD) из Очистки диска Windows.",
            description_en: "Small and full memory dumps created after blue screens (BSOD), using Windows Disk Cleanup handlers.",
            warning: Some("Безопасно. Удаляйте, если не планируете искать причину последних синих экранов."),
            warning_en: Some("Safe. Only needed if you plan to debug recent blue screens."),
            paths: vec![win.join("Minidump")],
            filter: None,
            cleanmgr_keys: &[
                "System error minidump files",
                "System error memory dump files",
            ],
            hide_when_unavailable: false,
            stop_service: None,
        }),
        Arc::new(FolderCleanupTweak {
            id: "cleanup_downloaded_program_files",
            name: "Загруженные файлы программ",
            name_en: "Downloaded Program Files",
            risk: RiskLevel::Safe,
            description: "Старая папка Downloaded Program Files (компоненты ActiveX) из Очистки диска Windows. В Windows 10/11 почти всегда пуста.",
            description_en: "Legacy Downloaded Program Files (ActiveX controls) from Disk Cleanup. Almost always empty on Windows 10/11.",
            warning: Some("Безопасно, актуально в основном для старых систем или программ."),
            warning_en: Some("Safe, mainly relevant to older Windows versions or legacy software."),
            paths: vec![win.join("Downloaded Program Files")],
            filter: None,
            cleanmgr_keys: &["Downloaded Program Files"],
            hide_when_unavailable: false,
            stop_service: None,
        }),
        Arc::new(CleanmgrCleanupTweak {
            id: "cleanup_windows_misc_caches",
            name: "Прочие служебные файлы Очистки диска",
            name_en: "Other Disk Cleanup Service Files",
            risk: RiskLevel::Safe,
            description: "Временные папки Active Setup, старые фрагменты ChkDsk (FOUND.*), архивы Центра отзывов, базы диагностики и кэш синхронизации из Очистки диска Windows.",
            description_en: "Active Setup temp folders, old ChkDsk fragments (FOUND.*), Feedback Hub archives, diagnostic databases, and temporary sync caches from Disk Cleanup.",
            warning: Some("Безопасно. Пункт появляется автоматически, только если в системе есть такие файлы."),
            warning_en: Some("Safe. Automatically appears only when such files exist on your system."),
            handler_keys: &[
                "Active Setup Temp Folders",
                "Old ChkDsk Files",
                "Diagnostic Data Viewer database files",
                "Feedback Hub Archive log files",
                "RetailDemo Offline Content",
                "Temporary Sync Files",
            ],
            folder_path: None,
            reboot_delete_dirs: Vec::new(),
            hide_when_zero: true,
            force_dism_resetbase: false,
        }),
        Arc::new(DnsFlushTweak),

        // --- Caution (Yellow dot) ---
        Arc::new(RecycleBinCleanupTweak),
        Arc::new(CleanmgrCleanupTweak {
            id: "cleanup_winsxs_dism",
            name: "Очистка обновлений Windows (WinSxS / ResetBase)",
            name_en: "Windows Update Cleanup (WinSxS / ResetBase)",
            risk: RiskLevel::Caution,
            description: "Запускает официальную «Очистку обновлений Windows» и принудительную очистку DISM (/StartComponentCleanup /ResetBase) для удаления устаревших пакетов, которые обычный cleanmgr держит 30 дней.",
            description_en: "Runs official Windows Update Cleanup plus DISM (/StartComponentCleanup /ResetBase) to purge superseded update packages that standard cleanmgr keeps for 30 days.",
            warning: Some("Операция занимает 1–3 минуты. После /ResetBase нельзя удалить уже установленные обновления Windows. Контрольная точка базовой сборки Windows 11 может остаться зарезервированной системой."),
            warning_en: Some("Takes 1–3 minutes. Installed Windows updates cannot be uninstalled after /ResetBase. Windows 11 checkpoint base packages may remain reserved by the OS."),
            handler_keys: &["Update Cleanup"],
            folder_path: None,
            reboot_delete_dirs: Vec::new(),
            hide_when_zero: false,
            force_dism_resetbase: true,
        }),
        Arc::new(CleanmgrCleanupTweak {
            id: "cleanup_driver_packages",
            name: "Старые пакеты драйверов Windows",
            name_en: "Old Device Driver Packages",
            risk: RiskLevel::Caution,
            description: "Официальная очистка устаревших копий драйверов из хранилища драйверов Windows (Device Driver Packages в Очистке диска). Активные драйверы не затрагиваются.",
            description_en: "Official Disk Cleanup handler for superseded device driver packages. Currently active drivers are never removed.",
            warning: Some("После удаления старых версий драйверов кнопка «Откатить драйвер» в Диспетчере устройств для них станет недоступна."),
            warning_en: Some("Removes previous driver copies so Device Manager's Roll Back Driver option will no longer be available for them."),
            handler_keys: &["Device Driver Packages"],
            folder_path: None,
            reboot_delete_dirs: Vec::new(),
            hide_when_zero: false,
            force_dism_resetbase: false,
        }),
        Arc::new(CleanmgrCleanupTweak {
            id: "cleanup_language_packs",
            name: "Неиспользуемые файлы языковых ресурсов",
            name_en: "Unused Language Resource Files",
            risk: RiskLevel::Caution,
            description: "Удаляет неиспользуемые языковые пакеты и раскладки клавиатуры, оставленные системой (пункт «Файлы языковых ресурсов» из Очистки диска).",
            description_en: "Removes unused Windows language packs and keyboard resources (Language Resource Files from Disk Cleanup).",
            warning: Some("Пункт появляется только при наличии неиспользуемых языковых файлов."),
            warning_en: Some("Appears only when unused language resource files are present."),
            handler_keys: &["Language Pack"],
            folder_path: None,
            reboot_delete_dirs: Vec::new(),
            hide_when_zero: true,
            force_dism_resetbase: false,
        }),
        Arc::new(FolderCleanupTweak {
            id: "cleanup_nvidia_installer_backup",
            name: "Резервные копии установщика NVIDIA",
            name_en: "NVIDIA Installer Backups",
            risk: RiskLevel::Caution,
            description: "Распакованные файлы прошлых установщиков драйверов NVIDIA (C:\\NVIDIA и Program Files\\NVIDIA Corporation\\Installer2).",
            description_en: "Extracted NVIDIA driver installer files (C:\\NVIDIA and Program Files\\NVIDIA Corporation\\Installer2).",
            warning: Some("При следующем удалении или восстановлении драйвера NVIDIA установщик может попросить скачать пакет заново. Текущий драйвер не затрагивается."),
            warning_en: Some("If you later repair or uninstall the NVIDIA driver, the installer may need to re-download files. Active drivers are unaffected."),
            paths: nvidia_backup_paths,
            filter: None,
            cleanmgr_keys: &[],
            hide_when_unavailable: true,
            stop_service: None,
        }),
        Arc::new(FolderCleanupTweak {
            id: "cleanup_recent",
            name: "История недавних файлов (Recent)",
            name_en: "Recent Files History (Recent)",
            risk: RiskLevel::Caution,
            description: "Очищает ярлыки недавно открытых файлов в «Быстром доступе» Проводника. Сами документы и файлы на диске НЕ удаляются.",
            description_en: "Clears shortcuts to recently opened files in Explorer Quick Access. Your actual documents and files are NOT deleted.",
            warning: Some("Список «Недавние файлы» в Проводнике станет пустым."),
            warning_en: Some("Your Recent Files list in File Explorer will be cleared."),
            paths: recent_paths,
            filter: None,
            cleanmgr_keys: &[],
            hide_when_unavailable: false,
            stop_service: None,
        }),
        Arc::new(EventLogsCleanupTweak),
        Arc::new(FolderCleanupTweak {
            id: "cleanup_prefetch",
            name: "Кэш предзагрузки (Prefetch)",
            name_en: "Prefetch Cache",
            risk: RiskLevel::Caution,
            description: "Файлы .pf, которые помогают Windows быстрее запускать часто используемые программы и игры.",
            description_en: ".pf files that help Windows launch frequently used apps and games faster.",
            warning: Some("Регулярная очистка НЕ ускоряет ПК. Первые 1–2 запуска программ после удаления будут чуть медленнее, пока Windows заново соберёт кэш."),
            warning_en: Some("Clearing Prefetch regularly does NOT speed up your PC. The first 1–2 launches after cleanup will be slightly slower while Windows rebuilds the cache."),
            paths: vec![win.join("Prefetch")],
            filter: None,
            cleanmgr_keys: &[],
            hide_when_unavailable: false,
            stop_service: None,
        }),

        // --- Danger (Red dot + confirmation modal) ---
        Arc::new(CleanmgrCleanupTweak {
            id: "cleanup_windows_old",
            name: "Предыдущая установка Windows (Windows.old / ESD)",
            name_en: "Previous Windows Installation (Windows.old / ESD)",
            risk: RiskLevel::Danger,
            description: "Копия предыдущей сборки и установочные ESD-файлы Windows после крупного обновления (Windows.old, $WINDOWS.~BT). Удаляется через официальный обработчик Windows (работает с защитой TrustedInstaller).",
            description_en: "Backup of your previous Windows build and ESD installation files after a major upgrade. Removed cleanly via Windows' official TrustedInstaller-backed handler.",
            warning: Some("Высокий риск! После удаления вы больше НЕ сможете откатить Windows на предыдущую версию. Необратимо."),
            warning_en: Some("High risk! After deletion you can NO LONGER roll back Windows to the previous version. Irreversible."),
            handler_keys: &[
                "Previous Installations",
                "Temporary Setup Files",
                "Upgrade Discarded Files",
                "Windows ESD installation files",
            ],
            folder_path: sys_drive_root
                .join("Windows.old")
                .exists()
                .then(|| sys_drive_root.join("Windows.old")),
            reboot_delete_dirs: Vec::new(),
            hide_when_zero: true,
            force_dism_resetbase: false,
        }),
        Arc::new(RestorePointsCleanupTweak),

        // --- Disk Optimization section ---
        Arc::new(EnableTrimTweak),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_test_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("create test dir");
        dir
    }

    #[test]
    fn parses_fsutil_trim_outputs() {
        let enabled = "NTFS DisableDeleteNotify = 0  (Выключено)\nReFS DisableDeleteNotify = 0";
        assert_eq!(parse_trim_query_output(enabled), Some(true));

        let disabled = "NTFS DisableDeleteNotify = 1  (Включено)";
        assert_eq!(parse_trim_query_output(disabled), Some(false));

        let mixed = "NTFS DisableDeleteNotify = 0\r\nReFS DisableDeleteNotify = 1\r\n";
        assert_eq!(parse_trim_query_output(mixed), Some(true));

        assert_eq!(parse_trim_query_output("unrelated output"), None);
    }

    #[test]
    fn parses_vssadmin_shadow_storage_and_count() {
        let en = "Shadow Copy Storage association\n   Used Shadow Copy Storage space: 2.5 GB (4%)\n   Maximum Shadow Copy Storage space: 10 GB (15%)";
        assert_eq!(
            parse_vss_used_bytes(en),
            (2.5_f64 * 1024.0 * 1024.0 * 1024.0).round() as u64
        );

        let ru = "Использовано места для хранения теневых копий: 512,5 МБ (1%)";
        assert_eq!(
            parse_vss_used_bytes(ru),
            (512.5_f64 * 1024.0 * 1024.0).round() as u64
        );

        let zero = "   Used Shadow Copy Storage space: 0 bytes (0%)";
        assert_eq!(parse_vss_used_bytes(zero), 0);

        let shadows = r"
Shadow Copy Volume: \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1
Shadow Copy Volume: \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy2
";
        assert_eq!(count_vss_shadows(shadows), 2);
    }

    #[test]
    fn scans_and_cleans_only_directory_contents() {
        let root = make_temp_test_dir("trix_cleanup_test");
        let sub = root.join("nested");
        fs::create_dir_all(&sub).expect("create nested dir");

        let file_a = root.join("a.tmp");
        let file_b = sub.join("b.log");
        fs::write(&file_a, vec![1u8; 100]).expect("write a");
        fs::write(&file_b, vec![2u8; 250]).expect("write b");

        let (bytes, files) = scan_directory(&root);
        assert_eq!(bytes, 350);
        assert_eq!(files, 2);

        let (freed, deleted, skipped) = clean_directory_contents(&root);
        assert_eq!(freed, 350);
        assert_eq!(deleted, 2);
        assert_eq!(skipped, 0);
        assert!(root.exists(), "root directory must never be deleted");
        assert!(!sub.exists(), "nested directory should be removed");
        assert_eq!(scan_directory(&root), (0, 0));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn filtered_cleanup_keeps_unrelated_files() {
        let root = make_temp_test_dir("trix_filter_test");
        let sub = root.join("keep_dir");
        fs::create_dir_all(&sub).expect("create sub");

        let thumb = root.join("thumbcache_256.db");
        let other = root.join("iconcache_32.db");
        let nested = sub.join("thumbcache_96.db");
        fs::write(&thumb, vec![1u8; 120]).expect("write thumb");
        fs::write(&other, vec![2u8; 80]).expect("write other");
        fs::write(&nested, vec![3u8; 50]).expect("write nested");

        let filter = Some(FileFilter {
            prefix: "thumbcache_",
            suffix: ".db",
        });

        let (bytes, files) = scan_directory_filtered(&root, filter);
        assert_eq!(bytes, 120);
        assert_eq!(files, 1);

        let (freed, deleted, skipped) = clean_directory_contents_filtered(&root, filter);
        assert_eq!(freed, 120);
        assert_eq!(deleted, 1);
        assert_eq!(skipped, 0);
        assert!(!thumb.exists());
        assert!(other.exists());
        assert!(sub.exists());
        assert!(nested.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn lists_at_least_one_fixed_drive() {
        let drives = list_fixed_drives();
        assert!(!drives.is_empty(), "expected at least one fixed drive");
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn skips_locked_and_readonly_files_during_scan() {
        use std::io::Write;
        use std::os::windows::fs::OpenOptionsExt;

        let root = make_temp_test_dir("trix_deletable_test");
        let normal = root.join("normal.tmp");
        let locked = root.join("locked.tmp");
        let readonly = root.join("readonly.tmp");

        fs::write(&normal, vec![1u8; 100]).expect("write normal");
        fs::write(&readonly, vec![3u8; 70]).expect("write readonly");

        let mut perms = fs::metadata(&readonly).expect("meta").permissions();
        perms.set_readonly(true);
        fs::set_permissions(&readonly, perms).expect("set readonly");

        // Hold exclusive lock (share_mode = 0) so Windows forbids DELETE access
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .share_mode(0)
                .open(&locked)
                .expect("open locked");
            f.write_all(&vec![2u8; 250]).expect("write locked");
            f.flush().expect("flush locked");

            assert!(is_file_deletable(&normal));
            assert!(!is_file_deletable(&locked));
            assert!(!is_file_deletable(&readonly));

            // Smart scan sees only the normal deletable file (100 bytes, 1 file)
            assert_eq!(scan_directory(&root), (100, 1));
            // Raw scan sees all 3 files (420 bytes, 3 files)
            assert_eq!(scan_directory_raw(&root, None), (420, 3));
        }

        // Once the lock is released, locked.tmp becomes deletable
        assert!(is_file_deletable(&locked));
        assert_eq!(scan_directory(&root), (350, 2));

        // Clear readonly so cleanup succeeds
        let mut perms = fs::metadata(&readonly).expect("meta").permissions();
        perms.set_readonly(false);
        fs::set_permissions(&readonly, perms).expect("unset readonly");
        assert!(is_file_deletable(&readonly));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn exclusions_preserve_unchecked_files() {
        let root = make_temp_test_dir("trix_excl_test");
        let keep = root.join("keep.tmp");
        let drop_me = root.join("remove.tmp");
        fs::write(&keep, vec![1u8; 150]).expect("write keep");
        fs::write(&drop_me, vec![2u8; 200]).expect("write drop");

        let mut excluded = HashSet::new();
        excluded.insert(path_exclusion_key(&keep));

        let (freed, deleted, skipped) =
            clean_directory_contents_with_exclusions(&root, None, &excluded);
        assert_eq!(freed, 200);
        assert_eq!(deleted, 1);
        assert_eq!(skipped, 0);
        assert!(keep.exists(), "excluded file must remain on disk");
        assert!(!drop_me.exists(), "non-excluded file should be removed");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn installer_temp_collector_only_picks_msi_tmp_and_protects_msi_packages() {
        let root = make_temp_test_dir("trix_installer_tmp_test");
        let orphan_dir = root.join("MSI260C.tmp-");
        let guid_dir = root.join("{551A9F27-882C-44DB-8431-CDFC72308CBE}");
        let patch_cache = root.join("$PatchCache$");
        fs::create_dir_all(&orphan_dir).unwrap();
        fs::create_dir_all(&guid_dir).unwrap();
        fs::create_dir_all(&patch_cache).unwrap();

        let orphan_file = orphan_dir.join("setup.cab");
        let root_tmp = root.join("abort.tmp");
        let real_msi = root.join("123abc.msi");
        let real_msp = root.join("456def.msp");
        let guid_ico = guid_dir.join("app.ico");
        let patch_file = patch_cache.join("baseline.bin");

        fs::write(&orphan_file, vec![1u8; 400]).unwrap();
        fs::write(&root_tmp, vec![2u8; 100]).unwrap();
        fs::write(&real_msi, vec![3u8; 900]).unwrap();
        fs::write(&real_msp, vec![4u8; 800]).unwrap();
        fs::write(&guid_ico, vec![5u8; 200]).unwrap();
        fs::write(&patch_file, vec![6u8; 700]).unwrap();

        let (files, dirs) = collect_installer_temp_files(&root);
        let paths: HashSet<PathBuf> = files.iter().map(|(p, _)| p.clone()).collect();
        assert!(paths.contains(&orphan_file));
        assert!(paths.contains(&root_tmp));
        assert!(!paths.contains(&real_msi));
        assert!(!paths.contains(&real_msp));
        assert!(!paths.contains(&guid_ico));
        assert!(!paths.contains(&patch_file));
        assert_eq!(dirs, vec![orphan_dir]);

        let _ = fs::remove_dir_all(&root);
    }
}
