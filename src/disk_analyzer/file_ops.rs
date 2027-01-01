use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::disk_analyzer::model::{format_unix_datetime, FileNodeState, ScanSnapshot};
use crate::disk_analyzer::safety::{classify_path_safety, PathSafety};
use crate::i18n::{format_size_unit, tr, Language, SizeUnit};
use crate::tweaks::cleanup::open_folder_in_explorer;
use crate::uninstaller::runner::move_to_recycle_bin;
use crate::uninstaller::traces::is_hard_blocked_fs_path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardFileOp {
    Copy,
    Cut,
}

/// Checks whether deleting or modifying `path` is strictly prohibited.
pub fn is_delete_blocked(path: &Path) -> Option<String> {
    let s = path.to_string_lossy();
    if let PathSafety::Blocked {
        reason_ru,
        reason_en,
    } = classify_path_safety(&s)
    {
        return Some(format!("{reason_ru} / {reason_en}"));
    }
    if is_hard_blocked_fs_path(path) {
        return Some("Критический системный путь — удаление заблокировано.".to_string());
    }
    None
}

/// Opens a folder in Explorer, or highlights the exact file using `explorer.exe /select,"<path>"`.
pub fn show_in_explorer(path: &Path, is_dir: bool) -> Result<(), String> {
    if is_dir {
        return open_folder_in_explorer(path);
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let arg = format!("/select,\"{}\"", path.to_string_lossy());
        Command::new("explorer.exe")
            .raw_arg(arg)
            .spawn()
            .map_err(|e| format!("Не удалось открыть Проводник: {e}"))?;
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = path;
        Err("Explorer is Windows-only".to_string())
    }
}

/// Opens an interactive Command Prompt window positioned at `dir` (or parent directory of a file).
pub fn open_cmd_in_dir(path: &Path) -> Result<(), String> {
    let target_dir = if path.is_dir() {
        path.to_path_buf()
    } else {
        path.parent()
            .map(PathBuf::from)
            .ok_or_else(|| "Не удалось определить родительскую папку.".to_string())?
    };
    if !target_dir.is_dir() {
        return Err(format!("Папка не найдена: {}", target_dir.display()));
    }
    #[cfg(target_os = "windows")]
    {
        Command::new("cmd.exe")
            .args(["/K", "cd", "/d"])
            .arg(&target_dir)
            .spawn()
            .map_err(|e| format!("Не удалось открыть командную строку: {e}"))?;
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = target_dir;
        Err("cmd.exe is Windows-only".to_string())
    }
}

#[cfg(target_os = "windows")]
fn wide_nul(s: &str) -> Vec<u16> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Places files/folders on the native Windows `CF_HDROP` clipboard with Copy or Cut effect.
#[cfg(target_os = "windows")]
pub fn set_clipboard_files(paths: &[PathBuf], op: ClipboardFileOp) -> Result<(), String> {
    use core::ffi::c_void;

    if paths.is_empty() {
        return Err("Список файлов пуст.".to_string());
    }

    #[repr(C)]
    struct DropFiles {
        p_files: u32,
        pt_x: i32,
        pt_y: i32,
        f_nc: i32,
        f_wide: i32,
    }

    #[link(name = "user32")]
    extern "system" {
        fn OpenClipboard(hwnd_new_owner: *mut c_void) -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(u_format: u32, h_mem: *mut c_void) -> *mut c_void;
        fn CloseClipboard() -> i32;
        fn RegisterClipboardFormatW(lpsz_format: *const u16) -> u32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> *mut c_void;
        fn GlobalLock(h_mem: *mut c_void) -> *mut c_void;
        fn GlobalUnlock(h_mem: *mut c_void) -> i32;
        fn GlobalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    const GMEM_MOVEABLE_ZEROINIT: u32 = 0x0042;
    const CF_HDROP: u32 = 15;

    let mut wide_list: Vec<u16> = Vec::new();
    for p in paths {
        use std::os::windows::ffi::OsStrExt;
        wide_list.extend(p.as_os_str().encode_wide());
        wide_list.push(0);
    }
    wide_list.push(0); // double-NUL terminator

    let drop_size = core::mem::size_of::<DropFiles>() + wide_list.len() * 2;
    let h_drop = unsafe { GlobalAlloc(GMEM_MOVEABLE_ZEROINIT, drop_size) };
    if h_drop.is_null() {
        return Err("GlobalAlloc failed for CF_HDROP".to_string());
    }
    unsafe {
        let ptr = GlobalLock(h_drop) as *mut u8;
        if ptr.is_null() {
            GlobalFree(h_drop);
            return Err("GlobalLock failed for CF_HDROP".to_string());
        }
        let header = DropFiles {
            p_files: core::mem::size_of::<DropFiles>() as u32,
            pt_x: 0,
            pt_y: 0,
            f_nc: 0,
            f_wide: 1,
        };
        core::ptr::write_unaligned(ptr as *mut DropFiles, header);
        core::ptr::copy_nonoverlapping(
            wide_list.as_ptr() as *const u8,
            ptr.add(core::mem::size_of::<DropFiles>()),
            wide_list.len() * 2,
        );
        GlobalUnlock(h_drop);
    }

    let h_eff = unsafe { GlobalAlloc(GMEM_MOVEABLE_ZEROINIT, 4) };
    if h_eff.is_null() {
        unsafe { GlobalFree(h_drop) };
        return Err("GlobalAlloc failed for DropEffect".to_string());
    }
    let eff_val: u32 = match op {
        ClipboardFileOp::Copy => 1, // DROPEFFECT_COPY
        ClipboardFileOp::Cut => 2,  // DROPEFFECT_MOVE
    };
    unsafe {
        let ptr = GlobalLock(h_eff) as *mut u32;
        if !ptr.is_null() {
            *ptr = eff_val;
            GlobalUnlock(h_eff);
        }
    }

    let fmt_name = wide_nul("Preferred DropEffect");
    let eff_fmt = unsafe { RegisterClipboardFormatW(fmt_name.as_ptr()) };

    if unsafe { OpenClipboard(core::ptr::null_mut()) } == 0 {
        unsafe {
            GlobalFree(h_drop);
            GlobalFree(h_eff);
        }
        return Err("Буфер обмена занят другой программой.".to_string());
    }

    let ok_drop = unsafe {
        EmptyClipboard();
        !SetClipboardData(CF_HDROP, h_drop).is_null()
    };
    if !ok_drop {
        unsafe {
            GlobalFree(h_drop);
            GlobalFree(h_eff);
            CloseClipboard();
        }
        return Err("Не удалось записать файлы в буфер обмена.".to_string());
    }
    if eff_fmt != 0 {
        let set_ok = unsafe { !SetClipboardData(eff_fmt, h_eff).is_null() };
        if !set_ok {
            unsafe { GlobalFree(h_eff) };
        }
    } else {
        unsafe { GlobalFree(h_eff) };
    }
    unsafe { CloseClipboard() };
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn set_clipboard_files(_paths: &[PathBuf], _op: ClipboardFileOp) -> Result<(), String> {
    Err("Clipboard files are Windows-only".to_string())
}

/// Reads native Windows `CF_HDROP` files and `Preferred DropEffect` (Copy/Cut) if present.
#[cfg(target_os = "windows")]
pub fn get_clipboard_files() -> Option<(Vec<PathBuf>, ClipboardFileOp)> {
    use core::ffi::c_void;

    #[link(name = "user32")]
    extern "system" {
        fn IsClipboardFormatAvailable(format: u32) -> i32;
        fn OpenClipboard(hwnd_new_owner: *mut c_void) -> i32;
        fn GetClipboardData(u_format: u32) -> *mut c_void;
        fn CloseClipboard() -> i32;
        fn RegisterClipboardFormatW(lpsz_format: *const u16) -> u32;
    }
    #[link(name = "shell32")]
    extern "system" {
        fn DragQueryFileW(
            h_drop: *mut c_void,
            i_file: u32,
            lpsz_file: *mut u16,
            cch: u32,
        ) -> u32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalLock(h_mem: *mut c_void) -> *mut c_void;
        fn GlobalUnlock(h_mem: *mut c_void) -> i32;
    }

    const CF_HDROP: u32 = 15;
    if unsafe { IsClipboardFormatAvailable(CF_HDROP) } == 0 {
        return None;
    }
    if unsafe { OpenClipboard(core::ptr::null_mut()) } == 0 {
        return None;
    }
    let h_drop = unsafe { GetClipboardData(CF_HDROP) };
    if h_drop.is_null() {
        unsafe { CloseClipboard() };
        return None;
    }

    let count = unsafe { DragQueryFileW(h_drop, u32::MAX, core::ptr::null_mut(), 0) };
    let mut files = Vec::with_capacity(count as usize);
    for idx in 0..count {
        let len = unsafe { DragQueryFileW(h_drop, idx, core::ptr::null_mut(), 0) };
        if len == 0 {
            continue;
        }
        let mut buf = vec![0u16; len as usize + 1];
        let got = unsafe { DragQueryFileW(h_drop, idx, buf.as_mut_ptr(), buf.len() as u32) };
        if got > 0 {
            files.push(PathBuf::from(String::from_utf16_lossy(&buf[..got as usize])));
        }
    }

    let fmt_name = wide_nul("Preferred DropEffect");
    let eff_fmt = unsafe { RegisterClipboardFormatW(fmt_name.as_ptr()) };
    let mut op = ClipboardFileOp::Copy;
    if eff_fmt != 0 {
        let h_eff = unsafe { GetClipboardData(eff_fmt) };
        if !h_eff.is_null() {
            let ptr = unsafe { GlobalLock(h_eff) as *const u32 };
            if !ptr.is_null() {
                let val = unsafe { *ptr };
                if (val & 2) != 0 && (val & 1) == 0 {
                    op = ClipboardFileOp::Cut;
                }
                unsafe { GlobalUnlock(h_eff) };
            }
        }
    }

    unsafe { CloseClipboard() };
    if files.is_empty() {
        None
    } else {
        Some((files, op))
    }
}

#[cfg(not(target_os = "windows"))]
pub fn get_clipboard_files() -> Option<(Vec<PathBuf>, ClipboardFileOp)> {
    None
}

/// Checks quickly without locking clipboard if `CF_HDROP` files are available.
#[cfg(target_os = "windows")]
pub fn clipboard_has_files() -> bool {
    #[link(name = "user32")]
    extern "system" {
        fn IsClipboardFormatAvailable(format: u32) -> i32;
    }
    unsafe { IsClipboardFormatAvailable(15) != 0 }
}

#[cfg(not(target_os = "windows"))]
pub fn clipboard_has_files() -> bool {
    false
}

fn non_clobbering_dest(dest_dir: &Path, src: &Path) -> PathBuf {
    let fname = src
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "item".to_string());
    let cand = dest_dir.join(&fname);
    if !cand.exists() {
        return cand;
    }
    let is_dir = src.is_dir();
    let (stem, ext) = if is_dir {
        (fname.clone(), String::new())
    } else {
        match fname.rfind('.') {
            Some(dot) if dot > 0 => (fname[..dot].to_string(), fname[dot..].to_string()),
            _ => (fname.clone(), String::new()),
        }
    };
    for i in 2..10_000 {
        let next = dest_dir.join(format!("{stem} ({i}){ext}"));
        if !next.exists() {
            return next;
        }
    }
    cand
}

fn copy_dir_recursive_safe(src: &Path, dst: &Path) -> Result<(usize, u64), String> {
    fs::create_dir_all(dst).map_err(|e| format!("Не удалось создать папку {}: {e}", dst.display()))?;
    let mut count = 0usize;
    let mut bytes = 0u64;
    let rd = fs::read_dir(src).map_err(|e| format!("Не удалось прочитать {}: {e}", src.display()))?;
    for entry in rd.flatten() {
        let p = entry.path();
        let meta = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let target = dst.join(entry.file_name());
        if meta.is_dir() {
            let (c, b) = copy_dir_recursive_safe(&p, &target)?;
            count += c;
            bytes = bytes.saturating_add(b);
        } else if meta.is_file() {
            let b = fs::copy(&p, &target)
                .map_err(|e| format!("Ошибка копирования {}: {e}", p.display()))?;
            count += 1;
            bytes = bytes.saturating_add(b);
        }
    }
    Ok((count, bytes))
}

fn is_same_or_inside(parent: &Path, child: &Path) -> bool {
    let p_norm = parent
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    let c_norm = child
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    c_norm == p_norm
        || c_norm
            .strip_prefix(&p_norm)
            .is_some_and(|rest| rest.starts_with('\\'))
}

/// Pastes (copies or moves) files/folders into `dest_dir` with system-block & self-recursion guards.
pub fn paste_files_into_dir(
    sources: &[PathBuf],
    op: ClipboardFileOp,
    dest_dir: &Path,
) -> Result<(usize, u64), String> {
    if !dest_dir.is_dir() {
        return Err("Целевая папка не найдена.".to_string());
    }
    if let Some(reason) = is_delete_blocked(dest_dir) {
        return Err(format!("Вставка в системную папку заблокирована: {reason}"));
    }

    let mut total_items = 0usize;
    let mut total_bytes = 0u64;

    for src in sources {
        if !src.exists() {
            continue;
        }
        if src.is_dir() && is_same_or_inside(src, dest_dir) {
            return Err("Нельзя вставить папку саму в себя.".to_string());
        }
        if op == ClipboardFileOp::Cut {
            if let Some(reason) = is_delete_blocked(src) {
                return Err(format!("Перемещение заблокировано: {reason}"));
            }
        }

        let dst = non_clobbering_dest(dest_dir, src);
        match op {
            ClipboardFileOp::Copy => {
                if src.is_dir() {
                    let (c, b) = copy_dir_recursive_safe(src, &dst)?;
                    total_items += c.max(1);
                    total_bytes = total_bytes.saturating_add(b);
                } else {
                    let b = fs::copy(src, &dst)
                        .map_err(|e| format!("Ошибка копирования {}: {e}", src.display()))?;
                    total_items += 1;
                    total_bytes = total_bytes.saturating_add(b);
                }
            }
            ClipboardFileOp::Cut => {
                if fs::rename(src, &dst).is_ok() {
                    total_items += 1;
                    if let Ok(m) = fs::metadata(&dst) {
                        if m.is_file() {
                            total_bytes = total_bytes.saturating_add(m.len());
                        }
                    }
                } else if src.is_dir() {
                    let (c, b) = copy_dir_recursive_safe(src, &dst)?;
                    let _ = delete_permanently_fast(src);
                    total_items += c.max(1);
                    total_bytes = total_bytes.saturating_add(b);
                } else {
                    let b = fs::copy(src, &dst)
                        .map_err(|e| format!("Ошибка перемещения {}: {e}", src.display()))?;
                    let _ = delete_permanently_fast(src);
                    total_items += 1;
                    total_bytes = total_bytes.saturating_add(b);
                }
            }
        }
    }

    Ok((total_items, total_bytes))
}

fn estimate_size_quick(path: &Path, limit: usize) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    let mut stack = vec![path.to_path_buf()];
    let mut total = 0u64;
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        if let Ok(rd) = fs::read_dir(dir) {
            for e in rd.flatten() {
                if seen >= limit {
                    return total;
                }
                seen += 1;
                if let Ok(m) = fs::symlink_metadata(e.path()) {
                    if m.file_type().is_symlink() {
                        continue;
                    }
                    if m.is_dir() {
                        stack.push(e.path());
                    } else {
                        total = total.saturating_add(m.len());
                    }
                }
            }
        }
    }
    total
}

#[derive(Debug, Clone)]
pub struct DeleteOutcome {
    pub state: FileNodeState,
    pub removed_items: usize,
    #[allow(dead_code)]
    pub bytes_affected: u64,
    pub physically_freed_bytes: u64,
    pub moved_to_recycle_bytes: u64,
    pub warning: Option<String>,
}

/// Queries live free space on the volume containing `path_or_root` via `GetDiskFreeSpaceExW`.
#[cfg(target_os = "windows")]
pub fn query_volume_free_bytes(path_or_root: &str) -> Option<u64> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            lp_directory_name: *const u16,
            lp_free_bytes_available_to_caller: *mut u64,
            lp_total_number_of_bytes: *mut u64,
            lp_total_number_of_free_bytes: *mut u64,
        ) -> i32;
    }
    let clean = path_or_root.trim();
    let b = clean.as_bytes();
    let root = if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        format!("{}:\\", b[0] as char)
    } else if clean.starts_with('[') {
        return None;
    } else {
        clean.to_string()
    };
    let w = wide_nul(&root);
    let mut avail = 0u64;
    let mut total = 0u64;
    let mut total_free = 0u64;
    let ok = unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut avail, &mut total, &mut total_free) };
    if ok != 0 {
        Some(total_free)
    } else {
        None
    }
}

#[cfg(not(target_os = "windows"))]
pub fn query_volume_free_bytes(_path_or_root: &str) -> Option<u64> {
    None
}

/// Moves a file or directory to the Windows Recycle Bin with hard system-path protection
/// and verifies the actual filesystem state afterwards.
pub fn delete_to_recycle_bin(path: &Path) -> Result<DeleteOutcome, String> {
    if let Some(reason) = is_delete_blocked(path) {
        return Err(reason);
    }
    if fs::symlink_metadata(path).is_err() {
        return Ok(DeleteOutcome {
            state: FileNodeState::Unavailable,
            removed_items: 0,
            bytes_affected: 0,
            physically_freed_bytes: 0,
            moved_to_recycle_bytes: 0,
            warning: None,
        });
    }
    let est = estimate_size_quick(path, 20_000);
    let ok = move_to_recycle_bin(path);
    let still_exists = fs::symlink_metadata(path).is_ok();
    if ok && !still_exists {
        Ok(DeleteOutcome {
            state: FileNodeState::MovedToRecycleBin,
            removed_items: 1,
            bytes_affected: est,
            physically_freed_bytes: 0,
            moved_to_recycle_bytes: est,
            warning: None,
        })
    } else if !ok && !still_exists {
        Ok(DeleteOutcome {
            state: FileNodeState::Unavailable,
            removed_items: 0,
            bytes_affected: est,
            physically_freed_bytes: 0,
            moved_to_recycle_bytes: 0,
            warning: Some("Объект исчез во время операции.".to_string()),
        })
    } else {
        Ok(DeleteOutcome {
            state: FileNodeState::Unconfirmed,
            removed_items: 0,
            bytes_affected: est,
            physically_freed_bytes: 0,
            moved_to_recycle_bytes: 0,
            warning: Some(format!(
                "Перемещение в Корзину не подтверждено — объект остался на диске: {}",
                path.display()
            )),
        })
    }
}

#[cfg(target_os = "windows")]
fn posix_delete_single(path: &Path) -> Result<(), String> {
    use core::ffi::c_void;

    #[repr(C)]
    struct FileDispositionInfoEx {
        flags: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn SetFileInformationByHandle(
            h_file: *mut c_void,
            file_information_class: i32,
            lp_file_information: *const c_void,
            dw_buffer_size: u32,
        ) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    const DELETE_ACCESS: u32 = 0x0001_0000;
    const FILE_SHARE_ALL: u32 = 0x01 | 0x02 | 0x04;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_DISPOSITION_INFO_EX: i32 = 21;
    // DELETE | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE
    const DISPOSITION_FLAGS: u32 = 0x01 | 0x02 | 0x10;
    let invalid_handle: *mut c_void = (-1isize) as *mut c_void;

    let path_w = wide_nul(&path.to_string_lossy());
    let h = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            DELETE_ACCESS,
            FILE_SHARE_ALL,
            core::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            core::ptr::null_mut(),
        )
    };
    if h != invalid_handle && !h.is_null() {
        let info = FileDispositionInfoEx {
            flags: DISPOSITION_FLAGS,
        };
        let ok = unsafe {
            SetFileInformationByHandle(
                h,
                FILE_DISPOSITION_INFO_EX,
                &info as *const _ as *const c_void,
                core::mem::size_of::<FileDispositionInfoEx>() as u32,
            )
        };
        unsafe { CloseHandle(h) };
        if ok != 0 {
            return Ok(());
        }
    }

    // Fallback for non-NTFS volumes (FAT32/exFAT) or unsupported flags
    if let Ok(meta) = fs::symlink_metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
        if meta.is_dir() && !meta.file_type().is_symlink() {
            fs::remove_dir(path)
                .map_err(|e| format!("Не удалось удалить папку {}: {e}", path.display()))
        } else {
            fs::remove_file(path)
                .or_else(|_| fs::remove_dir(path))
                .map_err(|e| format!("Не удалось удалить {}: {e}", path.display()))
        }
    } else {
        Ok(())
    }
}

#[cfg(not(target_os = "windows"))]
fn posix_delete_single(path: &Path) -> Result<(), String> {
    if path.is_dir() {
        fs::remove_dir(path).map_err(|e| e.to_string())
    } else {
        fs::remove_file(path).map_err(|e| e.to_string())
    }
}

/// Fast permanent deletion (`Shift+Del`) using `FileDispositionInfoEx` (`DELETE | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE`).
/// Never follows symlinks/junctions, strictly enforces system-path blocklist, and verifies the real filesystem state.
pub fn delete_permanently_fast(path: &Path) -> Result<DeleteOutcome, String> {
    if let Some(reason) = is_delete_blocked(path) {
        return Err(reason);
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => {
            return Ok(DeleteOutcome {
                state: FileNodeState::Unavailable,
                removed_items: 0,
                bytes_affected: 0,
                physically_freed_bytes: 0,
                moved_to_recycle_bytes: 0,
                warning: None,
            });
        }
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        let len = if meta.is_file() { meta.len() } else { 0 };
        posix_delete_single(path)?;
        let still_exists = fs::symlink_metadata(path).is_ok();
        return if !still_exists {
            Ok(DeleteOutcome {
                state: FileNodeState::PermanentlyDeleted,
                removed_items: 1,
                bytes_affected: len,
                physically_freed_bytes: len,
                moved_to_recycle_bytes: 0,
                warning: None,
            })
        } else {
            Ok(DeleteOutcome {
                state: FileNodeState::Unconfirmed,
                removed_items: 0,
                bytes_affected: len,
                physically_freed_bytes: 0,
                moved_to_recycle_bytes: 0,
                warning: Some(format!(
                    "Файл остался на диске после удаления: {}",
                    path.display()
                )),
            })
        };
    }

    // Iterative post-order traversal avoids stack overflow on deeply nested trees
    let mut stack: Vec<(PathBuf, bool)> = vec![(path.to_path_buf(), false)];
    let mut removed_count = 0usize;
    let mut freed_bytes = 0u64;
    let mut first_err: Option<String> = None;

    while let Some((cur, visited)) = stack.pop() {
        if visited {
            match posix_delete_single(&cur) {
                Ok(()) => removed_count += 1,
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
            continue;
        }
        let Ok(m) = fs::symlink_metadata(&cur) else {
            continue;
        };
        if m.file_type().is_symlink() || !m.is_dir() {
            let sz = if m.is_file() { m.len() } else { 0 };
            match posix_delete_single(&cur) {
                Ok(()) => {
                    removed_count += 1;
                    freed_bytes = freed_bytes.saturating_add(sz);
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
            continue;
        }
        stack.push((cur.clone(), true));
        if let Ok(rd) = fs::read_dir(&cur) {
            for e in rd.flatten() {
                stack.push((e.path(), false));
            }
        }
    }

    let still_exists = fs::symlink_metadata(path).is_ok();
    if let Some(err) = first_err.as_ref() {
        if removed_count == 0 && still_exists {
            return Err(err.clone());
        }
    }
    if !still_exists {
        Ok(DeleteOutcome {
            state: FileNodeState::PermanentlyDeleted,
            removed_items: removed_count,
            bytes_affected: freed_bytes,
            physically_freed_bytes: freed_bytes,
            moved_to_recycle_bytes: 0,
            warning: None,
        })
    } else {
        Ok(DeleteOutcome {
            state: FileNodeState::Unconfirmed,
            removed_items: removed_count,
            bytes_affected: freed_bytes,
            physically_freed_bytes: freed_bytes,
            moved_to_recycle_bytes: 0,
            warning: first_err.or_else(|| {
                Some(format!(
                    "Папка удалена не полностью — часть объектов осталась: {}",
                    path.display()
                ))
            }),
        })
    }
}

fn csv_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        if ch == '"' {
            out.push('"');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

/// Exports `root_id` and its descendants in WizTree-compatible CSV format.
pub fn export_subtree_to_csv(
    snap: &ScanSnapshot,
    root_id: u32,
    dest: &Path,
) -> Result<(usize, u64), String> {
    let file = File::create(dest).map_err(|e| format!("Не удалось создать CSV: {e}"))?;
    let mut w = BufWriter::with_capacity(64 * 1024, file);
    // UTF-8 BOM so Excel opens Cyrillic paths properly
    w.write_all(&[0xEF, 0xBB, 0xBF]).map_err(|e| e.to_string())?;
    w.write_all(b"File Name,Size,Allocated,Modified,Attributes,Files,Folders\r\n")
        .map_err(|e| e.to_string())?;

    let mut stack = vec![root_id];
    let mut rows = 0usize;
    while let Some(id) = stack.pop() {
        let Some(node) = snap.nodes.get(id as usize) else {
            continue;
        };
        let mut path = snap.node_path(id);
        if node.is_dir() && !path.ends_with('\\') && !path.ends_with('/') {
            path.push('\\');
        }
        let mod_s = format_unix_datetime(node.modified_unix);
        let attrs = node.attrs_string();
        writeln!(
            w,
            "{},{},{},{},{},{},{}",
            csv_escape(&path),
            node.logical_size,
            node.physical_size,
            csv_escape(&mod_s),
            csv_escape(&attrs),
            node.file_count,
            node.dir_count
        )
        .map_err(|e| e.to_string())?;
        rows += 1;

        if node.is_dir() {
            for &cid in snap.node_children(id).iter().rev() {
                stack.push(cid);
            }
        }
    }
    w.flush().map_err(|e| e.to_string())?;
    let fsize = fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
    Ok((rows, fsize))
}

/// Formats complete metadata for a file/folder to paste into notes, chats, or tickets.
pub fn format_node_details_clipboard(
    snap: &ScanSnapshot,
    node_id: u32,
    size_unit: SizeUnit,
    lang: Language,
) -> String {
    let Some(node) = snap.nodes.get(node_id as usize) else {
        return String::new();
    };
    let name = snap.node_name(node_id);
    let path = snap.node_path(node_id);
    let phys = format_size_unit(node.physical_size, size_unit, lang);
    let log = format_size_unit(node.logical_size, size_unit, lang);
    let mod_s = format_unix_datetime(node.modified_unix);
    let attrs = node.attrs_string();
    let display = if name.is_empty() { &path } else { name };
    if node.is_dir() {
        format!(
            "{}: {display}\n{}: {path}\n{}: {phys} ({}: {log})\n{}: {} | {}: {}\n{}: {mod_s}{}",
            tr(lang, "Папка", "Folder"),
            tr(lang, "Путь", "Path"),
            tr(lang, "На диске", "On disk"),
            tr(lang, "Логический", "Logical"),
            tr(lang, "Файлов", "Files"),
            node.file_count,
            tr(lang, "Папок", "Folders"),
            node.dir_count,
            tr(lang, "Изменено", "Modified"),
            if attrs.is_empty() {
                String::new()
            } else {
                format!(" | {}: {attrs}", tr(lang, "Атрибуты", "Attrs"))
            }
        )
    } else {
        format!(
            "{}: {display}\n{}: {path}\n{}: {phys} ({}: {log})\n{}: {mod_s}{}",
            tr(lang, "Файл", "File"),
            tr(lang, "Путь", "Path"),
            tr(lang, "На диске", "On disk"),
            tr(lang, "Логический", "Logical"),
            tr(lang, "Изменено", "Modified"),
            if attrs.is_empty() {
                String::new()
            } else {
                format!(" | {}: {attrs}", tr(lang, "Атрибуты", "Attrs"))
            }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk_analyzer::model::{
        import_csv_snapshot, node_flags, ExtRegistry, FileNode, ScanEngine, SizeMode, StringPool,
        NO_NODE,
    };

    #[test]
    fn fast_permanent_delete_removes_readonly_nested_tree_and_blocks_system_paths() {
        assert!(is_delete_blocked(Path::new(r"C:\Windows\System32")).is_some());
        assert!(is_delete_blocked(Path::new(r"C:\pagefile.sys")).is_some());
        assert!(is_delete_blocked(Path::new(r"C:\")).is_some());
        assert!(delete_permanently_fast(Path::new(r"C:\Windows")).is_err());

        let base = std::env::temp_dir().join(format!("trix_fops_del_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let sub = base.join("nested").join("deep");
        fs::create_dir_all(&sub).expect("mkdir");
        let ro_file = sub.join("locked_ro.txt");
        fs::write(&ro_file, b"hello world 123").expect("write");
        let mut perms = fs::metadata(&ro_file).unwrap().permissions();
        perms.set_readonly(true);
        let _ = fs::set_permissions(&ro_file, perms);

        let outcome = delete_permanently_fast(&base).expect("fast delete");
        assert_eq!(outcome.state, FileNodeState::PermanentlyDeleted);
        assert!(outcome.removed_items >= 3, "expected deleted count >= 3, got {}", outcome.removed_items);
        assert!(outcome.physically_freed_bytes >= 15, "expected freed >= 15, got {}", outcome.physically_freed_bytes);
        assert!(!base.exists(), "target tree must be completely removed");

        let missing = delete_permanently_fast(&base).expect("missing file outcome");
        assert_eq!(missing.state, FileNodeState::Unavailable);
        let missing_rb = delete_to_recycle_bin(&base).expect("missing recycle outcome");
        assert_eq!(missing_rb.state, FileNodeState::Unavailable);
    }

    #[test]
    fn exports_subtree_csv_and_reimports_cleanly() {
        let mut pool = StringPool::default();
        let (r, rl) = pool.push("D:");
        let (d, dl) = pool.push("Games");
        let (f, fl) = pool.push("data.pak");
        let mut ext = ExtRegistry::default();
        let eid = ext.intern("data.pak");
        ext.add_file(eid, 8192, 5000);
        let mut snap = ScanSnapshot {
            target_label: "D:".into(),
            root_path: "D:\\".into(),
            scan_engine: ScanEngine::NtfsMft,
            is_complete: true,
            is_cancelled: false,
            error: None,
            elapsed_ms: 1,
            scanned_files: 1,
            scanned_dirs: 1,
            skipped_errors: 0,
            cloud_placeholders: 0,
            hardlink_dups: 0,
            volume_total_bytes: 100_000,
            volume_free_bytes: 50_000,
            nodes: vec![
                FileNode {
                    parent: NO_NODE,
                    name_off: r,
                    name_len: rl,
                    flags: node_flags::DIR,
                    ..Default::default()
                },
                FileNode {
                    parent: 0,
                    name_off: d,
                    name_len: dl,
                    flags: node_flags::DIR,
                    ..Default::default()
                },
                FileNode {
                    parent: 1,
                    name_off: f,
                    name_len: fl,
                    ext_id: eid,
                    logical_size: 5000,
                    physical_size: 8192,
                    ..Default::default()
                },
            ],
            children: Vec::new(),
            strings: pool,
            ext_stats: ext.stats,
            ext_order_phys: Vec::new(),
            ext_order_log: Vec::new(),
        };
        snap.finalize_tree();

        let csv_path = std::env::temp_dir().join(format!("trix_export_{}.csv", std::process::id()));
        let (rows, bytes) = export_subtree_to_csv(&snap, 0, &csv_path).expect("export csv");
        assert_eq!(rows, 3);
        assert!(bytes > 20);

        let reimported = import_csv_snapshot(&csv_path).expect("reimport csv");
        assert_eq!(reimported.scanned_files, 1);
        assert_eq!(reimported.root_size(SizeMode::Logical), 5000);
        assert_eq!(reimported.root_size(SizeMode::Physical), 8192);
        let _ = fs::remove_file(&csv_path);
    }

    #[test]
    fn paste_copies_and_moves_files_with_collision_safety() {
        let base = std::env::temp_dir().join(format!("trix_fops_paste_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src_dir = base.join("src");
        let dst_dir = base.join("dst");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();
        let src_file = src_dir.join("sample.txt");
        fs::write(&src_file, b"payload").unwrap();

        let (c1, b1) = paste_files_into_dir(std::slice::from_ref(&src_file), ClipboardFileOp::Copy, &dst_dir)
            .expect("copy 1");
        assert_eq!(c1, 1);
        assert_eq!(b1, 7);
        assert!(dst_dir.join("sample.txt").exists());
        assert!(src_file.exists());

        // Second paste must create "sample (2).txt" without clobbering
        let (c2, _) = paste_files_into_dir(std::slice::from_ref(&src_file), ClipboardFileOp::Cut, &dst_dir)
            .expect("cut 2");
        assert_eq!(c2, 1);
        assert!(dst_dir.join("sample (2).txt").exists());
        assert!(!src_file.exists());

        // Self-recursion guard
        assert!(paste_files_into_dir(std::slice::from_ref(&base), ClipboardFileOp::Copy, &dst_dir).is_err());

        let _ = fs::remove_dir_all(&base);
    }
}
