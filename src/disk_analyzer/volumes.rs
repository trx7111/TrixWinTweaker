use std::path::Path;

use crate::i18n::{tr, Language};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeEntry {
    pub letter: char,
    pub label: String,
    pub fs: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub is_removable: bool,
    pub is_ready: bool,
}

#[cfg(target_os = "windows")]
pub fn list_analyzer_volumes(lang: Language) -> Vec<VolumeEntry> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    const SEM_FAILCRITICALERRORS: u32 = 0x0001;
    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const DRIVE_REMOTE: u32 = 4;

    #[link(name = "kernel32")]
    extern "system" {
        fn SetErrorMode(u_mode: u32) -> u32;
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
    }

    let mut out = Vec::new();
    unsafe {
        let prev_mode = SetErrorMode(SEM_FAILCRITICALERRORS);
        let mask = GetLogicalDrives();
        for bit in 0..26u32 {
            if (mask & (1u32 << bit)) == 0 {
                continue;
            }
            let letter = (b'A' + bit as u8) as char;
            let root_s = format!("{letter}:\\");
            let root_w: Vec<u16> = OsStr::new(&root_s)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let dtype = GetDriveTypeW(root_w.as_ptr());
            if dtype != DRIVE_FIXED && dtype != DRIVE_REMOVABLE && dtype != DRIVE_REMOTE {
                continue;
            }
            let is_removable = dtype == DRIVE_REMOVABLE;

            let mut vol_name = [0u16; 256];
            let mut fs_name = [0u16; 64];
            let ok_info = GetVolumeInformationW(
                root_w.as_ptr(),
                vol_name.as_mut_ptr(),
                vol_name.len() as u32,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            ) != 0;

            let raw_label = if ok_info {
                utf16_nul_to_string(&vol_name)
            } else {
                String::new()
            };
            let fs = if ok_info {
                utf16_nul_to_string(&fs_name)
            } else {
                String::new()
            };

            let mut avail = 0u64;
            let mut total = 0u64;
            let mut free = 0u64;
            let ok_space = GetDiskFreeSpaceExW(
                root_w.as_ptr(),
                &mut avail,
                &mut total,
                &mut free,
            ) != 0;

            let label = if !raw_label.trim().is_empty() {
                raw_label.trim().to_string()
            } else if is_removable {
                tr(lang, "USB-накопитель", "USB Drive").to_string()
            } else if dtype == DRIVE_REMOTE {
                tr(lang, "Сетевой диск", "Network Drive").to_string()
            } else {
                tr(lang, "Локальный диск", "Local Disk").to_string()
            };

            out.push(VolumeEntry {
                letter,
                label,
                fs,
                total_bytes: if ok_space { total } else { 0 },
                free_bytes: if ok_space { free } else { 0 },
                is_removable,
                is_ready: ok_info && ok_space,
            });
        }
        let _ = SetErrorMode(prev_mode);
    }
    out
}

#[cfg(not(target_os = "windows"))]
pub fn list_analyzer_volumes(_lang: Language) -> Vec<VolumeEntry> {
    Vec::new()
}

#[cfg(target_os = "windows")]
fn utf16_nul_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

#[cfg(target_os = "windows")]
pub fn query_volume_space(root: &Path) -> (u64, u64) {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            lp_directory_name: *const u16,
            lp_free_bytes_available_to_caller: *mut u64,
            lp_total_number_of_bytes: *mut u64,
            lp_total_number_of_free_bytes: *mut u64,
        ) -> i32;
    }
    let wide: Vec<u16> = root
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut avail = 0u64;
    let mut total = 0u64;
    let mut free = 0u64;
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut free) != 0 };
    if ok {
        (total, free)
    } else {
        (0, 0)
    }
}

#[cfg(not(target_os = "windows"))]
pub fn query_volume_space(_root: &Path) -> (u64, u64) {
    (0, 0)
}

#[cfg(target_os = "windows")]
pub fn query_cluster_size(root: &Path) -> u64 {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceW(
            lp_root_path_name: *const u16,
            lp_sectors_per_cluster: *mut u32,
            lp_bytes_per_sector: *mut u32,
            lp_number_of_free_clusters: *mut u32,
            lp_total_number_of_clusters: *mut u32,
        ) -> i32;
    }

    let s = root.to_string_lossy();
    let root_str = if s.len() >= 2 && s.as_bytes()[1] == b':' {
        format!("{}:\\", s.chars().next().unwrap_or('C'))
    } else {
        return 4096;
    };
    let wide: Vec<u16> = OsStr::new(&root_str)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut spc = 0u32;
    let mut bps = 0u32;
    let mut fc = 0u32;
    let mut tc = 0u32;
    let ok = unsafe { GetDiskFreeSpaceW(wide.as_ptr(), &mut spc, &mut bps, &mut fc, &mut tc) != 0 };
    if ok && spc > 0 && bps > 0 {
        (spc as u64) * (bps as u64)
    } else {
        4096
    }
}

#[cfg(not(target_os = "windows"))]
pub fn query_cluster_size(_root: &Path) -> u64 {
    4096
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "windows")]
    #[test]
    fn lists_local_ntfs_volumes_without_popups() {
        let vols = list_analyzer_volumes(Language::Ru);
        assert!(!vols.is_empty(), "expected at least one volume");
        let c = vols.iter().find(|v| v.letter.eq_ignore_ascii_case(&'C'));
        assert!(c.is_some(), "expected drive C: in volume list");
        if let Some(c) = c {
            assert_eq!(c.fs.to_ascii_uppercase(), "NTFS");
            assert!(c.total_bytes > 0);
        }
        assert!(query_cluster_size(Path::new("C:\\")) >= 512);
    }
}
