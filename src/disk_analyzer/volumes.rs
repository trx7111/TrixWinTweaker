use std::path::Path;

use crate::config::ScanPerfProfile;
use crate::i18n::{tr, Language};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DriveMediaType {
    Ssd,
    Hdd,
    Network,
    #[default]
    Unknown,
}

impl DriveMediaType {
    pub const fn short_label(self) -> &'static str {
        match self {
            DriveMediaType::Ssd => "SSD",
            DriveMediaType::Hdd => "HDD",
            DriveMediaType::Network => "LAN",
            DriveMediaType::Unknown => "",
        }
    }
}

/// Computes optimal worker thread count for directory walking based on drive media,
/// user performance profile, and available logical CPU cores.
pub fn choose_walk_threads(
    media: DriveMediaType,
    profile: ScanPerfProfile,
    available_cpus: usize,
) -> usize {
    let cpus = available_cpus.max(1);
    match profile {
        ScanPerfProfile::Eco => match media {
            DriveMediaType::Hdd => 1,
            _ => cpus.min(2).max(1),
        },
        ScanPerfProfile::Balanced => match media {
            DriveMediaType::Hdd => 2,
            DriveMediaType::Network => 3,
            DriveMediaType::Ssd | DriveMediaType::Unknown => (cpus / 2).clamp(2, 4),
        },
        ScanPerfProfile::MaxSpeed => match media {
            DriveMediaType::Hdd => 3,
            DriveMediaType::Network => 6,
            DriveMediaType::Ssd | DriveMediaType::Unknown => cpus.clamp(2, 12),
        },
        ScanPerfProfile::Auto => match media {
            // Rotational HDDs suffer heavy head thrashing with too many concurrent directory seeks.
            DriveMediaType::Hdd => 2,
            // Network shares benefit from mild latency pipelining.
            DriveMediaType::Network => 4,
            // SSD/NVMe scale well up to ~8 workers before WalkState mutex contention kicks in.
            DriveMediaType::Ssd => cpus.clamp(2, 8),
            // Conservative default when media type cannot be queried (USB bridges, virtual disks).
            DriveMediaType::Unknown => (cpus / 2).clamp(2, 4),
        },
    }
}

/// Computes `(threads, chunk_bytes)` for raw NTFS `$MFT` reading.
pub fn choose_mft_tuning(
    media: DriveMediaType,
    profile: ScanPerfProfile,
    available_cpus: usize,
) -> (usize, usize) {
    let cpus = available_cpus.max(1);
    const CHUNK_4M: usize = 4 * 1024 * 1024;
    const CHUNK_8M: usize = 8 * 1024 * 1024;

    match profile {
        ScanPerfProfile::Eco => (1, CHUNK_4M),
        ScanPerfProfile::Balanced => match media {
            DriveMediaType::Hdd => (1, CHUNK_8M),
            _ => ((cpus / 2).clamp(2, 4), CHUNK_4M),
        },
        ScanPerfProfile::MaxSpeed => match media {
            DriveMediaType::Hdd => (2, CHUNK_8M),
            _ => (cpus.clamp(2, 12), CHUNK_4M),
        },
        ScanPerfProfile::Auto => match media {
            // Single sequential 8 MiB stream is fastest on spinning HDDs and keeps disk queues clean.
            DriveMediaType::Hdd => (1, CHUNK_8M),
            DriveMediaType::Network => (2, CHUNK_4M),
            DriveMediaType::Ssd | DriveMediaType::Unknown => (cpus.clamp(2, 8), CHUNK_4M),
        },
    }
}

/// Detects whether a drive letter or path sits on an SSD/NVMe, rotational HDD, or network share.
/// Uses `IOCTL_STORAGE_QUERY_PROPERTY` (`StorageDeviceSeekPenaltyProperty`) with `dwDesiredAccess = 0`,
/// which works on Windows 10/11 even without elevation.
#[cfg(target_os = "windows")]
pub fn detect_drive_media_type(path: &Path) -> DriveMediaType {
    use core::ffi::c_void;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    const DRIVE_REMOTE: u32 = 4;
    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_SHARE_WRITE: u32 = 0x2;
    const OPEN_EXISTING: u32 = 3;
    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
    const STORAGE_DEVICE_SEEK_PENALTY_PROPERTY: u32 = 7;
    const PROPERTY_STANDARD_QUERY: u32 = 0;

    #[repr(C)]
    struct StoragePropertyQuery {
        property_id: u32,
        query_type: u32,
        additional_parameters: [u8; 4],
    }

    #[repr(C)]
    struct DeviceSeekPenaltyDescriptor {
        version: u32,
        size: u32,
        incurs_seek_penalty: u8,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn DeviceIoControl(
            h_device: *mut c_void,
            dw_io_control_code: u32,
            lp_in_buffer: *const c_void,
            n_in_buffer_size: u32,
            lp_out_buffer: *mut c_void,
            n_out_buffer_size: u32,
            lp_bytes_returned: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    if stripped.starts_with(r"\\") {
        return DriveMediaType::Network;
    }
    let bytes = stripped.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return DriveMediaType::Unknown;
    }
    let letter = (bytes[0] as char).to_ascii_uppercase();
    let root_s = format!("{letter}:\\");
    let root_w: Vec<u16> = OsStr::new(&root_s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    if unsafe { GetDriveTypeW(root_w.as_ptr()) } == DRIVE_REMOTE {
        return DriveMediaType::Network;
    }

    let dev_s = format!(r"\\.\{letter}:");
    let dev_w: Vec<u16> = OsStr::new(&dev_s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let invalid = (-1isize) as *mut c_void;

    unsafe {
        let h = CreateFileW(
            dev_w.as_ptr(),
            0, // metadata query only: works even without admin rights
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        );
        if h.is_null() || h == invalid {
            return DriveMediaType::Unknown;
        }
        let query = StoragePropertyQuery {
            property_id: STORAGE_DEVICE_SEEK_PENALTY_PROPERTY,
            query_type: PROPERTY_STANDARD_QUERY,
            additional_parameters: [0; 4],
        };
        let mut desc = DeviceSeekPenaltyDescriptor {
            version: 0,
            size: 0,
            incurs_seek_penalty: 0,
        };
        let mut returned = 0u32;
        let ok = DeviceIoControl(
            h,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const StoragePropertyQuery).cast::<c_void>(),
            core::mem::size_of::<StoragePropertyQuery>() as u32,
            (&mut desc as *mut DeviceSeekPenaltyDescriptor).cast::<c_void>(),
            core::mem::size_of::<DeviceSeekPenaltyDescriptor>() as u32,
            &mut returned,
            ptr::null_mut(),
        );
        let _ = CloseHandle(h);
        if ok != 0 && returned >= 9 {
            if desc.incurs_seek_penalty != 0 {
                DriveMediaType::Hdd
            } else {
                DriveMediaType::Ssd
            }
        } else {
            DriveMediaType::Unknown
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub fn detect_drive_media_type(_path: &Path) -> DriveMediaType {
    DriveMediaType::Unknown
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeEntry {
    pub letter: char,
    pub label: String,
    pub fs: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub is_removable: bool,
    pub is_ready: bool,
    pub media_type: DriveMediaType,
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
                media_type: if dtype == DRIVE_REMOTE {
                    DriveMediaType::Network
                } else {
                    detect_drive_media_type(Path::new(&root_s))
                },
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
        let mt = detect_drive_media_type(Path::new("C:\\"));
        eprintln!("Drive C: media_type={mt:?}");
        assert_ne!(mt, DriveMediaType::Network);
    }

    #[test]
    fn computes_smart_threads_and_mft_tuning_per_media_and_profile() {
        assert_eq!(choose_walk_threads(DriveMediaType::Hdd, ScanPerfProfile::Auto, 16), 2);
        assert_eq!(choose_walk_threads(DriveMediaType::Ssd, ScanPerfProfile::Auto, 16), 8);
        assert_eq!(choose_walk_threads(DriveMediaType::Ssd, ScanPerfProfile::Auto, 2), 2);
        assert_eq!(choose_walk_threads(DriveMediaType::Hdd, ScanPerfProfile::Eco, 16), 1);
        assert_eq!(choose_walk_threads(DriveMediaType::Ssd, ScanPerfProfile::Eco, 16), 2);
        assert_eq!(choose_walk_threads(DriveMediaType::Ssd, ScanPerfProfile::Balanced, 16), 4);
        assert_eq!(choose_walk_threads(DriveMediaType::Ssd, ScanPerfProfile::MaxSpeed, 16), 12);
        assert_eq!(choose_walk_threads(DriveMediaType::Network, ScanPerfProfile::Auto, 16), 4);

        assert_eq!(
            choose_mft_tuning(DriveMediaType::Hdd, ScanPerfProfile::Auto, 16),
            (1, 8 * 1024 * 1024)
        );
        assert_eq!(
            choose_mft_tuning(DriveMediaType::Ssd, ScanPerfProfile::Auto, 16),
            (8, 4 * 1024 * 1024)
        );
        assert_eq!(
            choose_mft_tuning(DriveMediaType::Ssd, ScanPerfProfile::Eco, 16),
            (1, 4 * 1024 * 1024)
        );
        assert_eq!(
            choose_mft_tuning(DriveMediaType::Hdd, ScanPerfProfile::MaxSpeed, 16),
            (2, 8 * 1024 * 1024)
        );
    }
}
