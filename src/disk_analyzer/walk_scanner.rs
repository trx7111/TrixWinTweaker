use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use crossbeam_deque::{Injector, Steal, Worker};

use crate::config::{MapColorScheme, ScanPerfProfile};
use crate::disk_analyzer::model::{
    node_flags, ExtRegistry, FileNode, ScanEngine, ScanProfile, ScanSnapshot, StringPool, NO_NODE,
};
use crate::disk_analyzer::volumes::{
    choose_walk_threads, detect_drive_media_type, query_cluster_size, DriveMediaType,
};

#[derive(Debug, Clone)]
pub struct WalkScanOutput {
    pub snapshot: Arc<ScanSnapshot>,
    pub profile: ScanProfile,
}

struct RawWalkEntry {
    parent_idx: u32,
    name: String,
    is_dir: bool,
    logical_size: u64,
    physical_size: u64,
    flags: u16,
    win_attrs: u16,
    modified_unix: u32,
    file_index: u64,
}

#[derive(Default)]
struct WalkState {
    nodes: Vec<FileNode>,
    strings: StringPool,
    ext_reg: ExtRegistry,
    visited_dirs: HashSet<(u32, u64)>,
    seen_hardlinks: HashSet<(u32, u64)>,
    scanned_files: u64,
    scanned_dirs: u64,
    skipped_errors: u64,
    cloud_placeholders: u64,
    hardlink_dups: u64,
}

#[derive(Clone)]
struct DirJob {
    node_id: u32,
    path: PathBuf,
    cluster_size: u64,
}

fn build_snapshot_from_state(
    state: &WalkState,
    target_label: &str,
    root_path: &str,
    vol_total: u64,
    vol_free: u64,
    elapsed_ms: u64,
    is_complete: bool,
    is_cancelled: bool,
) -> ScanSnapshot {
    let mut snap = ScanSnapshot {
        target_label: target_label.to_string(),
        root_path: root_path.to_string(),
        scan_engine: ScanEngine::ParallelWalk,
        is_complete,
        is_cancelled,
        error: None,
        elapsed_ms,
        scanned_files: state.scanned_files,
        scanned_dirs: state.scanned_dirs,
        skipped_errors: state.skipped_errors,
        cloud_placeholders: state.cloud_placeholders,
        hardlink_dups: state.hardlink_dups,
        volume_total_bytes: vol_total,
        volume_free_bytes: vol_free,
        nodes: state.nodes.clone(),
        children: Vec::new(),
        strings: state.strings.clone(),
        ext_stats: state.ext_reg.stats.clone(),
        ext_order_phys: Vec::new(),
        ext_order_log: Vec::new(),
    };
    snap.finalize_tree();
    snap
}

#[cfg(target_os = "windows")]
mod win_walk {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};
    use std::ptr;

    use crate::disk_analyzer::model::node_flags;

    const INVALID_HANDLE_VALUE: isize = -1;
    const FIND_EX_INFO_BASIC: i32 = 1;
    const FIND_EX_SEARCH_NAME_MATCH: i32 = 0;
    const FIND_FIRST_EX_LARGE_FETCH: u32 = 2;

    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    const FILE_ATTRIBUTE_COMPRESSED: u32 = 0x0000_0800;
    const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
    const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x0000_0200;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
    const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
    const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
    const IO_REPARSE_TAG_HSM: u32 = 0xC000_0004;
    const IO_REPARSE_TAG_ONEDRIVE: u32 = 0x8000_0021;
    const IO_REPARSE_TAG_CLOUD: u32 = 0x9000_001A;
    const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;

    const FILE_SHARE_ALL: u32 = 0x7;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const INVALID_FILE_SIZE: u32 = 0xFFFF_FFFF;

    #[repr(C)]
    #[derive(Clone, Copy)]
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

    #[repr(C)]
    struct ByHandleFileInformation {
        dw_file_attributes: u32,
        ft_creation_time: FileTime,
        ft_last_access_time: FileTime,
        ft_last_write_time: FileTime,
        dw_volume_serial_number: u32,
        n_file_size_high: u32,
        n_file_size_low: u32,
        n_number_of_links: u32,
        n_file_index_high: u32,
        n_file_index_low: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn FindFirstFileExW(
            lp_file_name: *const u16,
            f_info_level_id: i32,
            lp_find_file_data: *mut c_void,
            f_search_op: i32,
            lp_search_filter: *mut c_void,
            dw_additional_flags: u32,
        ) -> *mut c_void;
        fn FindNextFileW(h_find_file: *mut c_void, lp_find_file_data: *mut c_void) -> i32;
        fn FindClose(h_find_file: *mut c_void) -> i32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn GetFileInformationByHandle(
            h_file: *mut c_void,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
        fn GetCompressedFileSizeW(
            lp_file_name: *const u16,
            lp_file_size_high: *mut u32,
        ) -> u32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }

    #[inline]
    fn is_cloud_tag(tag: u32) -> bool {
        (tag & 0xFFFF_0FFF) == IO_REPARSE_TAG_CLOUD
            || tag == IO_REPARSE_TAG_ONEDRIVE
            || tag == IO_REPARSE_TAG_HSM
    }

    #[inline]
    fn filetime_to_unix_u32(ft: FileTime) -> u32 {
        let ticks = ((ft.high as u64) << 32) | (ft.low as u64);
        if ticks == 0 {
            return 0;
        }
        let secs = (ticks / 10_000_000).saturating_sub(11_644_473_600);
        secs.min(u32::MAX as u64) as u32
    }

    fn to_wide_nul(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub(super) fn query_file_id_and_links(path: &Path, is_dir: bool) -> Option<(u32, u64, u32)> {
        let wide = to_wide_nul(path);
        let flags = FILE_FLAG_OPEN_REPARSE_POINT
            | if is_dir {
                FILE_FLAG_BACKUP_SEMANTICS
            } else {
                0
            };
        unsafe {
            let h = CreateFileW(
                wide.as_ptr(),
                0, // metadata-only handle: fast and works on locked files
                FILE_SHARE_ALL,
                ptr::null(),
                OPEN_EXISTING,
                flags,
                ptr::null_mut(),
            );
            if h.is_null() || (h as isize) == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut info: ByHandleFileInformation = std::mem::zeroed();
            let ok = GetFileInformationByHandle(h, &mut info) != 0;
            CloseHandle(h);
            if !ok {
                return None;
            }
            let index = ((info.n_file_index_high as u64) << 32) | (info.n_file_index_low as u64);
            Some((info.dw_volume_serial_number, index, info.n_number_of_links))
        }
    }

    fn query_compressed_size(path: &Path) -> Option<u64> {
        let wide = to_wide_nul(path);
        unsafe {
            let mut high = 0u32;
            let low = GetCompressedFileSizeW(wide.as_ptr(), &mut high);
            if low == INVALID_FILE_SIZE && GetLastError() != 0 {
                return None;
            }
            Some(((high as u64) << 32) | (low as u64))
        }
    }

    pub(super) struct DirChildInfo {
        pub name: String,
        pub full_path: PathBuf,
        pub is_dir: bool,
        pub is_reparse_link: bool,
        pub logical_size: u64,
        pub physical_size: u64,
        pub flags: u16,
        pub win_attrs: u16,
        pub modified_unix: u32,
        pub may_have_hardlinks: bool,
    }

    pub(super) fn read_dir_fast(dir: &Path, cluster_size: u64) -> Result<Vec<DirChildInfo>, ()> {
        let mut pattern_str = dir.as_os_str().to_os_string();
        let s = pattern_str.to_string_lossy();
        if !s.ends_with('\\') && !s.ends_with('/') {
            pattern_str.push("\\");
        }
        pattern_str.push("*");
        let pattern_w: Vec<u16> = pattern_str
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut out = Vec::new();
        unsafe {
            let mut data: Win32FindDataW = std::mem::zeroed();
            let h = FindFirstFileExW(
                pattern_w.as_ptr(),
                FIND_EX_INFO_BASIC,
                (&mut data as *mut _) as *mut c_void,
                FIND_EX_SEARCH_NAME_MATCH,
                ptr::null_mut(),
                FIND_FIRST_EX_LARGE_FETCH,
            );
            if h.is_null() || (h as isize) == INVALID_HANDLE_VALUE {
                return Err(());
            }

            loop {
                let name_end = data
                    .c_file_name
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(data.c_file_name.len());
                let name_slice = &data.c_file_name[..name_end];
                // Skip "." and ".."
                let is_dot = (name_slice.len() == 1 && name_slice[0] == b'.' as u16)
                    || (name_slice.len() == 2
                        && name_slice[0] == b'.' as u16
                        && name_slice[1] == b'.' as u16);
                if !is_dot && !name_slice.is_empty() {
                    let name = std::ffi::OsString::from_wide(name_slice)
                        .to_string_lossy()
                        .into_owned();
                    let full_path = dir.join(&name);
                    let attrs = data.dw_file_attributes;
                    let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
                    let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                    let tag = if is_reparse { data.dw_reserved0 } else { 0 };
                    let is_reparse_link = is_reparse
                        && (tag == IO_REPARSE_TAG_SYMLINK || tag == IO_REPARSE_TAG_MOUNT_POINT);
                    let modified_unix = filetime_to_unix_u32(data.ft_last_write_time);

                    let mut flags = 0u16;
                    if is_dir {
                        flags |= node_flags::DIR;
                    }
                    if is_reparse_link {
                        flags |= node_flags::REPARSE_LINK;
                    }

                    let (logical_size, physical_size, may_have_hardlinks) = if is_dir {
                        (0, 0, false)
                    } else {
                        let raw_log = ((data.n_file_size_high as u64) << 32)
                            | (data.n_file_size_low as u64);
                        let recall_data = (attrs & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0;
                        let recall_open = (attrs & FILE_ATTRIBUTE_RECALL_ON_OPEN) != 0;
                        let offline = (attrs & FILE_ATTRIBUTE_OFFLINE) != 0;
                        let cloud_tag = is_reparse && is_cloud_tag(tag);
                        let is_comp = (attrs & FILE_ATTRIBUTE_COMPRESSED) != 0;
                        let is_sparse = (attrs & FILE_ATTRIBUTE_SPARSE_FILE) != 0;
                        let is_wof = tag == IO_REPARSE_TAG_WOF;
                        if is_comp || is_wof {
                            flags |= node_flags::COMPRESSED;
                        }
                        if is_wof {
                            flags |= node_flags::WOF_COMPRESSED;
                        }
                        if is_sparse {
                            flags |= node_flags::SPARSE;
                        }

                        if recall_data || (cloud_tag && (recall_open || offline)) {
                            flags |= node_flags::CLOUD_PLACEHOLDER;
                            (0, 0, false)
                        } else if is_comp || is_sparse || (is_reparse && !is_reparse_link) {
                            let alloc = query_compressed_size(&full_path).unwrap_or_else(|| {
                                if raw_log == 0 {
                                    0
                                } else {
                                    raw_log.div_ceil(cluster_size) * cluster_size
                                }
                            });
                            if (cloud_tag || offline) && alloc == 0 {
                                flags |= node_flags::CLOUD_PLACEHOLDER;
                                (0, 0, false)
                            } else {
                                (raw_log, alloc, raw_log >= 64 * 1024)
                            }
                        } else if offline && raw_log == 0 {
                            flags |= node_flags::CLOUD_PLACEHOLDER;
                            (0, 0, false)
                        } else {
                            let alloc = if raw_log == 0 {
                                0
                            } else {
                                raw_log.div_ceil(cluster_size) * cluster_size
                            };
                            (raw_log, alloc, raw_log >= 64 * 1024)
                        }
                    };

                    out.push(DirChildInfo {
                        name,
                        full_path,
                        is_dir,
                        is_reparse_link,
                        logical_size,
                        physical_size,
                        flags,
                        win_attrs: (attrs & 0xFFFF) as u16,
                        modified_unix,
                        may_have_hardlinks,
                    });
                }

                if FindNextFileW(h, (&mut data as *mut _) as *mut c_void) == 0 {
                    break;
                }
            }
            let _ = FindClose(h);
        }
        let _ = size_of::<Win32FindDataW>();
        Ok(out)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn scan_folders_parallel(
    roots: Vec<PathBuf>,
    target_label: String,
    vol_total: u64,
    vol_free: u64,
    perf_profile: ScanPerfProfile,
    color_scheme: MapColorScheme,
    live_slot: &Arc<ArcSwapOption<ScanSnapshot>>,
    cancel: &Arc<AtomicBool>,
    progress_counter: &Arc<AtomicU64>,
    on_tick: &(dyn Fn() + Send + Sync),
) -> Result<WalkScanOutput, String> {
    if roots.is_empty() {
        return Err("Не выбрана ни одна папка для сканирования.".to_string());
    }
    let started = Instant::now();
    progress_counter.store(0, Ordering::Relaxed);

    let root_path_str = if roots.len() == 1 {
        roots[0].to_string_lossy().into_owned()
    } else {
        roots
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("; ")
    };

    let mut init_state = WalkState::default();
    let injector: Arc<Injector<DirJob>> = Arc::new(Injector::new());

    if roots.len() == 1 {
        let r = &roots[0];
        let label = r
            .to_string_lossy()
            .trim_end_matches('\\')
            .to_string();
        let display = if label.is_empty() {
            r.to_string_lossy().into_owned()
        } else {
            label
        };
        let (off, len) = init_state.strings.push(&display);
        init_state.nodes.push(FileNode {
            parent: NO_NODE,
            name_off: off,
            name_len: len,
            flags: node_flags::DIR,
            ..Default::default()
        });
        #[cfg(target_os = "windows")]
        if let Some((vol, idx, _)) = win_walk::query_file_id_and_links(r, true) {
            init_state.visited_dirs.insert((vol, idx));
        }
        injector.push(DirJob {
            node_id: 0,
            path: r.clone(),
            cluster_size: query_cluster_size(r),
        });
    } else {
        let (off, len) = init_state.strings.push(&target_label);
        init_state.nodes.push(FileNode {
            parent: NO_NODE,
            name_off: off,
            name_len: len,
            flags: node_flags::DIR,
            ..Default::default()
        });
        for r in &roots {
            let name = r.to_string_lossy().into_owned();
            let (noff, nlen) = init_state.strings.push(&name);
            let nid = init_state.nodes.len() as u32;
            init_state.nodes.push(FileNode {
                parent: 0,
                name_off: noff,
                name_len: nlen,
                flags: node_flags::DIR,
                ..Default::default()
            });
            init_state.scanned_dirs += 1;
            #[cfg(target_os = "windows")]
            if let Some((vol, idx, _)) = win_walk::query_file_id_and_links(r, true) {
                init_state.visited_dirs.insert((vol, idx));
            }
            injector.push(DirJob {
                node_id: nid,
                path: r.clone(),
                cluster_size: query_cluster_size(r),
            });
        }
    }

    let state = Arc::new(Mutex::new(init_state));
    let active_workers = Arc::new(AtomicU64::new(0));
    let last_publish = Arc::new(Mutex::new(Instant::now()));

    let media_type = roots
        .first()
        .map(|r| detect_drive_media_type(r))
        .unwrap_or(DriveMediaType::Unknown);
    let cpus = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let num_threads = choose_walk_threads(media_type, perf_profile, cpus);
    let mut workers = Vec::with_capacity(num_threads);
    let mut stealers = Vec::with_capacity(num_threads);
    for _ in 0..num_threads {
        let w = Worker::new_fifo();
        stealers.push(w.stealer());
        workers.push(w);
    }
    let stealers = Arc::new(stealers);

    thread::scope(|scope| {
        for (tid, local) in workers.into_iter().enumerate() {
            let injector = injector.clone();
            let stealers = stealers.clone();
            let state = state.clone();
            let active_workers = active_workers.clone();
            let last_publish = last_publish.clone();
            let live_slot = live_slot.clone();
            let cancel = cancel.clone();
            let progress_counter = progress_counter.clone();
            let target_label = target_label.clone();
            let root_path_str = root_path_str.clone();

            scope.spawn(move || {
                loop {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let job = local.pop().or_else(|| {
                        std::iter::repeat_with(|| {
                            injector.steal_batch_and_pop(&local).or_else(|| {
                                stealers
                                    .iter()
                                    .enumerate()
                                    .filter(|(i, _)| *i != tid)
                                    .map(|(_, s)| s.steal())
                                    .collect()
                            })
                        })
                        .find(|s| !s.is_retry())
                        .and_then(Steal::success)
                    });

                    let Some(job) = job else {
                        if active_workers.load(Ordering::Acquire) == 0 && injector.is_empty() {
                            break;
                        }
                        thread::yield_now();
                        thread::sleep(Duration::from_millis(1));
                        if active_workers.load(Ordering::Acquire) == 0 && injector.is_empty() {
                            break;
                        }
                        continue;
                    };

                    active_workers.fetch_add(1, Ordering::AcqRel);

                    let mut batch_entries: Vec<RawWalkEntry> = Vec::with_capacity(64);
                    let mut child_dirs: Vec<(usize, PathBuf, u64)> = Vec::new();
                    let mut dir_err = false;

                    #[cfg(target_os = "windows")]
                    {
                        match win_walk::read_dir_fast(&job.path, job.cluster_size) {
                            Ok(entries) => {
                                // Gather file IDs without holding WalkState mutex, then deduplicate once per directory!
                                let mut pending_dir_ids: Vec<(usize, PathBuf, (u32, u64))> =
                                    Vec::new();
                                let mut pending_hl_ids: Vec<(usize, (u32, u64))> = Vec::new();
                                for e in entries {
                                    let mut file_index = 0u64;
                                    let local_idx = batch_entries.len();

                                    if e.is_dir {
                                        if !e.is_reparse_link {
                                            if let Some((vol, idx, _)) =
                                                win_walk::query_file_id_and_links(&e.full_path, true)
                                            {
                                                file_index = idx;
                                                pending_dir_ids.push((
                                                    local_idx,
                                                    e.full_path,
                                                    (vol, idx),
                                                ));
                                            }
                                        }
                                    } else if e.may_have_hardlinks {
                                        if let Some((vol, idx, nlinks)) =
                                            win_walk::query_file_id_and_links(&e.full_path, false)
                                        {
                                            file_index = idx;
                                            if nlinks > 1 {
                                                pending_hl_ids.push((local_idx, (vol, idx)));
                                            }
                                        }
                                    }

                                    batch_entries.push(RawWalkEntry {
                                        parent_idx: job.node_id,
                                        name: e.name,
                                        is_dir: e.is_dir,
                                        logical_size: e.logical_size,
                                        physical_size: e.physical_size,
                                        flags: e.flags,
                                        win_attrs: e.win_attrs,
                                        modified_unix: e.modified_unix,
                                        file_index,
                                    });
                                }

                                if !pending_dir_ids.is_empty() || !pending_hl_ids.is_empty() {
                                    if let Ok(mut st) = state.lock() {
                                        for (idx, full_path, key) in pending_dir_ids {
                                            if st.visited_dirs.insert(key) {
                                                child_dirs.push((
                                                    idx,
                                                    full_path,
                                                    job.cluster_size,
                                                ));
                                            }
                                        }
                                        for (idx, key) in pending_hl_ids {
                                            if !st.seen_hardlinks.insert(key) {
                                                batch_entries[idx].physical_size = 0;
                                                batch_entries[idx].flags |=
                                                    node_flags::HARDLINK_DUP;
                                            }
                                        }
                                    }
                                }
                            }
                            Err(()) => dir_err = true,
                        }
                    }

                    #[cfg(not(target_os = "windows"))]
                    {
                        match std::fs::read_dir(&job.path) {
                            Ok(rd) => {
                                for entry in rd.flatten() {
                                    let p = entry.path();
                                    let Ok(meta) = std::fs::symlink_metadata(&p) else {
                                        continue;
                                    };
                                    let is_dir = meta.is_dir();
                                    let is_sym = meta.file_type().is_symlink();
                                    let logical = if is_dir { 0 } else { meta.len() };
                                    let physical = if is_dir || logical == 0 {
                                        0
                                    } else {
                                        logical.div_ceil(job.cluster_size) * job.cluster_size
                                    };
                                    let flags = if is_dir {
                                        node_flags::DIR
                                    } else {
                                        0
                                    } | if is_sym {
                                        node_flags::REPARSE_LINK
                                    } else {
                                        0
                                    };
                                    if is_dir && !is_sym {
                                        child_dirs.push((
                                            batch_entries.len(),
                                            p,
                                            job.cluster_size,
                                        ));
                                    }
                                    batch_entries.push(RawWalkEntry {
                                        parent_idx: job.node_id,
                                        name: entry.file_name().to_string_lossy().into_owned(),
                                        is_dir,
                                        logical_size: logical,
                                        physical_size: physical,
                                        flags,
                                        win_attrs: 0,
                                        modified_unix: 0,
                                        file_index: 0,
                                    });
                                }
                            }
                            Err(_) => dir_err = true,
                        }
                    }

                    let added_count = batch_entries.len() as u64;
                    let mut created_ids = Vec::with_capacity(child_dirs.len());
                    let mut maybe_publish: Option<ScanSnapshot> = None;

                    if let Ok(mut st) = state.lock() {
                        if dir_err {
                            st.skipped_errors += 1;
                        }
                        let base_id = st.nodes.len() as u32;
                        for (local_idx, item) in batch_entries.into_iter().enumerate() {
                            if (st.nodes.len() as u64) >= (u32::MAX as u64) - 16 {
                                break;
                            }
                            let (off, len) = st.strings.push(&item.name);
                            let ext_id = if item.is_dir {
                                0
                            } else {
                                let eid = st.ext_reg.intern(&item.name);
                                st.ext_reg.add_file(eid, item.physical_size, item.logical_size);
                                st.scanned_files += 1;
                                if (item.flags & node_flags::CLOUD_PLACEHOLDER) != 0 {
                                    st.cloud_placeholders += 1;
                                }
                                if (item.flags & node_flags::HARDLINK_DUP) != 0 {
                                    st.hardlink_dups += 1;
                                }
                                eid
                            };
                            if item.is_dir {
                                st.scanned_dirs += 1;
                            }
                            st.nodes.push(FileNode {
                                parent: item.parent_idx,
                                name_off: off,
                                name_len: len,
                                ext_id,
                                flags: item.flags,
                                win_attrs: item.win_attrs,
                                logical_size: item.logical_size,
                                physical_size: item.physical_size,
                                modified_unix: item.modified_unix,
                                file_index: item.file_index,
                                ..Default::default()
                            });
                            let _ = local_idx;
                        }
                        for (bidx, p, cs) in child_dirs {
                            let nid = base_id.saturating_add(bidx as u32);
                            if (nid as usize) < st.nodes.len() {
                                created_ids.push(DirJob {
                                    node_id: nid,
                                    path: p,
                                    cluster_size: cs,
                                });
                            }
                        }

                        if let Ok(mut lp) = last_publish.try_lock() {
                            if lp.elapsed() >= Duration::from_millis(120) && st.nodes.len() <= 350_000 {
                                *lp = Instant::now();
                                maybe_publish = Some(build_snapshot_from_state(
                                    &st,
                                    &target_label,
                                    &root_path_str,
                                    vol_total,
                                    vol_free,
                                    started.elapsed().as_millis() as u64,
                                    false,
                                    false,
                                ));
                            } else if lp.elapsed() >= Duration::from_millis(120) {
                                *lp = Instant::now();
                                on_tick();
                            }
                        }
                    }

                    for child_job in created_ids {
                        local.push(child_job);
                    }
                    progress_counter.fetch_add(added_count, Ordering::Relaxed);

                    if let Some(snap) = maybe_publish {
                        live_slot.store(Some(Arc::new(snap)));
                        on_tick();
                    }

                    active_workers.fetch_sub(1, Ordering::AcqRel);
                }
            });
        }
    });

    let cancelled = cancel.load(Ordering::Relaxed);
    let mut final_snap = {
        let st = state
            .lock()
            .map_err(|_| "Ошибка блокировки состояния сканирования.".to_string())?;
        build_snapshot_from_state(
            &st,
            &target_label,
            &root_path_str,
            vol_total,
            vol_free,
            started.elapsed().as_millis() as u64,
            !cancelled,
            cancelled,
        )
    };
    let fin_start = Instant::now();
    final_snap.apply_ranked_colors(color_scheme);
    let finalize_ms = fin_start.elapsed().as_millis() as u64;
    let total_ms = started.elapsed().as_millis() as u64;
    final_snap.elapsed_ms = total_ms;
    let ram = final_snap.estimated_ram_bytes();
    let records_total = final_snap.scanned_files.saturating_add(final_snap.scanned_dirs);

    let arc = Arc::new(final_snap);
    live_slot.store(Some(arc.clone()));
    on_tick();
    Ok(WalkScanOutput {
        snapshot: arc,
        profile: ScanProfile {
            read_and_parse_ms: total_ms.saturating_sub(finalize_ms),
            assemble_tree_ms: 0,
            finalize_ms,
            total_ms,
            records_total,
            bytes_read: 0,
            bitmap_used: false,
            estimated_ram_bytes: ram,
            threads_used: num_threads,
            chunk_bytes: 0,
            media_type,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk_analyzer::model::SizeMode;

    #[test]
    fn walks_synthetic_directory_and_publishes_live_snapshot() {
        let root = std::env::temp_dir().join(format!("trix_walk_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("sub")).expect("mkdir");
        std::fs::write(root.join("a.bin"), vec![1u8; 3000]).expect("write a");
        std::fs::write(root.join("sub").join("b.txt"), vec![2u8; 500]).expect("write b");

        let slot = Arc::new(ArcSwapOption::empty());
        let cancel = Arc::new(AtomicBool::new(false));
        let prog = Arc::new(AtomicU64::new(0));
        let ticks = AtomicU64::new(0);

        let out = scan_folders_parallel(
            vec![root.clone()],
            "TestDir".into(),
            0,
            0,
            ScanPerfProfile::Auto,
            MapColorScheme::ClassicWiz,
            &slot,
            &cancel,
            &prog,
            &|| {
                ticks.fetch_add(1, Ordering::Relaxed);
            },
        )
        .expect("walk ok");
        let snap = out.snapshot;

        assert!(snap.is_complete);
        assert_eq!(snap.scanned_files, 2);
        assert_eq!(snap.root_size(SizeMode::Logical), 3500);
        assert!(snap.root_size(SizeMode::Physical) >= 3500);
        assert!(out.profile.threads_used >= 1);
        assert!(slot.load().is_some());
        assert!(ticks.load(Ordering::Relaxed) >= 1);

        let _ = std::fs::remove_dir_all(&root);
    }
}
