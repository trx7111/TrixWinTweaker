use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread;

use eframe::egui;

/// Baseline NTFS USN Journal cursor captured strictly BEFORE `$MFT` reading begins
/// so events occurring during the scan are never missed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsnBaseline {
    pub letter: char,
    pub journal_id: u64,
    pub next_usn: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsWatchEngine {
    UsnJournal,
    DirectoryChanges,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsWatchStatus {
    Inactive,
    Active {
        engine: FsWatchEngine,
        label: String,
    },
    Lost {
        reason_ru: String,
        reason_en: String,
    },
    Unavailable {
        reason_ru: String,
        reason_en: String,
    },
}

#[derive(Debug, Clone)]
pub enum UsnChange {
    Created {
        file_index: u64,
        parent_index: u64,
        name: String,
        is_dir: bool,
    },
    Deleted {
        file_index: u64,
        parent_index: u64,
        name: String,
    },
    Renamed {
        file_index: u64,
        new_name: String,
    },
    Moved {
        file_index: u64,
        new_parent_index: u64,
        new_name: String,
    },
    MovedToRecycleBin {
        file_index: u64,
    },
    SizeChanged {
        file_index: u64,
    },
}

#[derive(Debug, Clone)]
pub enum PathChange {
    Created {
        rel_path: String,
    },
    Deleted {
        rel_path: String,
    },
    Renamed {
        old_rel_path: String,
        new_rel_path: String,
    },
    SizeChanged {
        rel_path: String,
    },
}

#[derive(Debug, Clone)]
pub enum LiveFsEvent {
    Usn(Vec<UsnChange>),
    Path(Vec<PathChange>),
    WatchLost {
        reason_ru: String,
        reason_en: String,
    },
    WatchUnavailable {
        reason_ru: String,
        reason_en: String,
    },
}

pub struct FsWatcherHandle {
    stop: Arc<AtomicBool>,
    #[cfg(target_os = "windows")]
    cancel_event: Option<usize>,
    pub rx: Receiver<LiveFsEvent>,
    pub engine: FsWatchEngine,
    pub label: String,
}

impl FsWatcherHandle {
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        #[cfg(target_os = "windows")]
        if let Some(ev) = self.cancel_event.take() {
            win_watch::signal_and_close_event(ev);
        }
    }
}

impl Drop for FsWatcherHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(target_os = "windows")]
mod win_watch {
    use core::ffi::c_void;
    use std::collections::HashMap;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::Sender;
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use eframe::egui;

    use super::{LiveFsEvent, PathChange, UsnBaseline, UsnChange};

    const INVALID_HANDLE_VALUE: isize = -1;
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_LIST_DIRECTORY: u32 = 0x0001;
    const FILE_SHARE_ALL: u32 = 0x01 | 0x02 | 0x04;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;

    const FSCTL_QUERY_USN_JOURNAL: u32 = 0x0009_00F4;
    const FSCTL_READ_USN_JOURNAL: u32 = 0x0009_00BB;

    const ERROR_INVALID_FUNCTION: u32 = 1;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_IO_PENDING: u32 = 997;
    const ERROR_OPERATION_ABORTED: u32 = 995;
    const ERROR_NOTIFY_ENUM_DIR: u32 = 1022;
    const ERROR_JOURNAL_DELETE_IN_PROGRESS: u32 = 1178;
    const ERROR_JOURNAL_NOT_ACTIVE: u32 = 1179;
    const ERROR_JOURNAL_ENTRY_DELETED: u32 = 1181;

    const USN_REASON_DATA_OVERWRITE: u32 = 0x0000_0001;
    const USN_REASON_DATA_EXTEND: u32 = 0x0000_0002;
    const USN_REASON_DATA_TRUNCATION: u32 = 0x0000_0004;
    const USN_REASON_FILE_CREATE: u32 = 0x0000_0100;
    const USN_REASON_FILE_DELETE: u32 = 0x0000_0200;
    const USN_REASON_RENAME_OLD_NAME: u32 = 0x0000_1000;
    const USN_REASON_RENAME_NEW_NAME: u32 = 0x0000_2000;
    const USN_REASON_HARD_LINK_CHANGE: u32 = 0x0001_0000;
    const USN_REASON_CLOSE: u32 = 0x8000_0000;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;

    const FILE_NOTIFY_CHANGE_FILE_NAME: u32 = 0x0000_0001;
    const FILE_NOTIFY_CHANGE_DIR_NAME: u32 = 0x0000_0002;
    const FILE_NOTIFY_CHANGE_SIZE: u32 = 0x0000_0008;
    const FILE_NOTIFY_CHANGE_LAST_WRITE: u32 = 0x0000_0010;

    const FILE_ACTION_ADDED: u32 = 1;
    const FILE_ACTION_REMOVED: u32 = 2;
    const FILE_ACTION_MODIFIED: u32 = 3;
    const FILE_ACTION_RENAMED_OLD_NAME: u32 = 4;
    const FILE_ACTION_RENAMED_NEW_NAME: u32 = 5;

    const WAIT_OBJECT_0: u32 = 0;
    const INFINITE: u32 = 0xFFFF_FFFF;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct UsnJournalDataV0 {
        usn_journal_id: u64,
        first_usn: i64,
        next_usn: i64,
        lowest_valid_usn: i64,
        max_usn: i64,
        maximum_size: u64,
        allocation_delta: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ReadUsnJournalDataV1 {
        start_usn: i64,
        reason_mask: u32,
        return_only_on_close: u32,
        timeout: u64,
        bytes_to_wait_for: u64,
        usn_journal_id: u64,
        min_major_version: u16,
        max_major_version: u16,
    }

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut c_void,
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
        fn ReadDirectoryChangesW(
            h_directory: *mut c_void,
            lp_buffer: *mut c_void,
            n_buffer_length: u32,
            b_watch_subtree: i32,
            dw_notify_filter: u32,
            lp_bytes_returned: *mut u32,
            lp_overlapped: *mut Overlapped,
            lp_completion_routine: *mut c_void,
        ) -> i32;
        fn GetOverlappedResult(
            h_file: *mut c_void,
            lp_overlapped: *mut Overlapped,
            lp_number_of_bytes_transferred: *mut u32,
            b_wait: i32,
        ) -> i32;
        fn CancelIoEx(h_file: *mut c_void, lp_overlapped: *mut Overlapped) -> i32;
        fn CreateEventW(
            lp_event_attributes: *mut c_void,
            b_manual_reset: i32,
            b_initial_state: i32,
            lp_name: *const u16,
        ) -> *mut c_void;
        fn SetEvent(h_event: *mut c_void) -> i32;
        fn ResetEvent(h_event: *mut c_void) -> i32;
        fn WaitForMultipleObjects(
            n_count: u32,
            lp_handles: *const *mut c_void,
            b_wait_all: i32,
            dw_milliseconds: u32,
        ) -> u32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }

    struct SafeHandle(*mut c_void);
    impl Drop for SafeHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && (self.0 as isize) != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn wide_nul(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    pub(super) fn create_stop_event() -> Option<usize> {
        let h = unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
        if h.is_null() {
            None
        } else {
            Some(h as usize)
        }
    }

    pub(super) fn signal_and_close_event(raw: usize) {
        let h = raw as *mut c_void;
        if !h.is_null() {
            unsafe {
                let _ = SetEvent(h);
                let _ = CloseHandle(h);
            }
        }
    }

    fn open_volume_handle(letter: char) -> Result<SafeHandle, (String, String)> {
        let dev = format!(r"\\.\{}:", letter.to_ascii_uppercase());
        let w = wide_nul(&dev);
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_ALL,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if h.is_null() || (h as isize) == INVALID_HANDLE_VALUE {
            let err = unsafe { GetLastError() };
            if err == ERROR_ACCESS_DENIED {
                return Err((
                    "Нет прав администратора для чтения журнала USN.".to_string(),
                    "Administrator rights required for NTFS USN Journal.".to_string(),
                ));
            }
            return Err((
                format!("Не удалось открыть том {letter}: для журнала USN (код {err})."),
                format!("Cannot open volume {letter}: for USN Journal (code {err})."),
            ));
        }
        Ok(SafeHandle(h))
    }

    fn query_usn_journal(handle: *mut c_void) -> Result<UsnJournalDataV0, u32> {
        let mut data = UsnJournalDataV0::default();
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                FSCTL_QUERY_USN_JOURNAL,
                ptr::null(),
                0,
                (&mut data as *mut UsnJournalDataV0).cast::<c_void>(),
                core::mem::size_of::<UsnJournalDataV0>() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok != 0 {
            Ok(data)
        } else {
            Err(unsafe { GetLastError() })
        }
    }

    fn explain_usn_error(code: u32) -> (String, String) {
        match code {
            ERROR_JOURNAL_NOT_ACTIVE => (
                "Журнал изменений NTFS (USN) отключён на этом диске.".to_string(),
                "NTFS USN Change Journal is not active on this volume.".to_string(),
            ),
            ERROR_JOURNAL_DELETE_IN_PROGRESS => (
                "Windows удаляет журнал USN — выполните полное сканирование.".to_string(),
                "Windows is deleting the USN Journal — please rescan.".to_string(),
            ),
            ERROR_JOURNAL_ENTRY_DELETED => (
                "Часть событий USN перезаписана (переполнение) — обновите скан.".to_string(),
                "Some USN events were overwritten (overflow) — please rescan.".to_string(),
            ),
            ERROR_ACCESS_DENIED => (
                "Нет прав доступа к журналу USN.".to_string(),
                "Access denied to USN Journal.".to_string(),
            ),
            ERROR_INVALID_FUNCTION => (
                "Том не поддерживает журнал изменений USN.".to_string(),
                "Volume does not support NTFS USN Journal.".to_string(),
            ),
            other => (
                format!("Сбой чтения журнала USN (код {other}) — обновите скан."),
                format!("USN Journal read error (code {other}) — please rescan."),
            ),
        }
    }

    pub(super) fn capture_usn_baseline(letter: char) -> Option<UsnBaseline> {
        let h = open_volume_handle(letter).ok()?;
        let data = query_usn_journal(h.0).ok()?;
        Some(UsnBaseline {
            letter: letter.to_ascii_uppercase(),
            journal_id: data.usn_journal_id,
            next_usn: data.next_usn,
        })
    }

    /// Parses one `USN_RECORD_V2` or `USN_RECORD_V3` buffer returned by `FSCTL_READ_USN_JOURNAL`.
    /// First 8 bytes hold the updated `next_usn: i64`.
    pub(super) fn parse_usn_buffer(
        buf: &[u8],
        pending_renames: &mut HashMap<u64, (u64, String)>,
        recycle_bin_frn_hint: Option<u64>,
    ) -> (Option<i64>, Vec<UsnChange>) {
        if buf.len() < 8 {
            return (None, Vec::new());
        }
        let next_usn = i64::from_le_bytes(buf[0..8].try_into().unwrap_or([0; 8]));
        let mut out = Vec::new();
        let mut off = 8usize;

        while off + 8 <= buf.len() {
            let rec_len = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap_or([0; 4])) as usize;
            if rec_len < 8 || off.saturating_add(rec_len) > buf.len() {
                break;
            }
            let rec = &buf[off..off + rec_len];
            let major = u16::from_le_bytes([rec[4], rec[5]]);

            let parsed = match major {
                2 if rec.len() >= 60 => {
                    let frn = u64::from_le_bytes(rec[8..16].try_into().unwrap_or([0; 8]))
                        & 0x0000_FFFF_FFFF_FFFF;
                    let parent = u64::from_le_bytes(rec[16..24].try_into().unwrap_or([0; 8]))
                        & 0x0000_FFFF_FFFF_FFFF;
                    let reason = u32::from_le_bytes(rec[40..44].try_into().unwrap_or([0; 4]));
                    let attrs = u32::from_le_bytes(rec[52..56].try_into().unwrap_or([0; 4]));
                    let name_len = u16::from_le_bytes([rec[56], rec[57]]) as usize;
                    let name_off = u16::from_le_bytes([rec[58], rec[59]]) as usize;
                    Some((frn, parent, reason, attrs, name_off, name_len))
                }
                3 if rec.len() >= 76 => {
                    // 128-bit FILE_ID_128: low 48 bits hold the NTFS MFT record index
                    let frn = u64::from_le_bytes(rec[8..16].try_into().unwrap_or([0; 8]))
                        & 0x0000_FFFF_FFFF_FFFF;
                    let parent = u64::from_le_bytes(rec[24..32].try_into().unwrap_or([0; 8]))
                        & 0x0000_FFFF_FFFF_FFFF;
                    let reason = u32::from_le_bytes(rec[56..60].try_into().unwrap_or([0; 4]));
                    let attrs = u32::from_le_bytes(rec[68..72].try_into().unwrap_or([0; 4]));
                    let name_len = u16::from_le_bytes([rec[72], rec[73]]) as usize;
                    let name_off = u16::from_le_bytes([rec[74], rec[75]]) as usize;
                    Some((frn, parent, reason, attrs, name_off, name_len))
                }
                _ => None,
            };

            if let Some((frn, parent, reason, attrs, name_off, name_len)) = parsed {
                let name = if name_off.saturating_add(name_len) <= rec.len() && name_len >= 2 {
                    let u16s: Vec<u16> = rec[name_off..name_off + name_len]
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    String::from_utf16_lossy(&u16s)
                } else {
                    String::new()
                };
                let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;

                if (reason & USN_REASON_RENAME_OLD_NAME) != 0 {
                    pending_renames.insert(frn, (parent, name.clone()));
                } else if (reason & USN_REASON_RENAME_NEW_NAME) != 0 {
                    if let Some((old_parent, _old_name)) = pending_renames.remove(&frn) {
                        if recycle_bin_frn_hint == Some(parent) {
                            out.push(UsnChange::MovedToRecycleBin { file_index: frn });
                        } else if old_parent != parent {
                            out.push(UsnChange::Moved {
                                file_index: frn,
                                new_parent_index: parent,
                                new_name: name,
                            });
                        } else {
                            out.push(UsnChange::Renamed {
                                file_index: frn,
                                new_name: name,
                            });
                        }
                    } else {
                        out.push(UsnChange::Moved {
                            file_index: frn,
                            new_parent_index: parent,
                            new_name: name,
                        });
                    }
                } else if (reason & USN_REASON_FILE_DELETE) != 0 {
                    out.push(UsnChange::Deleted {
                        file_index: frn,
                        parent_index: parent,
                        name,
                    });
                } else if (reason & USN_REASON_FILE_CREATE) != 0 {
                    out.push(UsnChange::Created {
                        file_index: frn,
                        parent_index: parent,
                        name,
                        is_dir,
                    });
                } else if (reason & USN_REASON_CLOSE) != 0
                    && (reason
                        & (USN_REASON_DATA_OVERWRITE
                            | USN_REASON_DATA_EXTEND
                            | USN_REASON_DATA_TRUNCATION
                            | USN_REASON_HARD_LINK_CHANGE))
                        != 0
                    && !is_dir
                {
                    out.push(UsnChange::SizeChanged { file_index: frn });
                }
            }

            off = off.saturating_add(rec_len);
        }

        // Prevent unbounded growth if an app renames without emitting NEW_NAME
        if pending_renames.len() > 8192 {
            pending_renames.clear();
        }
        (Some(next_usn), out)
    }

    pub(super) fn run_usn_loop(
        baseline: UsnBaseline,
        stop: Arc<AtomicBool>,
        tx: Sender<LiveFsEvent>,
        ctx: egui::Context,
    ) {
        let handle = match open_volume_handle(baseline.letter) {
            Ok(h) => h,
            Err((ru, en)) => {
                let _ = tx.send(LiveFsEvent::WatchUnavailable {
                    reason_ru: ru,
                    reason_en: en,
                });
                ctx.request_repaint();
                return;
            }
        };

        let mut next_usn = baseline.next_usn;
        let expected_journal_id = baseline.journal_id;
        let mut buf = vec![0u8; 64 * 1024];
        let mut pending_renames: HashMap<u64, (u64, String)> = HashMap::new();
        let reason_mask = USN_REASON_DATA_OVERWRITE
            | USN_REASON_DATA_EXTEND
            | USN_REASON_DATA_TRUNCATION
            | USN_REASON_FILE_CREATE
            | USN_REASON_FILE_DELETE
            | USN_REASON_RENAME_OLD_NAME
            | USN_REASON_RENAME_NEW_NAME
            | USN_REASON_HARD_LINK_CHANGE
            | USN_REASON_CLOSE;

        const MAX_EVENTS_PER_TICK: usize = 20_000;

        while !stop.load(Ordering::Acquire) {
            // Quick journal health check (detects reset or wraparound overflow cleanly)
            match query_usn_journal(handle.0) {
                Ok(info) => {
                    if info.usn_journal_id != expected_journal_id {
                        let _ = tx.send(LiveFsEvent::WatchLost {
                            reason_ru: "Windows сбросила журнал USN — выполните полное сканирование.".to_string(),
                            reason_en: "Windows reset the USN Journal — please run a full rescan.".to_string(),
                        });
                        ctx.request_repaint();
                        return;
                    }
                    if next_usn < info.lowest_valid_usn {
                        let _ = tx.send(LiveFsEvent::WatchLost {
                            reason_ru: "Журнал USN переполнен (часть событий потеряна) — обновите скан.".to_string(),
                            reason_en: "USN Journal wrapped (events lost) — please rescan.".to_string(),
                        });
                        ctx.request_repaint();
                        return;
                    }
                }
                Err(code) => {
                    let (ru, en) = explain_usn_error(code);
                    let _ = tx.send(LiveFsEvent::WatchLost {
                        reason_ru: ru,
                        reason_en: en,
                    });
                    ctx.request_repaint();
                    return;
                }
            }

            let mut batch: Vec<UsnChange> = Vec::new();
            let mut overflowed = false;

            loop {
                if stop.load(Ordering::Acquire) {
                    return;
                }
                let input = ReadUsnJournalDataV1 {
                    start_usn: next_usn,
                    reason_mask,
                    return_only_on_close: 0,
                    timeout: 0,
                    bytes_to_wait_for: 0,
                    usn_journal_id: expected_journal_id,
                    min_major_version: 2,
                    max_major_version: 3,
                };
                let mut returned = 0u32;
                let ok = unsafe {
                    DeviceIoControl(
                        handle.0,
                        FSCTL_READ_USN_JOURNAL,
                        (&input as *const ReadUsnJournalDataV1).cast::<c_void>(),
                        core::mem::size_of::<ReadUsnJournalDataV1>() as u32,
                        buf.as_mut_ptr().cast::<c_void>(),
                        buf.len() as u32,
                        &mut returned,
                        ptr::null_mut(),
                    )
                };
                if ok == 0 {
                    let code = unsafe { GetLastError() };
                    let (ru, en) = explain_usn_error(code);
                    let _ = tx.send(LiveFsEvent::WatchLost {
                        reason_ru: ru,
                        reason_en: en,
                    });
                    ctx.request_repaint();
                    return;
                }
                let n = returned as usize;
                if n <= 8 {
                    break;
                }
                let (new_usn, changes) = parse_usn_buffer(&buf[..n], &mut pending_renames, None);
                if let Some(u) = new_usn {
                    if u == next_usn {
                        break;
                    }
                    next_usn = u;
                } else {
                    break;
                }
                batch.extend(changes);
                if batch.len() >= MAX_EVENTS_PER_TICK {
                    overflowed = true;
                    break;
                }
            }

            if overflowed {
                let _ = tx.send(LiveFsEvent::WatchLost {
                    reason_ru: "Слишком большой поток изменений на диске — обновите скан.".to_string(),
                    reason_en: "Too many simultaneous disk changes — please rescan.".to_string(),
                });
                ctx.request_repaint();
                return;
            }

            if !batch.is_empty() {
                if tx.send(LiveFsEvent::Usn(batch)).is_err() {
                    return;
                }
                ctx.request_repaint();
            }

            // Gentle 800 ms sleep in 200 ms slices so stop() finishes immediately; 0% idle CPU.
            for _ in 0..4 {
                if stop.load(Ordering::Acquire) {
                    return;
                }
                thread::sleep(Duration::from_millis(200));
            }
        }
    }

    pub(super) fn parse_notify_buffer(
        buf: &[u8],
        pending_old_rel: &mut Option<String>,
    ) -> Vec<PathChange> {
        let mut out = Vec::new();
        let mut off = 0usize;
        while off + 12 <= buf.len() {
            let next_off =
                u32::from_le_bytes(buf[off..off + 4].try_into().unwrap_or([0; 4])) as usize;
            let action =
                u32::from_le_bytes(buf[off + 4..off + 8].try_into().unwrap_or([0; 4]));
            let name_len =
                u32::from_le_bytes(buf[off + 8..off + 12].try_into().unwrap_or([0; 4])) as usize;
            let name_start = off + 12;
            let name_end = name_start.saturating_add(name_len);
            if name_end <= buf.len() && name_len >= 2 {
                let u16s: Vec<u16> = buf[name_start..name_end]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                let rel = String::from_utf16_lossy(&u16s);
                match action {
                    FILE_ACTION_ADDED => out.push(PathChange::Created { rel_path: rel }),
                    FILE_ACTION_REMOVED => out.push(PathChange::Deleted { rel_path: rel }),
                    FILE_ACTION_MODIFIED => out.push(PathChange::SizeChanged { rel_path: rel }),
                    FILE_ACTION_RENAMED_OLD_NAME => *pending_old_rel = Some(rel),
                    FILE_ACTION_RENAMED_NEW_NAME => {
                        if let Some(old_rel_path) = pending_old_rel.take() {
                            out.push(PathChange::Renamed {
                                old_rel_path,
                                new_rel_path: rel,
                            });
                        } else {
                            out.push(PathChange::Created { rel_path: rel });
                        }
                    }
                    _ => {}
                }
            }
            if next_off == 0 {
                break;
            }
            off = off.saturating_add(next_off);
        }
        out
    }

    pub(super) fn run_dir_changes_loop(
        root_dir: PathBuf,
        stop: Arc<AtomicBool>,
        stop_event_raw: usize,
        tx: Sender<LiveFsEvent>,
        ctx: egui::Context,
    ) {
        let wide = wide_nul(&root_dir.to_string_lossy());
        let dir_handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_ALL,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                ptr::null_mut(),
            )
        };
        if dir_handle.is_null() || (dir_handle as isize) == INVALID_HANDLE_VALUE {
            let code = unsafe { GetLastError() };
            let _ = tx.send(LiveFsEvent::WatchUnavailable {
                reason_ru: format!("Не удалось отслеживать папку (код {code})."),
                reason_en: format!("Cannot watch directory (code {code})."),
            });
            ctx.request_repaint();
            return;
        }
        let _dir_guard = SafeHandle(dir_handle);

        let io_event = unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
        if io_event.is_null() {
            let _ = tx.send(LiveFsEvent::WatchUnavailable {
                reason_ru: "Не удалось создать событие ожидания изменений.".to_string(),
                reason_en: "Cannot create directory watch event.".to_string(),
            });
            ctx.request_repaint();
            return;
        }
        let _io_guard = SafeHandle(io_event);

        let mut buf = vec![0u8; 64 * 1024];
        let mut pending_old: Option<String> = None;
        let filter = FILE_NOTIFY_CHANGE_FILE_NAME
            | FILE_NOTIFY_CHANGE_DIR_NAME
            | FILE_NOTIFY_CHANGE_SIZE
            | FILE_NOTIFY_CHANGE_LAST_WRITE;

        while !stop.load(Ordering::Acquire) {
            unsafe {
                let _ = ResetEvent(io_event);
            }
            let mut ov = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: io_event,
            };
            let mut bytes = 0u32;
            let issued = unsafe {
                ReadDirectoryChangesW(
                    dir_handle,
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf.len() as u32,
                    1,
                    filter,
                    &mut bytes,
                    &mut ov,
                    ptr::null_mut(),
                )
            };
            if issued == 0 {
                let err = unsafe { GetLastError() };
                if err != ERROR_IO_PENDING {
                    let _ = tx.send(LiveFsEvent::WatchLost {
                        reason_ru: format!("Отслеживание папки прервано (код {err}) — обновите скан."),
                        reason_en: format!("Directory watch stopped (code {err}) — please rescan."),
                    });
                    ctx.request_repaint();
                    return;
                }
            }

            let wait_handles = [io_event, stop_event_raw as *mut c_void];
            let wait = unsafe {
                WaitForMultipleObjects(
                    wait_handles.len() as u32,
                    wait_handles.as_ptr(),
                    0,
                    INFINITE,
                )
            };
            if wait == WAIT_OBJECT_0 + 1 || stop.load(Ordering::Acquire) {
                unsafe {
                    let _ = CancelIoEx(dir_handle, &mut ov);
                    let mut dummy = 0u32;
                    let _ = GetOverlappedResult(dir_handle, &mut ov, &mut dummy, 1);
                }
                return;
            }
            if wait != WAIT_OBJECT_0 {
                return;
            }

            let mut transferred = 0u32;
            let ok = unsafe { GetOverlappedResult(dir_handle, &mut ov, &mut transferred, 0) };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err == ERROR_OPERATION_ABORTED {
                    return;
                }
                let (ru, en) = if err == ERROR_NOTIFY_ENUM_DIR {
                    (
                        "Буфер изменений папки переполнен — обновите скан.".to_string(),
                        "Directory change buffer overflowed — please rescan.".to_string(),
                    )
                } else {
                    (
                        format!("Ошибка отслеживания папки (код {err}) — обновите скан."),
                        format!("Directory watch error (code {err}) — please rescan."),
                    )
                };
                let _ = tx.send(LiveFsEvent::WatchLost {
                    reason_ru: ru,
                    reason_en: en,
                });
                ctx.request_repaint();
                return;
            }
            if transferred == 0 {
                let _ = tx.send(LiveFsEvent::WatchLost {
                    reason_ru: "Буфер изменений папки переполнен — обновите скан.".to_string(),
                    reason_en: "Directory change buffer overflowed — please rescan.".to_string(),
                });
                ctx.request_repaint();
                return;
            }

            let changes = parse_notify_buffer(&buf[..transferred as usize], &mut pending_old);
            if !changes.is_empty() {
                if tx.send(LiveFsEvent::Path(changes)).is_err() {
                    return;
                }
                ctx.request_repaint();
            }
        }
    }
}

pub fn capture_usn_baseline(letter: char) -> Option<UsnBaseline> {
    #[cfg(target_os = "windows")]
    {
        win_watch::capture_usn_baseline(letter)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = letter;
        None
    }
}

pub fn spawn_usn_watcher(baseline: UsnBaseline, ctx: &egui::Context) -> FsWatcherHandle {
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let label = format!("USN {}:", baseline.letter);
    #[cfg(target_os = "windows")]
    {
        let stop_bg = stop.clone();
        let ctx_bg = ctx.clone();
        let _ = thread::Builder::new()
            .name("trix-usn-watcher".into())
            .spawn(move || {
                win_watch::run_usn_loop(baseline, stop_bg, tx, ctx_bg);
            });
    }
    #[cfg(not(target_os = "windows"))]
    let _ = (tx, ctx);
    FsWatcherHandle {
        stop,
        #[cfg(target_os = "windows")]
        cancel_event: None,
        rx,
        engine: FsWatchEngine::UsnJournal,
        label,
    }
}

pub fn spawn_dir_watcher(root_dir: PathBuf, ctx: &egui::Context) -> FsWatcherHandle {
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let label = root_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| root_dir.to_string_lossy().into_owned());
    #[cfg(target_os = "windows")]
    let cancel_event = {
        let ev = win_watch::create_stop_event();
        if let Some(ev_raw) = ev {
            let stop_bg = stop.clone();
            let ctx_bg = ctx.clone();
            let dir_bg = root_dir.clone();
            let _ = thread::Builder::new()
                .name("trix-dir-watcher".into())
                .spawn(move || {
                    win_watch::run_dir_changes_loop(dir_bg, stop_bg, ev_raw, tx, ctx_bg);
                });
        } else {
            let _ = tx.send(LiveFsEvent::WatchUnavailable {
                reason_ru: "Не удалось запустить отслеживание изменений папки.".to_string(),
                reason_en: "Cannot start directory change watcher.".to_string(),
            });
        }
        ev
    };
    #[cfg(not(target_os = "windows"))]
    let _ = (tx, ctx, root_dir);
    FsWatcherHandle {
        stop,
        #[cfg(target_os = "windows")]
        cancel_event,
        rx,
        engine: FsWatchEngine::DirectoryChanges,
        label,
    }
}

/// Queries live `(logical_size, physical_size, modified_unix)` for a single changed path.
pub fn query_live_file_stats(path: &Path) -> Option<(u64, u64, u32)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    let logical = if meta.is_dir() { 0 } else { meta.len() };
    let modified_unix = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
        .unwrap_or(0);
    #[cfg(target_os = "windows")]
    let physical = if meta.is_dir() || logical == 0 {
        0
    } else {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCompressedFileSizeW(lp_file_name: *const u16, lp_file_size_high: *mut u32) -> u32;
            fn GetLastError() -> u32;
        }
        let w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut high = 0u32;
        let low = unsafe { GetCompressedFileSizeW(w.as_ptr(), &mut high) };
        if low == 0xFFFF_FFFF && unsafe { GetLastError() } != 0 {
            let cs = crate::disk_analyzer::volumes::query_cluster_size(path).max(512);
            logical.div_ceil(cs) * cs
        } else {
            ((high as u64) << 32) | (low as u64)
        }
    };
    #[cfg(not(target_os = "windows"))]
    let physical = logical;
    Some((logical, physical, modified_unix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[cfg(target_os = "windows")]
    #[test]
    fn parses_synthetic_usn_v2_rename_and_recycle_records() {
        fn make_v2(frn: u64, parent: u64, reason: u32, attrs: u32, name: &str) -> Vec<u8> {
            let name_u16: Vec<u16> = name.encode_utf16().collect();
            let name_bytes = name_u16.len() * 2;
            let rec_len = (60 + name_bytes + 7) & !7;
            let mut r = vec![0u8; rec_len];
            r[0..4].copy_from_slice(&(rec_len as u32).to_le_bytes());
            r[4..6].copy_from_slice(&2u16.to_le_bytes()); // MajorVersion = 2
            r[8..16].copy_from_slice(&frn.to_le_bytes());
            r[16..24].copy_from_slice(&parent.to_le_bytes());
            r[40..44].copy_from_slice(&reason.to_le_bytes());
            r[52..56].copy_from_slice(&attrs.to_le_bytes());
            r[56..58].copy_from_slice(&(name_bytes as u16).to_le_bytes());
            r[58..60].copy_from_slice(&60u16.to_le_bytes());
            for (i, ch) in name_u16.iter().enumerate() {
                r[60 + i * 2..62 + i * 2].copy_from_slice(&ch.to_le_bytes());
            }
            r
        }

        let mut buf = Vec::new();
        buf.extend_from_slice(&12345i64.to_le_bytes()); // next_usn
        // Move file 777 from parent 10 to Recycle Bin 999
        buf.extend(make_v2(777, 10, 0x0000_1000, 0x20, "movie.mkv"));
        buf.extend(make_v2(777, 999, 0x0000_2000, 0x20, "$R123.mkv"));
        // Create file 888 in parent 10
        buf.extend(make_v2(888, 10, 0x0000_0100, 0x20, "note.txt"));
        // Delete file 555
        buf.extend(make_v2(555, 10, 0x0000_0200, 0x20, "old.tmp"));

        let mut pending = HashMap::new();
        let (next, events) = win_watch::parse_usn_buffer(&buf, &mut pending, Some(999));
        assert_eq!(next, Some(12345));
        assert_eq!(events.len(), 3);
        assert!(matches!(
            events[0],
            UsnChange::MovedToRecycleBin { file_index: 777 }
        ));
        assert!(matches!(
            events[1],
            UsnChange::Created {
                file_index: 888,
                parent_index: 10,
                is_dir: false,
                ..
            }
        ));
        assert!(matches!(
            events[2],
            UsnChange::Deleted {
                file_index: 555,
                ..
            }
        ));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn parses_synthetic_usn_v3_and_notify_buffers() {
        let name = "data.bin";
        let name_u16: Vec<u16> = name.encode_utf16().collect();
        let nb = name_u16.len() * 2;
        let rl = (76 + nb + 7) & !7;
        let mut r = vec![0u8; rl];
        r[0..4].copy_from_slice(&(rl as u32).to_le_bytes());
        r[4..6].copy_from_slice(&3u16.to_le_bytes()); // V3
        r[8..16].copy_from_slice(&((2u64 << 48) | 444u64).to_le_bytes()); // frn low 48 bits = 444
        r[24..32].copy_from_slice(&((1u64 << 48) | 5u64).to_le_bytes()); // parent = 5
        r[56..60].copy_from_slice(&(0x8000_0000u32 | 0x0000_0002u32).to_le_bytes()); // CLOSE | DATA_EXTEND
        r[68..72].copy_from_slice(&0x20u32.to_le_bytes());
        r[72..74].copy_from_slice(&(nb as u16).to_le_bytes());
        r[74..76].copy_from_slice(&76u16.to_le_bytes());
        for (i, ch) in name_u16.iter().enumerate() {
            r[76 + i * 2..78 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }
        let mut buf = Vec::new();
        buf.extend_from_slice(&999i64.to_le_bytes());
        buf.extend(r);

        let mut pending = HashMap::new();
        let (_, evs) = win_watch::parse_usn_buffer(&buf, &mut pending, None);
        assert!(matches!(evs.as_slice(), [UsnChange::SizeChanged { file_index: 444 }]));

        // ReadDirectoryChangesW rename pair
        let old_u16: Vec<u16> = "a.txt".encode_utf16().collect();
        let new_u16: Vec<u16> = "b.txt".encode_utf16().collect();
        let mut nbuf = Vec::new();
        let off1 = (12 + old_u16.len() * 2 + 3) & !3;
        nbuf.extend_from_slice(&(off1 as u32).to_le_bytes());
        nbuf.extend_from_slice(&4u32.to_le_bytes()); // RENAMED_OLD_NAME
        nbuf.extend_from_slice(&((old_u16.len() * 2) as u32).to_le_bytes());
        for c in &old_u16 {
            nbuf.extend_from_slice(&c.to_le_bytes());
        }
        nbuf.resize(off1, 0);
        nbuf.extend_from_slice(&0u32.to_le_bytes());
        nbuf.extend_from_slice(&5u32.to_le_bytes()); // RENAMED_NEW_NAME
        nbuf.extend_from_slice(&((new_u16.len() * 2) as u32).to_le_bytes());
        for c in &new_u16 {
            nbuf.extend_from_slice(&c.to_le_bytes());
        }
        let mut p_old = None;
        let pevs = win_watch::parse_notify_buffer(&nbuf, &mut p_old);
        assert!(matches!(
            pevs.as_slice(),
            [PathChange::Renamed { old_rel_path, new_rel_path }] if old_rel_path == "a.txt" && new_rel_path == "b.txt"
        ));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn captures_usn_baseline_on_c_when_elevated() {
        if crate::tweaks::cleanup::is_running_as_admin() {
            let b = capture_usn_baseline('C');
            eprintln!("Live USN baseline C: = {b:?}");
            if let Some(base) = b {
                assert!(base.journal_id > 0);
                assert!(base.next_usn >= 0);
            }
        } else {
            eprintln!("Skipping elevated USN baseline test (not running as admin).");
        }
    }
}
