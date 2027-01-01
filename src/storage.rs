use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};

use crate::config::{AppConfig, UI_SCALE_MAX, UI_SCALE_MIN};
use crate::tweaks::registry_cleanup::RegistryBackup;
use crate::uninstaller::leftovers::DeferredLeftover;

const STREAM_SUFFIX: &str = ":trix_state";
const STREAM_TMP_SUFFIX: &str = ":trix_state_tmp";
const STREAM_PREV_SUFFIX: &str = ":trix_state_prev";
const CLEANUP_DBS_SUFFIX: &str = ":trix_cleanup_dbs";
const CLEANUP_DBS_TMP_SUFFIX: &str = ":trix_cleanup_dbs_tmp";
const CLEANUP_DBS_PREV_SUFFIX: &str = ":trix_cleanup_dbs_prev";
#[cfg(target_os = "windows")]
const DPAPI_ENTROPY: &[u8] = b"TrixWinTweaker-DPAPI-v1";

#[cfg(target_os = "windows")]
const LEGACY_REG_ROOT: &str = r"Software\TrixWinTweaker";
#[cfg(target_os = "windows")]
const LEGACY_BACKUP_SUBKEY: &str = r"Software\TrixWinTweaker\LastRegistryBackup";
#[cfg(target_os = "windows")]
const LEGACY_BACKUP_DATA_VALUE: &str = "Data";
#[cfg(target_os = "windows")]
const LEGACY_DEFERRED_SUBKEY: &str = r"Software\TrixWinTweaker\DeferredLeftovers";
#[cfg(target_os = "windows")]
const LEGACY_DEFERRED_VALUE: &str = "Items";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageBackend {
    EmbeddedExeStream,
    MemoryOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistStatus {
    SavedToNtfsStream,
    MemoryOnlyNonNtfs,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretSaveOutcome {
    SavedEncryptedToExe,
    SessionMemoryOnly(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EmbeddedState {
    #[serde(default)]
    pub config: AppConfig,
    #[serde(default)]
    pub last_registry_backup: Option<RegistryBackup>,
    #[serde(default)]
    pub deferred_leftovers: Vec<DeferredLeftover>,
    #[serde(default)]
    pub encrypted_secrets: HashMap<String, String>,
    #[serde(default)]
    pub kb_overlay_zst_b64: Option<String>,
    #[serde(default)]
    pub kb_overlay_sha256: Option<String>,
}

struct StateStore {
    state: EmbeddedState,
    backend: StorageBackend,
    last_persist_error: Option<String>,
    loaded: bool,
}

static STATE: OnceLock<Mutex<StateStore>> = OnceLock::new();

fn global_store() -> &'static Mutex<StateStore> {
    STATE.get_or_init(|| {
        Mutex::new(StateStore {
            state: EmbeddedState::default(),
            backend: StorageBackend::MemoryOnly,
            last_persist_error: None,
            loaded: false,
        })
    })
}

fn stream_path_for(exe: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = exe.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

#[cfg(target_os = "windows")]
fn legacy_config_path() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|dir| dir.join("config.json")))
}

/// Read-only NTFS Alternate Data Streams capability check using `GetVolumeInformationW`.
#[cfg(target_os = "windows")]
pub fn path_supports_ntfs_streams(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    const FILE_NAMED_STREAMS: u32 = 0x0004_0000;

    #[link(name = "kernel32")]
    extern "system" {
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
    }

    let path_str = path.to_string_lossy();
    let stripped = path_str.strip_prefix(r"\\?\").unwrap_or(&path_str);
    let bytes = stripped.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return false;
    }
    let root = format!("{}:\\", bytes[0] as char);
    let wide_root: Vec<u16> = std::ffi::OsStr::new(&root)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut fs_flags: u32 = 0;
    let ok = unsafe {
        GetVolumeInformationW(
            wide_root.as_ptr(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut fs_flags,
            ptr::null_mut(),
            0,
        )
    };
    ok != 0 && (fs_flags & FILE_NAMED_STREAMS) != 0
}

#[cfg(not(target_os = "windows"))]
pub fn path_supports_ntfs_streams(_path: &Path) -> bool {
    false
}

/// Read-only NTFS Alternate Data Streams capability check for the running executable volume.
pub fn current_exe_supports_ntfs_streams() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    path_supports_ntfs_streams(&exe)
}

fn sanitize_config(cfg: &mut AppConfig) {
    if !cfg.ui_scale.is_finite() {
        cfg.ui_scale = 1.0_f32;
    }
    cfg.ui_scale = cfg.ui_scale.clamp(UI_SCALE_MIN, UI_SCALE_MAX);
}

#[cfg(target_os = "windows")]
fn write_stream_raw(stream_path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(stream_path)
        .map_err(|e| format!("Поток NTFS недоступен: {e}"))?;
    file.write_all(bytes)
        .map_err(|e| format!("Не удалось записать поток NTFS: {e}"))?;
    file.flush()
        .map_err(|e| format!("Ошибка сброса буфера потока NTFS (flush): {e}"))?;
    file.sync_all()
        .map_err(|e| format!("Ошибка синхронизации потока NTFS на диск (sync_all): {e}"))?;
    Ok(())
}

/// Safely writes `json_bytes` into `<target_exe>:trix_state` using only NTFS ADS streams
/// (no external files beside the `.exe`), verifying flush/sync_all and readback while
/// preserving the previous valid state until the new stream is verified.
#[cfg(target_os = "windows")]
fn write_state_stream_safely(target_exe: &Path, json_bytes: &[u8]) -> Result<(), String> {
    serde_json::from_slice::<EmbeddedState>(json_bytes)
        .map_err(|e| format!("Внутренняя ошибка сериализации состояния: {e}"))?;

    let main_stream = stream_path_for(target_exe, STREAM_SUFFIX);
    let tmp_stream = stream_path_for(target_exe, STREAM_TMP_SUFFIX);
    let prev_stream = stream_path_for(target_exe, STREAM_PREV_SUFFIX);

    // Step A: Stage payload in `:trix_state_tmp` with flush + sync_all
    write_stream_raw(&tmp_stream, json_bytes)?;

    // Step B: Verify staged readback matches byte-for-byte and parses cleanly
    let staged = match fs::read(&tmp_stream) {
        Ok(b) => b,
        Err(e) => {
            let _ = fs::remove_file(&tmp_stream);
            return Err(format!("Не удалось перечитать временный поток состояния: {e}"));
        }
    };
    if staged != json_bytes || serde_json::from_slice::<EmbeddedState>(&staged).is_err() {
        let _ = fs::remove_file(&tmp_stream);
        return Err("Контрольное чтение временного потока NTFS не совпало — запись отменена".to_string());
    }

    // Step C: Preserve existing valid `:trix_state` inside `:trix_state_prev` before overwriting
    let prev_backup_bytes = fs::read(&main_stream).ok().filter(|b| !b.is_empty());
    let had_prev_backup = if let Some(ref old_bytes) = prev_backup_bytes {
        if let Err(e) = write_stream_raw(&prev_stream, old_bytes) {
            let _ = fs::remove_file(&tmp_stream);
            return Err(format!(
                "Не удалось сохранить предыдущую копию состояния перед перезаписью: {e}"
            ));
        }
        true
    } else {
        false
    };

    // Step D: Commit new bytes to `:trix_state`, flush + sync_all, and verify readback
    let commit_res = write_stream_raw(&main_stream, json_bytes).and_then(|()| {
        let verify = fs::read(&main_stream)
            .map_err(|e| format!("Не удалось подтвердить чтение записанного потока: {e}"))?;
        if verify != json_bytes {
            return Err("Контрольное чтение основного потока NTFS не совпало".to_string());
        }
        Ok(())
    });

    if let Err(commit_err) = commit_res {
        if had_prev_backup {
            if let Some(ref old_bytes) = prev_backup_bytes {
                let _ = write_stream_raw(&main_stream, old_bytes);
            }
        }
        let _ = fs::remove_file(&tmp_stream);
        return Err(commit_err);
    }

    // Step E: Remove staging and backup streams now that `:trix_state` is confirmed
    let _ = fs::remove_file(&tmp_stream);
    if had_prev_backup {
        let _ = fs::remove_file(&prev_stream);
    }
    Ok(())
}

fn try_write_stream(state: &EmbeddedState) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let exe = std::env::current_exe()
            .map_err(|e| format!("Не удалось определить путь к исполняемому файлу: {e}"))?;
        let json = serde_json::to_vec(state)
            .map_err(|e| format!("Не удалось сериализовать состояние: {e}"))?;
        write_state_stream_safely(&exe, &json)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = state;
        Err("Streams unsupported on this OS".to_string())
    }
}

fn persist(store: &mut StateStore) -> Result<PersistStatus, String> {
    #[cfg(target_os = "windows")]
    {
        if current_exe_supports_ntfs_streams() {
            return match try_write_stream(&store.state) {
                Ok(()) => {
                    store.backend = StorageBackend::EmbeddedExeStream;
                    store.last_persist_error = None;
                    Ok(PersistStatus::SavedToNtfsStream)
                }
                Err(e) => {
                    store.last_persist_error = Some(e.clone());
                    store.backend = StorageBackend::MemoryOnly;
                    Err(format!(
                        "Не удалось сохранить данные во встроенный поток NTFS (изменения действуют только в памяти до закрытия): {e}"
                    ))
                }
            };
        }
    }
    store.backend = StorageBackend::MemoryOnly;
    store.last_persist_error = None;
    Ok(PersistStatus::MemoryOnlyNonNtfs)
}

fn ensure_loaded(store: &mut StateStore) {
    if store.loaded {
        return;
    }
    store.loaded = true;
    store.backend = if current_exe_supports_ntfs_streams() {
        StorageBackend::EmbeddedExeStream
    } else {
        StorageBackend::MemoryOnly
    };

    let mut had_stream = false;
    #[cfg(target_os = "windows")]
    if current_exe_supports_ntfs_streams() {
        if let Ok(exe) = std::env::current_exe() {
            for suffix in [STREAM_SUFFIX, STREAM_PREV_SUFFIX] {
                let stream_path = stream_path_for(&exe, suffix);
                if let Ok(raw) = fs::read_to_string(&stream_path) {
                    if let Ok(mut parsed) = serde_json::from_str::<EmbeddedState>(&raw) {
                        sanitize_config(&mut parsed.config);
                        store.state = parsed;
                        had_stream = true;
                        break;
                    }
                }
            }
        }
    }

    // One-time migration & complete cleanup of legacy footprints (<= v0.13.0)
    #[cfg(target_os = "windows")]
    {
        use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};
        use winreg::RegKey;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let legacy_cfg_path = legacy_config_path();
        let has_legacy_cfg = legacy_cfg_path.as_ref().is_some_and(|p| p.exists());
        let has_legacy_reg = hkcu.open_subkey_with_flags(LEGACY_REG_ROOT, KEY_READ).is_ok();

        if has_legacy_cfg || has_legacy_reg {
            if !had_stream {
                if let Some(ref p) = legacy_cfg_path {
                    if let Ok(raw) = fs::read_to_string(p) {
                        if let Ok(mut cfg) = serde_json::from_str::<AppConfig>(&raw) {
                            sanitize_config(&mut cfg);
                            store.state.config = cfg;
                        }
                    }
                }
                if let Ok(bk) = hkcu.open_subkey_with_flags(LEGACY_BACKUP_SUBKEY, KEY_READ) {
                    if let Ok(raw) = bk.get_value::<String, _>(LEGACY_BACKUP_DATA_VALUE) {
                        if let Ok(parsed) = serde_json::from_str::<RegistryBackup>(&raw) {
                            store.state.last_registry_backup = Some(parsed);
                        }
                    }
                }
                if let Ok(dk) = hkcu.open_subkey_with_flags(LEGACY_DEFERRED_SUBKEY, KEY_READ) {
                    if let Ok(raw) = dk.get_value::<String, _>(LEGACY_DEFERRED_VALUE) {
                        if let Ok(parsed) = serde_json::from_str::<Vec<DeferredLeftover>>(&raw) {
                            store.state.deferred_leftovers = parsed;
                        }
                    }
                }
            }

            let _ = persist(store);

            if let Some(ref p) = legacy_cfg_path {
                if p.exists() {
                    let _ = fs::remove_file(p);
                }
            }
            if has_legacy_reg {
                let _ = hkcu.delete_subkey_all(LEGACY_REG_ROOT);
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    let _ = had_stream;
}

pub fn storage_backend() -> StorageBackend {
    let mut store = global_store().lock().unwrap_or_else(|e| e.into_inner());
    ensure_loaded(&mut store);
    store.backend
}

pub fn last_persist_error() -> Option<String> {
    let mut store = global_store().lock().unwrap_or_else(|e| e.into_inner());
    ensure_loaded(&mut store);
    store.last_persist_error.clone()
}

pub fn load_config() -> AppConfig {
    let mut store = global_store().lock().unwrap_or_else(|e| e.into_inner());
    ensure_loaded(&mut store);
    store.state.config.clone()
}

pub fn save_config(cfg: &AppConfig) -> Result<PersistStatus, String> {
    let mut store = global_store().lock().unwrap_or_else(|e| e.into_inner());
    ensure_loaded(&mut store);
    let mut cloned = cfg.clone();
    sanitize_config(&mut cloned);
    store.state.config = cloned;
    persist(&mut store)
}

pub fn load_registry_backup() -> Option<RegistryBackup> {
    let mut store = global_store().lock().unwrap_or_else(|e| e.into_inner());
    ensure_loaded(&mut store);
    store.state.last_registry_backup.clone()
}

pub fn save_registry_backup(backup: Option<RegistryBackup>) -> Result<PersistStatus, String> {
    let mut store = global_store().lock().unwrap_or_else(|e| e.into_inner());
    ensure_loaded(&mut store);
    store.state.last_registry_backup = backup;
    persist(&mut store)
}

pub fn load_deferred_leftovers() -> Vec<DeferredLeftover> {
    let mut store = global_store().lock().unwrap_or_else(|e| e.into_inner());
    ensure_loaded(&mut store);
    store.state.deferred_leftovers.clone()
}

pub fn save_deferred_leftovers(items: Vec<DeferredLeftover>) -> Result<PersistStatus, String> {
    let mut store = global_store().lock().unwrap_or_else(|e| e.into_inner());
    ensure_loaded(&mut store);
    store.state.deferred_leftovers = items;
    persist(&mut store)
}

/// Copies the current embedded state (settings, registry backup, deferred leftovers, DPAPI secrets)
/// into `<target_exe>:trix_state` so self-updates preserve all user state without external files.
pub fn copy_embedded_state_to_exe(target_exe: &Path) -> Result<(), String> {
    let mut store = global_store().lock().unwrap_or_else(|e| e.into_inner());
    ensure_loaded(&mut store);
    if !current_exe_supports_ntfs_streams() && store.backend == StorageBackend::MemoryOnly {
        return Ok(());
    }
    #[cfg(target_os = "windows")]
    {
        if !path_supports_ntfs_streams(target_exe) {
            return Err("Целевой том не поддерживает потоки NTFS для переноса состояния".to_string());
        }
        let json = serde_json::to_vec(&store.state)
            .map_err(|e| format!("Не удалось сериализовать состояние: {e}"))?;
        write_state_stream_safely(target_exe, &json)?;
        // Also carry over optional compressed Cleanup Databases stream if present
        if let Ok(cur_exe) = std::env::current_exe() {
            let src_db = stream_path_for(&cur_exe, CLEANUP_DBS_SUFFIX);
            if let Ok(zst_bytes) = fs::read(&src_db) {
                if !zst_bytes.is_empty() {
                    write_cleanup_dbs_stream_safely(target_exe, &zst_bytes)?;
                }
            }
        }
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = target_exe;
        Err("Streams unsupported on this OS".to_string())
    }
}

fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn b64_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.trim().as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 != 0 {
        return Err("Некорректная длина base64-данных".to_string());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.chunks_exact(4) {
        let v0 = b64_val(chunk[0]).ok_or_else(|| "Повреждённые base64-данные".to_string())?;
        let v1 = b64_val(chunk[1]).ok_or_else(|| "Повреждённые base64-данные".to_string())?;
        let p2 = chunk[2] == b'=';
        let p3 = chunk[3] == b'=';
        if p2 && !p3 {
            return Err("Некорректный padding в base64-данных".to_string());
        }
        let v2 = if p2 {
            0
        } else {
            b64_val(chunk[2]).ok_or_else(|| "Повреждённые base64-данные".to_string())?
        };
        let v3 = if p3 {
            0
        } else {
            b64_val(chunk[3]).ok_or_else(|| "Повреждённые base64-данные".to_string())?
        };
        let n = ((v0 as u32) << 18) | ((v1 as u32) << 12) | ((v2 as u32) << 6) | (v3 as u32);
        out.push(((n >> 16) & 0xFF) as u8);
        if !p2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if !p3 {
            out.push((n & 0xFF) as u8);
        }
    }
    Ok(out)
}

#[cfg(target_os = "windows")]
fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, String> {
    use core::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn GetLastError() -> u32;
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    let in_len = u32::try_from(plaintext.len())
        .map_err(|_| "Секретные данные слишком велики для DPAPI".to_string())?;
    let in_blob = DataBlob {
        cb_data: in_len,
        pb_data: plaintext.as_ptr() as *mut u8,
    };
    let entropy_blob = DataBlob {
        cb_data: DPAPI_ENTROPY.len() as u32,
        pb_data: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut out_blob = DataBlob {
        cb_data: 0,
        pb_data: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            ptr::null(),
            &entropy_blob,
            ptr::null_mut(),
            ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pb_data.is_null() {
        let code = unsafe { GetLastError() };
        return Err(format!("Ошибка шифрования Windows DPAPI (код {code})"));
    }
    let encrypted =
        unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) }.to_vec();
    unsafe {
        LocalFree(out_blob.pb_data.cast::<c_void>());
    }
    Ok(encrypted)
}

#[cfg(target_os = "windows")]
fn dpapi_unprotect(ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    use core::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn GetLastError() -> u32;
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    let in_len = u32::try_from(ciphertext.len())
        .map_err(|_| "Зашифрованный блок повреждён".to_string())?;
    let in_blob = DataBlob {
        cb_data: in_len,
        pb_data: ciphertext.as_ptr() as *mut u8,
    };
    let entropy_blob = DataBlob {
        cb_data: DPAPI_ENTROPY.len() as u32,
        pb_data: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut out_blob = DataBlob {
        cb_data: 0,
        pb_data: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            ptr::null_mut(),
            &entropy_blob,
            ptr::null_mut(),
            ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pb_data.is_null() {
        let code = unsafe { GetLastError() };
        return Err(format!("Ошибка расшифровки Windows DPAPI (код {code})"));
    }
    let plain =
        unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) }.to_vec();
    unsafe {
        LocalFree(out_blob.pb_data.cast::<c_void>());
    }
    Ok(plain)
}

#[cfg(not(target_os = "windows"))]
fn dpapi_protect(_plaintext: &[u8]) -> Result<Vec<u8>, String> {
    Err("DPAPI доступен только в Windows".to_string())
}

#[cfg(not(target_os = "windows"))]
fn dpapi_unprotect(_ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    Err("DPAPI доступен только в Windows".to_string())
}

/// Encrypts a secret (e.g. an AI API key) with Windows DPAPI and stores only the ciphertext
/// inside the embedded NTFS ADS state. Never writes plaintext to disk or external files.
#[allow(dead_code)]
pub fn save_secret(name: &str, plaintext: &str) -> Result<SecretSaveOutcome, String> {
    let key = name.trim();
    if key.is_empty() {
        return Err("Пустое имя секрета".to_string());
    }
    let encrypted = dpapi_protect(plaintext.as_bytes())?;
    let encoded = b64_encode(&encrypted);

    let mut store = global_store().lock().unwrap_or_else(|e| e.into_inner());
    ensure_loaded(&mut store);
    store.state.encrypted_secrets.insert(key.to_string(), encoded);

    match persist(&mut store) {
        Ok(PersistStatus::SavedToNtfsStream) => Ok(SecretSaveOutcome::SavedEncryptedToExe),
        Ok(PersistStatus::MemoryOnlyNonNtfs) => Ok(SecretSaveOutcome::SessionMemoryOnly(
            "Том не поддерживает потоки NTFS — ключ сохранён зашифрованным только в памяти до закрытия программы."
                .to_string(),
        )),
        Err(err) => Ok(SecretSaveOutcome::SessionMemoryOnly(format!(
            "Не удалось безопасно сохранить ключ внутри .exe — он будет действовать только до закрытия программы: {err}"
        ))),
    }
}

/// Loads and decrypts a previously saved DPAPI secret from the embedded state.
#[allow(dead_code)]
pub fn load_secret(name: &str) -> Result<Option<String>, String> {
    let mut store = global_store().lock().unwrap_or_else(|e| e.into_inner());
    ensure_loaded(&mut store);
    let Some(encoded) = store.state.encrypted_secrets.get(name.trim()).cloned() else {
        return Ok(None);
    };
    let raw = b64_decode(&encoded)?;
    let plain = dpapi_unprotect(&raw)?;
    let text = String::from_utf8(plain)
        .map_err(|_| "Расшифрованные данные секрета повреждены".to_string())?;
    Ok(Some(text))
}

#[allow(dead_code)]
pub fn delete_secret(name: &str) -> Result<PersistStatus, String> {
    let mut store = global_store().lock().unwrap_or_else(|e| e.into_inner());
    ensure_loaded(&mut store);
    store.state.encrypted_secrets.remove(name.trim());
    persist(&mut store)
}

/// Persists a verified, zstd-compressed file-KB overlay inside the embedded NTFS ADS state
/// (or RAM-only on non-NTFS volumes). Never creates external files beside the executable.
pub fn save_kb_overlay(compressed_zst: &[u8], sha256_hex: &str) -> Result<PersistStatus, String> {
    let mut store = global_store().lock().unwrap_or_else(|e| e.into_inner());
    ensure_loaded(&mut store);
    store.state.kb_overlay_zst_b64 = Some(b64_encode(compressed_zst));
    store.state.kb_overlay_sha256 = Some(sha256_hex.trim().to_ascii_lowercase());
    persist(&mut store)
}

/// Loads the optional verified KB overlay bytes and SHA-256 digest from embedded state.
pub fn load_kb_overlay() -> Option<(Vec<u8>, String)> {
    let mut store = global_store().lock().unwrap_or_else(|e| e.into_inner());
    ensure_loaded(&mut store);
    let b64 = store.state.kb_overlay_zst_b64.as_deref()?;
    let sha = store.state.kb_overlay_sha256.as_deref()?.trim().to_ascii_lowercase();
    if sha.len() != 64 {
        return None;
    }
    let bytes = b64_decode(b64).ok()?;
    Some((bytes, sha))
}

/// Removes any installed KB overlay from embedded state, reverting to the built-in offline KB.
pub fn clear_kb_overlay() -> Result<PersistStatus, String> {
    let mut store = global_store().lock().unwrap_or_else(|e| e.into_inner());
    ensure_loaded(&mut store);
    store.state.kb_overlay_zst_b64 = None;
    store.state.kb_overlay_sha256 = None;
    persist(&mut store)
}

// ---------------------------------------------------------------------------
// Portable zstd-compressed Cleanup Databases Store (NTFS ADS `:trix_cleanup_dbs`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CleanupDbKind {
    Winapp2,
    Winapp2Extreme,
    Winsys2,
    CustomIni,
}

impl CleanupDbKind {
    pub const ALL: [CleanupDbKind; 4] = [
        CleanupDbKind::Winapp2,
        CleanupDbKind::Winapp2Extreme,
        CleanupDbKind::Winsys2,
        CleanupDbKind::CustomIni,
    ];
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoredCleanupDb {
    pub enabled: bool,
    pub raw_ini: String,
    pub entry_count: usize,
    pub raw_bytes: usize,
    pub updated_at: String,
    pub source_label: String,
    pub sha256: String,
}

const BUNDLED_WINAPP2_ZST: &[u8] = include_bytes!("../assets/winapp2.ini.zst");

static BUNDLED_WINAPP2_PACK: OnceLock<StoredCleanupDb> = OnceLock::new();

pub fn bundled_winapp2_pack() -> &'static StoredCleanupDb {
    BUNDLED_WINAPP2_PACK.get_or_init(|| {
        let raw = zstd_native::decompress(BUNDLED_WINAPP2_ZST)
            .expect("bundled assets/winapp2.ini.zst must decompress cleanly");
        let raw_ini = String::from_utf8_lossy(&raw).into_owned();
        let entry_count = crate::tweaks::winapp2_db::parse_full_winapp2_ini(&raw_ini).len();
        let updated_at = crate::tweaks::winapp2_db::parse_winapp2_header_date(&raw_ini)
            .unwrap_or_else(|| "2026-11-21".to_string());
        let sha256 = blake3::hash(raw_ini.as_bytes()).to_hex().to_string();
        StoredCleanupDb {
            enabled: true,
            raw_bytes: raw_ini.len(),
            entry_count,
            updated_at,
            source_label: "Встроенная база (MoscaDotTo/Winapp2, CC-BY-SA-4.0)".to_string(),
            sha256,
            raw_ini,
        }
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CleanupDatabasesStore {
    #[serde(default)]
    pub winapp2: Option<StoredCleanupDb>,
    #[serde(default)]
    pub winapp2_bundled_disabled: bool,
    #[serde(default)]
    pub winapp2_extreme: Option<StoredCleanupDb>,
    #[serde(default)]
    pub winsys2: Option<StoredCleanupDb>,
    #[serde(default)]
    pub custom_ini: Option<StoredCleanupDb>,
}

impl CleanupDatabasesStore {
    pub fn get(&self, kind: CleanupDbKind) -> Option<&StoredCleanupDb> {
        match kind {
            CleanupDbKind::Winapp2 => self.winapp2.as_ref(),
            CleanupDbKind::Winapp2Extreme => self.winapp2_extreme.as_ref(),
            CleanupDbKind::Winsys2 => self.winsys2.as_ref(),
            CleanupDbKind::CustomIni => self.custom_ini.as_ref(),
        }
    }

    pub fn get_mut(&mut self, kind: CleanupDbKind) -> &mut Option<StoredCleanupDb> {
        match kind {
            CleanupDbKind::Winapp2 => &mut self.winapp2,
            CleanupDbKind::Winapp2Extreme => &mut self.winapp2_extreme,
            CleanupDbKind::Winsys2 => &mut self.winsys2,
            CleanupDbKind::CustomIni => &mut self.custom_ini,
        }
    }

    /// Resolves the effective pack for `kind`, falling back to the embedded `winapp2.ini.zst`
    /// when the user has not downloaded a newer Winapp2 override yet.
    pub fn resolve_pack(&self, kind: CleanupDbKind) -> Option<StoredCleanupDb> {
        match kind {
            CleanupDbKind::Winapp2 => {
                if let Some(ref custom) = self.winapp2 {
                    Some(custom.clone())
                } else {
                    let mut pack = bundled_winapp2_pack().clone();
                    pack.enabled = !self.winapp2_bundled_disabled;
                    Some(pack)
                }
            }
            other => self.get(other).cloned(),
        }
    }

    pub fn has_any_enabled(&self) -> bool {
        CleanupDbKind::ALL
            .iter()
            .any(|&k| self.resolve_pack(k).is_some_and(|db| db.enabled && !db.raw_ini.is_empty()))
    }

    /// Returns `true` when only the default pre-bundled Winapp2 (enabled) is active
    /// with zero overrides or downloaded packs, so no `:trix_cleanup_dbs` ADS stream is needed.
    pub fn is_default(&self) -> bool {
        self.winapp2.is_none()
            && !self.winapp2_bundled_disabled
            && self.winapp2_extreme.is_none()
            && self.winsys2.is_none()
            && self.custom_ini.is_none()
    }
}

#[derive(Debug, Clone)]
pub struct CleanupDbSummary {
    pub kind: CleanupDbKind,
    pub installed: bool,
    pub is_bundled: bool,
    pub enabled: bool,
    pub entry_count: usize,
    pub raw_bytes: usize,
    pub updated_at: String,
    pub source_label: String,
}

struct CleanupDbCache {
    store: CleanupDatabasesStore,
    compressed_bytes: usize,
    loaded: bool,
}

static CLEANUP_DB_CACHE: OnceLock<Mutex<CleanupDbCache>> = OnceLock::new();

fn cleanup_db_cache() -> &'static Mutex<CleanupDbCache> {
    CLEANUP_DB_CACHE.get_or_init(|| {
        Mutex::new(CleanupDbCache {
            store: CleanupDatabasesStore::default(),
            compressed_bytes: 0,
            loaded: false,
        })
    })
}

#[cfg(target_os = "windows")]
fn write_cleanup_dbs_stream_safely(target_exe: &Path, zst_bytes: &[u8]) -> Result<(), String> {
    let main_stream = stream_path_for(target_exe, CLEANUP_DBS_SUFFIX);
    let tmp_stream = stream_path_for(target_exe, CLEANUP_DBS_TMP_SUFFIX);
    let prev_stream = stream_path_for(target_exe, CLEANUP_DBS_PREV_SUFFIX);

    write_stream_raw(&tmp_stream, zst_bytes)?;
    let staged = fs::read(&tmp_stream).map_err(|e| {
        let _ = fs::remove_file(&tmp_stream);
        format!("Не удалось перечитать временный поток баз очистки: {e}")
    })?;
    if staged != zst_bytes {
        let _ = fs::remove_file(&tmp_stream);
        return Err("Контрольное чтение потока баз очистки не совпало".to_string());
    }

    let prev_bytes = fs::read(&main_stream).ok().filter(|b| !b.is_empty());
    let had_prev = if let Some(ref old) = prev_bytes {
        if let Err(e) = write_stream_raw(&prev_stream, old) {
            let _ = fs::remove_file(&tmp_stream);
            return Err(format!("Не удалось сохранить прежнюю копию баз очистки: {e}"));
        }
        true
    } else {
        false
    };

    let commit_res = write_stream_raw(&main_stream, zst_bytes).and_then(|()| {
        let verify = fs::read(&main_stream)
            .map_err(|e| format!("Не удалось подтвердить поток баз очистки: {e}"))?;
        if verify != zst_bytes {
            return Err("Контрольное чтение основного потока баз очистки не совпало".to_string());
        }
        Ok(())
    });

    if let Err(err) = commit_res {
        if had_prev {
            if let Some(ref old) = prev_bytes {
                let _ = write_stream_raw(&main_stream, old);
            }
        }
        let _ = fs::remove_file(&tmp_stream);
        return Err(err);
    }

    let _ = fs::remove_file(&tmp_stream);
    if had_prev {
        let _ = fs::remove_file(&prev_stream);
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn remove_cleanup_dbs_streams(target_exe: &Path) {
    for suffix in [
        CLEANUP_DBS_SUFFIX,
        CLEANUP_DBS_TMP_SUFFIX,
        CLEANUP_DBS_PREV_SUFFIX,
    ] {
        let _ = fs::remove_file(stream_path_for(target_exe, suffix));
    }
}

fn ensure_cleanup_dbs_loaded(cache: &mut CleanupDbCache) {
    if cache.loaded {
        return;
    }
    cache.loaded = true;
    #[cfg(target_os = "windows")]
    if current_exe_supports_ntfs_streams() {
        if let Ok(exe) = std::env::current_exe() {
            for suffix in [CLEANUP_DBS_SUFFIX, CLEANUP_DBS_PREV_SUFFIX] {
                let stream_path = stream_path_for(&exe, suffix);
                if let Ok(zst) = fs::read(&stream_path) {
                    if !zst.is_empty() {
                        if let Ok(raw) = zstd_native::decompress(&zst) {
                            if let Ok(mut parsed) =
                                serde_json::from_slice::<CleanupDatabasesStore>(&raw)
                            {
                                let bundled_sha = &bundled_winapp2_pack().sha256;
                                let mut normalized = false;
                                if let Some(ref db) = parsed.winapp2 {
                                    if &db.sha256 == bundled_sha {
                                        parsed.winapp2_bundled_disabled = !db.enabled;
                                        parsed.winapp2 = None;
                                        normalized = true;
                                    }
                                }
                                if normalized && parsed.is_default() {
                                    remove_cleanup_dbs_streams(&exe);
                                    cache.compressed_bytes = 0;
                                } else {
                                    cache.compressed_bytes = zst.len();
                                }
                                cache.store = parsed;
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
}

fn persist_cleanup_dbs(cache: &mut CleanupDbCache) -> Result<PersistStatus, String> {
    if cache.store.is_default() {
        cache.compressed_bytes = 0;
        #[cfg(target_os = "windows")]
        {
            if current_exe_supports_ntfs_streams() {
                if let Ok(exe) = std::env::current_exe() {
                    remove_cleanup_dbs_streams(&exe);
                }
                return Ok(PersistStatus::SavedToNtfsStream);
            }
        }
        return Ok(PersistStatus::MemoryOnlyNonNtfs);
    }

    let raw = serde_json::to_vec(&cache.store)
        .map_err(|e| format!("Не удалось сериализовать базы очистки: {e}"))?;
    let zst = zstd_native::compress(&raw, 6)
        .map_err(|e| format!("Не удалось сжать базы очистки (zstd): {e}"))?;
    cache.compressed_bytes = zst.len();

    #[cfg(target_os = "windows")]
    {
        if current_exe_supports_ntfs_streams() {
            let exe = std::env::current_exe()
                .map_err(|e| format!("Не удалось определить путь к .exe: {e}"))?;
            write_cleanup_dbs_stream_safely(&exe, &zst)?;
            return Ok(PersistStatus::SavedToNtfsStream);
        }
    }
    Ok(PersistStatus::MemoryOnlyNonNtfs)
}

pub fn load_cleanup_dbs() -> CleanupDatabasesStore {
    let mut cache = cleanup_db_cache().lock().unwrap_or_else(|e| e.into_inner());
    ensure_cleanup_dbs_loaded(&mut cache);
    cache.store.clone()
}

pub fn cleanup_dbs_compressed_bytes() -> usize {
    let mut cache = cleanup_db_cache().lock().unwrap_or_else(|e| e.into_inner());
    ensure_cleanup_dbs_loaded(&mut cache);
    cache.compressed_bytes
}

pub fn cleanup_db_summaries() -> Vec<CleanupDbSummary> {
    let mut cache = cleanup_db_cache().lock().unwrap_or_else(|e| e.into_inner());
    ensure_cleanup_dbs_loaded(&mut cache);
    CleanupDbKind::ALL
        .iter()
        .map(|&kind| match cache.store.get(kind) {
            Some(db) => CleanupDbSummary {
                kind,
                installed: true,
                is_bundled: false,
                enabled: db.enabled,
                entry_count: db.entry_count,
                raw_bytes: db.raw_bytes,
                updated_at: db.updated_at.clone(),
                source_label: db.source_label.clone(),
            },
            None if kind == CleanupDbKind::Winapp2 => {
                let b = bundled_winapp2_pack();
                CleanupDbSummary {
                    kind,
                    installed: true,
                    is_bundled: true,
                    enabled: !cache.store.winapp2_bundled_disabled,
                    entry_count: b.entry_count,
                    raw_bytes: b.raw_bytes,
                    updated_at: b.updated_at.clone(),
                    source_label: b.source_label.clone(),
                }
            }
            None => CleanupDbSummary {
                kind,
                installed: false,
                is_bundled: false,
                enabled: false,
                entry_count: 0,
                raw_bytes: 0,
                updated_at: String::new(),
                source_label: String::new(),
            },
        })
        .collect()
}

pub fn save_cleanup_db_pack(
    kind: CleanupDbKind,
    pack: Option<StoredCleanupDb>,
) -> Result<PersistStatus, String> {
    let mut cache = cleanup_db_cache().lock().unwrap_or_else(|e| e.into_inner());
    ensure_cleanup_dbs_loaded(&mut cache);
    if kind == CleanupDbKind::Winapp2 {
        let bundled_sha = &bundled_winapp2_pack().sha256;
        match pack {
            Some(p) if &p.sha256 == bundled_sha => {
                cache.store.winapp2_bundled_disabled = !p.enabled;
                cache.store.winapp2 = None;
            }
            Some(p) => {
                cache.store.winapp2_bundled_disabled = !p.enabled;
                cache.store.winapp2 = Some(p);
            }
            None => {
                cache.store.winapp2_bundled_disabled = false;
                cache.store.winapp2 = None;
            }
        }
        return persist_cleanup_dbs(&mut cache);
    }
    *cache.store.get_mut(kind) = pack;
    persist_cleanup_dbs(&mut cache)
}

pub fn set_cleanup_db_enabled(kind: CleanupDbKind, enabled: bool) -> Result<PersistStatus, String> {
    let mut cache = cleanup_db_cache().lock().unwrap_or_else(|e| e.into_inner());
    ensure_cleanup_dbs_loaded(&mut cache);
    if kind == CleanupDbKind::Winapp2 {
        cache.store.winapp2_bundled_disabled = !enabled;
        if let Some(db) = cache.store.winapp2.as_mut() {
            db.enabled = enabled;
        }
        return persist_cleanup_dbs(&mut cache);
    }
    if let Some(db) = cache.store.get_mut(kind).as_mut() {
        db.enabled = enabled;
        persist_cleanup_dbs(&mut cache)
    } else {
        Ok(PersistStatus::SavedToNtfsStream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Language;
    use crate::theme::ThemeId;
    use crate::tweaks::registry_cleanup::{BackupEntry, SavedRegValue};
    use crate::uninstaller::leftovers::DeferredRegRef;

    #[test]
    fn embedded_state_json_roundtrip() {
        let orig = EmbeddedState {
            config: AppConfig {
                theme: ThemeId::Emerald,
                accent: None,
                language: Language::En,
                ui_scale: 1.15,
                reduced_motion: true,
                auto_update_on_startup: false,
                disk_settings: Default::default(),
            },
            last_registry_backup: Some(RegistryBackup {
                timestamp: "26.12.2026 18:45".to_string(),
                entry_count: 1,
                operation_id: "unit-test".to_string(),
                operation_label: "Test cleanup".to_string(),
                entries: vec![BackupEntry::Value {
                    hive: "HKCU".to_string(),
                    key_path: r"Software\Demo".to_string(),
                    wow32: false,
                    value: SavedRegValue {
                        name: "Test".to_string(),
                        vtype: 1,
                        bytes: vec![65, 0, 0, 0],
                    },
                }],
            }),
            deferred_leftovers: vec![DeferredLeftover {
                id: "LEFTOVER|DEF|Demo".to_string(),
                original_app_id: "Demo".to_string(),
                name: "Demo".to_string(),
                version: "1.0".to_string(),
                publisher: "Acme".to_string(),
                install_location: None,
                regedit_path: r"HKEY_CURRENT_USER\Software\Demo".to_string(),
                registry_hive: "HKCU".to_string(),
                registry_subkey: "Demo".to_string(),
                wow32: false,
                tracked_fs_paths: vec![r"C:\Demo".to_string()],
                tracked_reg_targets: vec![DeferredRegRef {
                    hive: "HKCU".to_string(),
                    subkey: r"Software\Demo".to_string(),
                    wow32: false,
                    value_name: None,
                }],
            }],
            encrypted_secrets: HashMap::from([("demo_api".to_string(), "QUJD".to_string())]),
            kb_overlay_zst_b64: Some("KLUv".to_string()),
            kb_overlay_sha256: Some(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            ),
        };

        let json = serde_json::to_string(&orig).expect("serialize");
        let parsed: EmbeddedState = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.config, orig.config);
        assert_eq!(
            parsed.last_registry_backup.as_ref().map(|b| b.entry_count),
            Some(1)
        );
        assert_eq!(parsed.deferred_leftovers, orig.deferred_leftovers);
        assert_eq!(parsed.encrypted_secrets, orig.encrypted_secrets);
        assert_eq!(parsed.kb_overlay_zst_b64, orig.kb_overlay_zst_b64);
        assert_eq!(parsed.kb_overlay_sha256, orig.kb_overlay_sha256);
    }

    #[test]
    fn base64_roundtrip_and_invalid_input() {
        for sample in [&b""[..], b"a", b"ab", b"abc", b"TrixWinTweaker-DPAPI-test!"] {
            let enc = b64_encode(sample);
            let dec = b64_decode(&enc).expect("decode valid");
            assert_eq!(dec, sample);
        }
        assert!(b64_decode("abc").is_err());
        assert!(b64_decode("A=BC").is_err());
        assert!(b64_decode("****").is_err());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn dpapi_encrypt_decrypt_and_rejects_corrupted_blob() {
        let secret = "sk-or-v1-test-key-0123456789";
        let enc = dpapi_protect(secret.as_bytes()).expect("dpapi protect");
        assert_ne!(enc, secret.as_bytes());
        let dec = dpapi_unprotect(&enc).expect("dpapi unprotect");
        assert_eq!(dec, secret.as_bytes());

        let mut corrupted = enc.clone();
        corrupted[0] ^= 0xFF;
        assert!(dpapi_unprotect(&corrupted).is_err());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn safe_ads_write_preserves_and_cleans_staging_streams() {
        let tmp_path = std::env::temp_dir().join(format!(
            "trix_ads_test_{}_{}.bin",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        if !path_supports_ntfs_streams(&tmp_path) {
            eprintln!("Temp volume does not support NTFS streams; skipping.");
            return;
        }
        struct TempGuard(PathBuf);
        impl Drop for TempGuard {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        fs::write(&tmp_path, b"dummy").expect("create temp host file");
        let _guard = TempGuard(tmp_path.clone());

        let s1 = serde_json::to_vec(&EmbeddedState::default()).expect("ser1");
        write_state_stream_safely(&tmp_path, &s1).expect("first safe write");

        let mut state2 = EmbeddedState::default();
        state2.encrypted_secrets.insert("k".to_string(), b64_encode(b"v"));
        let s2 = serde_json::to_vec(&state2).expect("ser2");
        write_state_stream_safely(&tmp_path, &s2).expect("second safe write");

        let read_back = fs::read(stream_path_for(&tmp_path, STREAM_SUFFIX)).expect("read main");
        assert_eq!(read_back, s2);
        assert!(
            !stream_path_for(&tmp_path, STREAM_TMP_SUFFIX).exists(),
            "staging stream must be deleted after commit"
        );
        assert!(
            !stream_path_for(&tmp_path, STREAM_PREV_SUFFIX).exists(),
            "previous stream must be deleted after commit"
        );

        // Corrupt payload must fail and keep previous valid state intact!
        assert!(write_state_stream_safely(&tmp_path, b"{not-valid-json").is_err());
        let still_valid =
            fs::read(stream_path_for(&tmp_path, STREAM_SUFFIX)).expect("read preserved");
        assert_eq!(still_valid, s2);
        assert!(
            !tmp_path.with_file_name("config.json").exists(),
            "no config.json may ever be created"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn writes_and_reads_ntfs_stream_on_running_exe() {
        if !current_exe_supports_ntfs_streams() {
            eprintln!("Current test exe volume does not support NTFS streams; skipping live write.");
            return;
        }
        let exe = std::env::current_exe().expect("current_exe");
        let mut os: OsString = exe.into_os_string();
        os.push(":trix_unit_test_stream");
        let test_stream = PathBuf::from(os);

        let payload = r#"{"hello":"trix-zero-trace"}"#;
        fs::write(&test_stream, payload).expect("write ADS on running exe");
        let read_back = fs::read_to_string(&test_stream).expect("read ADS on running exe");
        assert_eq!(read_back, payload);

        let _ = fs::remove_file(&test_stream);
        assert!(!test_stream.exists(), "test ADS stream should be removed");
    }

    #[test]
    fn bundled_winapp2_loads_enabled_and_respects_toggle_and_override() {
        let mut store = CleanupDatabasesStore::default();
        assert!(store.has_any_enabled());
        let bundled = store
            .resolve_pack(CleanupDbKind::Winapp2)
            .expect("bundled winapp2 must be present");
        assert!(bundled.enabled);
        assert!(bundled.entry_count > 3_500);
        assert!(bundled.raw_bytes > 1_000_000);
        assert_eq!(bundled.updated_at.len(), 10);

        store.winapp2_bundled_disabled = true;
        assert!(!store.has_any_enabled());
        assert!(!store.resolve_pack(CleanupDbKind::Winapp2).unwrap().enabled);

        store.winapp2 = Some(StoredCleanupDb {
            enabled: true,
            raw_ini: "[Custom Override]\nFileKey1=%Temp%|*.tmp\n".to_string(),
            entry_count: 1,
            raw_bytes: 42,
            updated_at: "2027-01-01".to_string(),
            source_label: "override".to_string(),
            sha256: "abc".to_string(),
        });
        assert!(store.has_any_enabled());
        let ov = store.resolve_pack(CleanupDbKind::Winapp2).unwrap();
        assert_eq!(ov.entry_count, 1);
        assert_eq!(ov.updated_at, "2027-01-01");
        assert!(!store.is_default());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn cleanup_dbs_ads_roundtrip_and_zero_trace_removal() {
        let tmp_path = std::env::temp_dir().join(format!(
            "trix_db_ads_test_{}_{}.bin",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        if !path_supports_ntfs_streams(&tmp_path) {
            eprintln!("Temp volume does not support NTFS streams; skipping.");
            return;
        }
        struct TempGuard(PathBuf);
        impl Drop for TempGuard {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        fs::write(&tmp_path, b"dummy").expect("create temp host file");
        let _guard = TempGuard(tmp_path.clone());

        let mut store = CleanupDatabasesStore::default();
        assert!(store.is_default());
        store.winsys2 = Some(StoredCleanupDb {
            enabled: true,
            raw_ini: "[Extra]\nVolumeCache=BranchCache\n".to_string(),
            entry_count: 1,
            raw_bytes: 33,
            updated_at: "2027-01-01".to_string(),
            source_label: "test".to_string(),
            sha256: "deadbeef".to_string(),
        });
        assert!(!store.is_default());

        let raw = serde_json::to_vec(&store).expect("serialize");
        let zst = zstd_native::compress(&raw, 6).expect("compress");
        write_cleanup_dbs_stream_safely(&tmp_path, &zst).expect("write ads");

        let read_back = fs::read(stream_path_for(&tmp_path, CLEANUP_DBS_SUFFIX)).expect("read");
        assert_eq!(read_back, zst);
        let dec = zstd_native::decompress(&read_back).expect("decompress");
        let parsed: CleanupDatabasesStore = serde_json::from_slice(&dec).expect("parse");
        assert_eq!(parsed.winsys2.as_ref().map(|d| d.entry_count), Some(1));
        assert!(!stream_path_for(&tmp_path, CLEANUP_DBS_TMP_SUFFIX).exists());
        assert!(!stream_path_for(&tmp_path, CLEANUP_DBS_PREV_SUFFIX).exists());

        remove_cleanup_dbs_streams(&tmp_path);
        assert!(!stream_path_for(&tmp_path, CLEANUP_DBS_SUFFIX).exists());
        assert!(!tmp_path.with_file_name("config.json").exists());
        assert!(!tmp_path.with_file_name("Winapp2.ini").exists());
    }
}
