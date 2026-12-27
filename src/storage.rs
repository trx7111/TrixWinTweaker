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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EmbeddedState {
    #[serde(default)]
    pub config: AppConfig,
    #[serde(default)]
    pub last_registry_backup: Option<RegistryBackup>,
    #[serde(default)]
    pub deferred_leftovers: Vec<DeferredLeftover>,
}

struct StateStore {
    state: EmbeddedState,
    backend: StorageBackend,
    loaded: bool,
}

static STATE: OnceLock<Mutex<StateStore>> = OnceLock::new();

fn global_store() -> &'static Mutex<StateStore> {
    STATE.get_or_init(|| {
        Mutex::new(StateStore {
            state: EmbeddedState::default(),
            backend: StorageBackend::MemoryOnly,
            loaded: false,
        })
    })
}

fn embedded_stream_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let mut os: OsString = exe.into_os_string();
    os.push(STREAM_SUFFIX);
    Some(PathBuf::from(os))
}

#[cfg(target_os = "windows")]
fn legacy_config_path() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|dir| dir.join("config.json")))
}

/// Read-only NTFS Alternate Data Streams capability check using `GetVolumeInformationW`.
#[cfg(target_os = "windows")]
pub fn current_exe_supports_ntfs_streams() -> bool {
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

    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let exe_str = exe.to_string_lossy();
    let bytes = exe_str.as_bytes();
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
pub fn current_exe_supports_ntfs_streams() -> bool {
    false
}

fn sanitize_config(cfg: &mut AppConfig) {
    if !cfg.ui_scale.is_finite() {
        cfg.ui_scale = 1.0_f32;
    }
    cfg.ui_scale = cfg.ui_scale.clamp(UI_SCALE_MIN, UI_SCALE_MAX);
}

fn try_write_stream(state: &EmbeddedState) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let Some(stream_path) = embedded_stream_path() else {
            return Err("Не удалось определить путь к исполняемому файлу".to_string());
        };
        let json = serde_json::to_string(state)
            .map_err(|e| format!("Не удалось сериализовать состояние: {e}"))?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&stream_path)
            .map_err(|e| format!("Поток NTFS недоступен: {e}"))?;
        file.write_all(json.as_bytes())
            .map_err(|e| format!("Не удалось записать поток NTFS: {e}"))?;
        let _ = file.flush();
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = state;
        Err("Streams unsupported on this OS".to_string())
    }
}

fn persist(store: &mut StateStore) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        if current_exe_supports_ntfs_streams() && try_write_stream(&store.state).is_ok() {
            store.backend = StorageBackend::EmbeddedExeStream;
            return Ok(());
        }
    }
    let _ = &embedded_stream_path;
    store.backend = StorageBackend::MemoryOnly;
    Ok(())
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
        if let Some(stream_path) = embedded_stream_path() {
            if let Ok(raw) = fs::read_to_string(&stream_path) {
                if let Ok(mut parsed) = serde_json::from_str::<EmbeddedState>(&raw) {
                    sanitize_config(&mut parsed.config);
                    store.state = parsed;
                    had_stream = true;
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

pub fn load_config() -> AppConfig {
    let mut store = global_store().lock().unwrap_or_else(|e| e.into_inner());
    ensure_loaded(&mut store);
    store.state.config.clone()
}

pub fn save_config(cfg: &AppConfig) -> Result<(), String> {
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

pub fn save_registry_backup(backup: Option<RegistryBackup>) -> Result<(), String> {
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

pub fn save_deferred_leftovers(items: Vec<DeferredLeftover>) -> Result<(), String> {
    let mut store = global_store().lock().unwrap_or_else(|e| e.into_inner());
    ensure_loaded(&mut store);
    store.state.deferred_leftovers = items;
    persist(&mut store)
}

/// Copies the current embedded state (settings, registry backup, deferred leftovers)
/// into `<target_exe>:trix_state` so self-updates preserve all user state without external files.
pub fn copy_embedded_state_to_exe(target_exe: &Path) -> Result<(), String> {
    let mut store = global_store().lock().unwrap_or_else(|e| e.into_inner());
    ensure_loaded(&mut store);
    if !current_exe_supports_ntfs_streams() {
        return Ok(());
    }
    let json = serde_json::to_vec(&store.state)
        .map_err(|e| format!("Не удалось сериализовать состояние: {e}"))?;
    let mut os: OsString = target_exe.as_os_str().to_os_string();
    os.push(STREAM_SUFFIX);
    let stream_path = PathBuf::from(os);
    let mut file = fs::File::create(&stream_path)
        .map_err(|e| format!("Не удалось записать поток состояния в обновление: {e}"))?;
    file.write_all(&json)
        .map_err(|e| format!("Ошибка записи потока состояния: {e}"))?;
    let _ = file.sync_all();
    Ok(())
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
        };

        let json = serde_json::to_string(&orig).expect("serialize");
        let parsed: EmbeddedState = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.config, orig.config);
        assert_eq!(
            parsed.last_registry_backup.as_ref().map(|b| b.entry_count),
            Some(1)
        );
        assert_eq!(parsed.deferred_leftovers, orig.deferred_leftovers);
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
}
