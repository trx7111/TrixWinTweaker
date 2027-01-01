use std::sync::{OnceLock, RwLock};

use serde::{Deserialize, Serialize};

use crate::disk_analyzer::safety::PathSafety;
use crate::i18n::{tr, Language};
use crate::tweaks::RiskLevel;

/// Version of the serialized KB overlay bundle schema (`KbOverlayBundle`).
pub const KB_SCHEMA_VERSION: u32 = 1;
/// Built-in offline file knowledge base revision.
pub const KB_DATA_VERSION: &str = "2026.05.1";
/// Hard safety caps for user-imported compressed KB overlay bundles.
pub const MAX_KB_COMPRESSED_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_KB_DECOMPRESSED_BYTES: usize = 4 * 1024 * 1024;

/// Independent risk axis #1: is it safe to delete this file or folder?
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DeletionSafety {
    SafeToDelete,
    Caution,
    NotRecommended,
    Blocked,
}

impl DeletionSafety {
    pub fn label(self, lang: Language) -> &'static str {
        match self {
            DeletionSafety::SafeToDelete => tr(lang, "Можно удалить", "Safe to delete"),
            DeletionSafety::Caution => tr(lang, "Требуется осторожность", "Caution required"),
            DeletionSafety::NotRecommended => {
                tr(lang, "Удаление нежелательно", "Not recommended")
            }
            DeletionSafety::Blocked => tr(lang, "Удаление заблокировано", "Deletion blocked"),
        }
    }

    pub fn from_path_safety(safety: &PathSafety) -> Self {
        match safety {
            PathSafety::Safe => DeletionSafety::SafeToDelete,
            PathSafety::Caution { .. } => DeletionSafety::Caution,
            PathSafety::Blocked { .. } => DeletionSafety::Blocked,
        }
    }

    /// Returns the stricter of two deletion-safety classifications.
    pub fn combine(a: Self, b: Self) -> Self {
        a.max(b)
    }

    pub fn to_legacy_risk(self) -> RiskLevel {
        match self {
            DeletionSafety::SafeToDelete => RiskLevel::Safe,
            DeletionSafety::Caution => RiskLevel::Caution,
            DeletionSafety::NotRecommended | DeletionSafety::Blocked => RiskLevel::Danger,
        }
    }

    fn from_legacy_system(risk: RiskLevel) -> Self {
        match risk {
            RiskLevel::Safe => DeletionSafety::SafeToDelete,
            RiskLevel::Caution => DeletionSafety::Caution,
            RiskLevel::Danger => DeletionSafety::Blocked,
        }
    }

    fn from_legacy_soft(risk: RiskLevel) -> Self {
        match risk {
            RiskLevel::Safe => DeletionSafety::SafeToDelete,
            RiskLevel::Caution => DeletionSafety::Caution,
            RiskLevel::Danger => DeletionSafety::NotRecommended,
        }
    }
}

/// Independent risk axis #2: cybersecurity reputation / legitimacy assessment.
/// Never conflates unknown files with malware, nor treats CIRCL hits or signatures alone as proof of safety.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CyberVerdict {
    KnownThreat,
    Suspicious,
    KnownLegitimate,
    NoThreatsFound,
    InsufficientData,
}

impl CyberVerdict {
    pub fn label(self, lang: Language) -> &'static str {
        match self {
            CyberVerdict::KnownThreat => tr(lang, "Известная угроза", "Known threat"),
            CyberVerdict::Suspicious => tr(lang, "Подозрительный файл", "Suspicious file"),
            CyberVerdict::KnownLegitimate => {
                tr(lang, "Известный легитимный файл", "Known legitimate file")
            }
            CyberVerdict::NoThreatsFound => tr(lang, "Угроз не обнаружено", "No threats found"),
            CyberVerdict::InsufficientData => tr(lang, "Недостаточно данных", "Insufficient data"),
        }
    }
}

/// Explains what evidence produced the current file identification (hash + metadata outrank filename alone).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityBasis {
    HashAndMetadata,
    CatalogAndMetadata,
    SignatureAndMetadata,
    PeMetadataOnly,
    KbNameOrPattern,
    ExtensionOnly,
    Unknown,
}

impl IdentityBasis {
    pub fn label(self, lang: Language) -> &'static str {
        match self {
            IdentityBasis::HashAndMetadata => tr(lang, "SHA-256 + метаданные", "SHA-256 + metadata"),
            IdentityBasis::CatalogAndMetadata => {
                tr(lang, "Каталог Windows + PE", "Windows Catalog + PE")
            }
            IdentityBasis::SignatureAndMetadata => {
                tr(lang, "Подпись Authenticode + PE", "Authenticode signature + PE")
            }
            IdentityBasis::PeMetadataOnly => {
                tr(lang, "Метаданные PE (без подписи)", "PE metadata (unsigned)")
            }
            IdentityBasis::KbNameOrPattern => {
                tr(lang, "Офлайн-база (имя/шаблон)", "Offline KB (name/pattern)")
            }
            IdentityBasis::ExtensionOnly => tr(lang, "Только по расширению", "Extension only"),
            IdentityBasis::Unknown => tr(lang, "Недостаточно данных", "Insufficient data"),
        }
    }
}

/// Structured audit record for external KB sources evaluated during Stage 5.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct KbSourceAuditEntry {
    pub name: &'static str,
    pub license: &'static str,
    pub bundled_in_exe: bool,
    pub size_summary: &'static str,
    pub decision_ru: &'static str,
    pub decision_en: &'static str,
}

/// Documented license, size, freshness, and bundling audit of all 6 evaluated KB sources.
#[allow(dead_code)]
pub const KB_SOURCE_AUDIT: &[KbSourceAuditEntry] = &[
    KbSourceAuditEntry {
        name: "Windows Catalog + Authenticode + PE",
        license: "OS API (Microsoft)",
        bundled_in_exe: false,
        size_summary: "0 B",
        decision_ru: "Используется напрямую офлайн: проверка .cat каталогов, подписи WinVerifyTrust и метаданных установленной сборки Windows.",
        decision_en: "Used directly offline: verifies .cat catalogs, WinVerifyTrust signatures, and PE metadata for the live Windows build.",
    },
    KbSourceAuditEntry {
        name: "LOLBAS",
        license: "GPL-3.0",
        bundled_in_exe: false,
        size_summary: "~1–2 MB YAML/JSON",
        decision_ru: "Исходные файлы GPL-3.0 не копируются. Встроены собственные оригинальные описания ~30 утилит двойного назначения + ссылка в браузер.",
        decision_en: "GPL-3.0 source files are not copied. Ships original descriptions for ~30 dual-use Windows tools plus browser link.",
    },
    KbSourceAuditEntry {
        name: "Winbindex",
        license: "GPL-3.0",
        bundled_in_exe: false,
        size_summary: "Multi-GB",
        decision_ru: "Не встраивается (лицензия и размер). Локально заменён Windows Catalog, для истории сборок доступна ссылка winbindex.m417z.com.",
        decision_en: "Not bundled (license & size). Windows Catalog covers the live OS; optional browser link opens winbindex.m417z.com.",
    },
    KbSourceAuditEntry {
        name: "CIRCL Hashlookup",
        license: "CC-BY 4.0",
        bundled_in_exe: false,
        size_summary: "Tens of GB",
        decision_ru: "Дамп не встраивается. Используется только по запросу (SHA-256) с атрибуцией; совпадение само по себе НЕ гарантирует безопасность.",
        decision_en: "Dump not bundled. On-demand SHA-256 lookup only with attribution; a match alone is NOT a guarantee of safety.",
    },
    KbSourceAuditEntry {
        name: "MalwareBazaar",
        license: "Fair Use (non-commercial; CC0 revoked)",
        bundled_in_exe: false,
        size_summary: "Multi-GB (rapidly aging)",
        decision_ru: "Не встраивается. Локальное сканирование выполняет Windows Defender; ссылка bazaar.abuse.ch открывается только по клику пользователя.",
        decision_en: "Not bundled. Local scanning uses Windows Defender; bazaar.abuse.ch opens only when clicked by the user.",
    },
    KbSourceAuditEntry {
        name: "Winapp2",
        license: "CC-BY-SA-4.0",
        bundled_in_exe: false,
        size_summary: "~2 MB INI",
        decision_ru: "Сырой Winapp2.ini не встраивается (ShareAlike). Используются собственные независимые правила очистки и описания.",
        decision_en: "Raw Winapp2.ini is not bundled (ShareAlike). Uses original independent cleanup rules and descriptions.",
    },
];

#[derive(Debug, Clone)]
pub struct FileKnowledge {
    pub category_label: String,
    pub purpose: String,
    pub deletion_advice: String,
    pub deletion_safety: DeletionSafety,
    pub risk: RiskLevel,
    #[allow(dead_code)]
    pub exact_match: bool,
    #[allow(dead_code)]
    pub expect_system_dir: bool,
    pub dual_use_note: Option<String>,
    pub is_windows_binary: bool,
    pub is_lolbas_class: bool,
    pub source_label: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KbHashEntry {
    pub sha256: String,
    pub name: String,
    #[serde(default)]
    pub publisher: Option<String>,
    pub category_ru: String,
    pub category_en: String,
    pub purpose_ru: String,
    pub purpose_en: String,
    pub deletion_advice_ru: String,
    pub deletion_advice_en: String,
    pub deletion_safety: DeletionSafety,
    #[serde(default)]
    pub is_known_threat: bool,
    #[serde(default)]
    pub is_known_legitimate: bool,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KbOverlayFileEntry {
    pub name_lower: String,
    pub category_ru: String,
    pub category_en: String,
    pub purpose_ru: String,
    pub purpose_en: String,
    pub deletion_advice_ru: String,
    pub deletion_advice_en: String,
    pub deletion_safety: DeletionSafety,
    #[serde(default)]
    pub expect_system_dir: bool,
    #[serde(default)]
    pub dual_use_ru: Option<String>,
    #[serde(default)]
    pub dual_use_en: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KbOverlayBundle {
    pub schema_version: u32,
    pub data_version: String,
    pub source_label: String,
    #[serde(default)]
    pub hash_entries: Vec<KbHashEntry>,
    #[serde(default)]
    pub file_entries: Vec<KbOverlayFileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KbOverlayStatus {
    pub data_version: String,
    pub source_label: String,
    pub hash_count: usize,
    pub file_count: usize,
    pub sha256: String,
}

struct LoadedKbOverlay {
    bundle: KbOverlayBundle,
    sha256: String,
}

static KB_OVERLAY: OnceLock<RwLock<Option<LoadedKbOverlay>>> = OnceLock::new();

fn overlay_slot() -> &'static RwLock<Option<LoadedKbOverlay>> {
    KB_OVERLAY.get_or_init(|| RwLock::new(None))
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn constant_time_eq_ascii_lower(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x.to_ascii_lowercase() ^ y.to_ascii_lowercase();
    }
    diff == 0
}

/// Computes lowercase SHA-256 hex digest of an in-memory byte slice using Windows `bcrypt.dll`.
#[cfg(target_os = "windows")]
pub fn sha256_bytes_hex(data: &[u8]) -> Result<String, String> {
    use core::ffi::c_void;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptOpenAlgorithmProvider(
            ph_algorithm: *mut *mut c_void,
            psz_alg_id: *const u16,
            psz_implementation: *const u16,
            dw_flags: u32,
        ) -> i32;
        fn BCryptCloseAlgorithmProvider(h_algorithm: *mut c_void, dw_flags: u32) -> i32;
        fn BCryptGetProperty(
            h_object: *mut c_void,
            psz_property: *const u16,
            pb_output: *mut u8,
            cb_output: u32,
            pcb_result: *mut u32,
            dw_flags: u32,
        ) -> i32;
        fn BCryptCreateHash(
            h_algorithm: *mut c_void,
            ph_hash: *mut *mut c_void,
            pb_hash_object: *mut u8,
            cb_hash_object: u32,
            pb_secret: *const u8,
            cb_secret: u32,
            dw_flags: u32,
        ) -> i32;
        fn BCryptHashData(
            h_hash: *mut c_void,
            pb_input: *const u8,
            cb_input: u32,
            dw_flags: u32,
        ) -> i32;
        fn BCryptFinishHash(
            h_hash: *mut c_void,
            pb_output: *mut u8,
            cb_output: u32,
            dw_flags: u32,
        ) -> i32;
        fn BCryptDestroyHash(h_hash: *mut c_void) -> i32;
    }

    struct AlgGuard(*mut c_void);
    impl Drop for AlgGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    BCryptCloseAlgorithmProvider(self.0, 0);
                }
            }
        }
    }
    struct HashGuard(*mut c_void);
    impl Drop for HashGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    BCryptDestroyHash(self.0);
                }
            }
        }
    }

    let alg_name: Vec<u16> = OsStr::new("SHA256").encode_wide().chain(Some(0)).collect();
    let prop_obj: Vec<u16> = OsStr::new("ObjectLength").encode_wide().chain(Some(0)).collect();
    let mut alg: *mut c_void = core::ptr::null_mut();
    let st = unsafe { BCryptOpenAlgorithmProvider(&mut alg, alg_name.as_ptr(), core::ptr::null(), 0) };
    if st != 0 || alg.is_null() {
        return Err(format!("BCryptOpenAlgorithmProvider failed: 0x{:08X}", st as u32));
    }
    let _alg_guard = AlgGuard(alg);

    let mut obj_len_bytes = [0u8; 4];
    let mut cb_result = 0u32;
    let st = unsafe {
        BCryptGetProperty(
            alg,
            prop_obj.as_ptr(),
            obj_len_bytes.as_mut_ptr(),
            4,
            &mut cb_result,
            0,
        )
    };
    if st != 0 {
        return Err(format!("BCryptGetProperty failed: 0x{:08X}", st as u32));
    }
    let mut hash_obj = vec![0u8; (u32::from_ne_bytes(obj_len_bytes) as usize).max(64)];
    let mut hash: *mut c_void = core::ptr::null_mut();
    let st = unsafe {
        BCryptCreateHash(
            alg,
            &mut hash,
            hash_obj.as_mut_ptr(),
            hash_obj.len() as u32,
            core::ptr::null(),
            0,
            0,
        )
    };
    if st != 0 || hash.is_null() {
        return Err(format!("BCryptCreateHash failed: 0x{:08X}", st as u32));
    }
    let _hash_guard = HashGuard(hash);

    for chunk in data.chunks(64 * 1024) {
        let st = unsafe { BCryptHashData(hash, chunk.as_ptr(), chunk.len() as u32, 0) };
        if st != 0 {
            return Err(format!("BCryptHashData failed: 0x{:08X}", st as u32));
        }
    }
    let mut digest = [0u8; 32];
    let st = unsafe { BCryptFinishHash(hash, digest.as_mut_ptr(), 32, 0) };
    if st != 0 {
        return Err(format!("BCryptFinishHash failed: 0x{:08X}", st as u32));
    }
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

#[cfg(not(target_os = "windows"))]
pub fn sha256_bytes_hex(_data: &[u8]) -> Result<String, String> {
    Err("SHA-256 via bcrypt.dll is Windows-only".to_string())
}

fn validate_kb_bundle(bundle: &KbOverlayBundle) -> Result<(), String> {
    if bundle.schema_version != KB_SCHEMA_VERSION {
        return Err(format!(
            "Несовместимая версия схемы базы знаний: {} (ожидается {KB_SCHEMA_VERSION}).",
            bundle.schema_version
        ));
    }
    if bundle.data_version.trim().is_empty() {
        return Err("В пакете базы знаний отсутствует номер версии data_version.".to_string());
    }
    if bundle.source_label.trim().is_empty() {
        return Err("В пакете базы знаний отсутствует название источника source_label.".to_string());
    }
    for h in &bundle.hash_entries {
        if !is_valid_sha256_hex(&h.sha256) {
            return Err(format!("Некорректный SHA-256 в записи «{}».", h.name));
        }
    }
    for f in &bundle.file_entries {
        if f.name_lower.trim().is_empty() {
            return Err("Обнаружена запись с пустым именем файла.".to_string());
        }
    }
    Ok(())
}

/// Serializes and zstd-compresses a validated `KbOverlayBundle`, returning `(compressed_zst, sha256_hex)`.
#[allow(dead_code)]
pub fn encode_kb_bundle(bundle: &KbOverlayBundle) -> Result<(Vec<u8>, String), String> {
    validate_kb_bundle(bundle)?;
    let raw = serde_json::to_vec(bundle)
        .map_err(|e| format!("Ошибка сериализации пакета базы знаний: {e}"))?;
    if raw.len() > MAX_KB_DECOMPRESSED_BYTES {
        return Err("Пакет базы знаний превышает допустимый размер (4 МБ).".to_string());
    }
    let compressed = zstd_native::compress(&raw, 3)
        .map_err(|e| format!("Ошибка сжатия пакета базы знаний (zstd): {e}"))?;
    if compressed.len() > MAX_KB_COMPRESSED_BYTES {
        return Err("Сжатый пакет базы знаний превышает допустимый размер (2 МБ).".to_string());
    }
    let digest = sha256_bytes_hex(&compressed)?;
    Ok((compressed, digest))
}

/// Verifies mandatory SHA-256 digest BEFORE decompression, enforces size limits, and validates schema.
pub fn verify_and_decode_kb_bundle(
    compressed_zst: &[u8],
    expected_sha256_hex: &str,
) -> Result<KbOverlayBundle, String> {
    let expected = expected_sha256_hex.trim().to_ascii_lowercase();
    if !is_valid_sha256_hex(&expected) {
        return Err("Ожидаемый SHA-256 должен содержать ровно 64 hex-символа.".to_string());
    }
    if compressed_zst.is_empty() {
        return Err("Файл пакета базы знаний пуст.".to_string());
    }
    if compressed_zst.len() > MAX_KB_COMPRESSED_BYTES {
        return Err("Размер сжатого пакета превышает лимит 2 МБ.".to_string());
    }
    let actual = sha256_bytes_hex(compressed_zst)?;
    if !constant_time_eq_ascii_lower(&actual, &expected) {
        return Err("Проверка SHA-256 не пройдена — пакет повреждён или подменён.".to_string());
    }
    let raw = zstd_native::decompress(compressed_zst)
        .map_err(|e| format!("Ошибка распаковки пакета базы знаний (zstd): {e}"))?;
    if raw.len() > MAX_KB_DECOMPRESSED_BYTES {
        return Err("Распакованный пакет превышает лимит безопасности 4 МБ.".to_string());
    }
    let mut bundle: KbOverlayBundle = serde_json::from_slice(&raw)
        .map_err(|e| format!("Некорректный формат JSON в пакете базы знаний: {e}"))?;
    for h in &mut bundle.hash_entries {
        h.sha256 = h.sha256.trim().to_ascii_lowercase();
    }
    for f in &mut bundle.file_entries {
        f.name_lower = f.name_lower.trim().to_lowercase();
    }
    validate_kb_bundle(&bundle)?;
    Ok(bundle)
}

/// Loads any previously verified KB overlay from embedded NTFS ADS state on startup.
pub fn init_kb_overlay_from_storage() {
    let Some((bytes, sha)) = crate::storage::load_kb_overlay() else {
        return;
    };
    if let Ok(bundle) = verify_and_decode_kb_bundle(&bytes, &sha) {
        if let Ok(mut guard) = overlay_slot().write() {
            *guard = Some(LoadedKbOverlay { bundle, sha256: sha });
        }
    }
}

/// Verifies a compressed KB bundle, activates it in memory, and saves it inside the `.exe` ADS stream.
pub fn install_verified_kb_overlay(
    compressed_zst: &[u8],
    expected_sha256_hex: &str,
) -> Result<(KbOverlayStatus, crate::storage::PersistStatus), String> {
    let bundle = verify_and_decode_kb_bundle(compressed_zst, expected_sha256_hex)?;
    let sha = expected_sha256_hex.trim().to_ascii_lowercase();
    let persist = crate::storage::save_kb_overlay(compressed_zst, &sha)?;
    let status = KbOverlayStatus {
        data_version: bundle.data_version.clone(),
        source_label: bundle.source_label.clone(),
        hash_count: bundle.hash_entries.len(),
        file_count: bundle.file_entries.len(),
        sha256: sha.clone(),
    };
    if let Ok(mut guard) = overlay_slot().write() {
        *guard = Some(LoadedKbOverlay {
            bundle,
            sha256: sha,
        });
    }
    Ok((status, persist))
}

/// Clears the active overlay and reverts to the built-in offline knowledge base.
pub fn clear_kb_overlay() -> Result<crate::storage::PersistStatus, String> {
    let persist = crate::storage::clear_kb_overlay()?;
    if let Ok(mut guard) = overlay_slot().write() {
        *guard = None;
    }
    Ok(persist)
}

/// Returns metadata about the currently active verified KB overlay, if any.
pub fn kb_overlay_info() -> Option<KbOverlayStatus> {
    let guard = overlay_slot().read().ok()?;
    let loaded = guard.as_ref()?;
    Some(KbOverlayStatus {
        data_version: loaded.bundle.data_version.clone(),
        source_label: loaded.bundle.source_label.clone(),
        hash_count: loaded.bundle.hash_entries.len(),
        file_count: loaded.bundle.file_entries.len(),
        sha256: loaded.sha256.clone(),
    })
}

/// Looks up exact SHA-256 identity from the active verified KB overlay (highest priority over filenames).
pub fn lookup_hash_knowledge(sha256_hex: &str) -> Option<KbHashEntry> {
    let key = sha256_hex.trim().to_ascii_lowercase();
    if !is_valid_sha256_hex(&key) {
        return None;
    }
    let guard = overlay_slot().read().ok()?;
    let loaded = guard.as_ref()?;
    loaded
        .bundle
        .hash_entries
        .iter()
        .find(|e| e.sha256 == key)
        .cloned()
}

type KbRow = (
    &'static str,
    &'static str, // category RU
    &'static str, // category EN
    &'static str, // purpose RU
    &'static str, // purpose EN
    &'static str, // advice RU
    &'static str, // advice EN
    RiskLevel,
);

type DualUseRow = (
    &'static str, // lowercase exe name
    &'static str, // category RU
    &'static str, // category EN
    &'static str, // legitimate purpose RU
    &'static str, // legitimate purpose EN
    &'static str, // dual-use abuse note RU
    &'static str, // dual-use abuse note EN
);

/// Returns the stricter of two risk levels (`Safe < Caution < Danger`).
pub fn combine_risk(a: RiskLevel, b: RiskLevel) -> RiskLevel {
    match (a, b) {
        (RiskLevel::Danger, _) | (_, RiskLevel::Danger) => RiskLevel::Danger,
        (RiskLevel::Caution, _) | (_, RiskLevel::Caution) => RiskLevel::Caution,
        _ => RiskLevel::Safe,
    }
}

fn to_knowledge(row: &KbRow, lang: Language, exact_match: bool) -> FileKnowledge {
    let ds = DeletionSafety::from_legacy_system(row.7);
    let name_low = row.0;
    let expect_sys = CRITICAL_SYSTEM_BINARIES.contains(&name_low);
    let is_win_bin = expect_sys
        || name_low.ends_with(".dll") && is_known_windows_dll_name(name_low)
        || matches!(name_low, "winload.efi" | "bootmgr" | "bootnxt" | "hal.dll");
    FileKnowledge {
        category_label: tr(lang, row.1, row.2).to_string(),
        purpose: tr(lang, row.3, row.4).to_string(),
        deletion_advice: tr(lang, row.5, row.6).to_string(),
        deletion_safety: ds,
        risk: ds.to_legacy_risk(),
        exact_match,
        expect_system_dir: expect_sys,
        dual_use_note: None,
        is_windows_binary: is_win_bin,
        is_lolbas_class: false,
        source_label: "TrixWinTweaker Offline KB",
    }
}

fn to_extension_knowledge(row: &KbRow, lang: Language) -> FileKnowledge {
    let ds = DeletionSafety::from_legacy_soft(row.7);
    FileKnowledge {
        category_label: tr(lang, row.1, row.2).to_string(),
        purpose: tr(lang, row.3, row.4).to_string(),
        deletion_advice: tr(lang, row.5, row.6).to_string(),
        deletion_safety: ds,
        risk: ds.to_legacy_risk(),
        exact_match: false,
        expect_system_dir: false,
        dual_use_note: None,
        is_windows_binary: false,
        is_lolbas_class: false,
        source_label: "TrixWinTweaker Offline KB",
    }
}

fn to_dual_use_knowledge(row: &DualUseRow, lang: Language) -> FileKnowledge {
    let expect_sys = CRITICAL_SYSTEM_BINARIES.contains(&row.0);
    let ds = if expect_sys {
        DeletionSafety::Blocked
    } else {
        DeletionSafety::NotRecommended
    };
    FileKnowledge {
        category_label: tr(lang, row.1, row.2).to_string(),
        purpose: tr(lang, row.3, row.4).to_string(),
        deletion_advice: tr(
            lang,
            "Штатный инструмент Windows — не удаляйте из системных каталогов. Если копия лежит в Temp/Downloads/Users, проверьте её!",
            "Legitimate Windows utility — do not delete from system folders. Inspect any copy found in Temp/Downloads/Users!",
        )
        .to_string(),
        deletion_safety: ds,
        risk: ds.to_legacy_risk(),
        exact_match: true,
        expect_system_dir: expect_sys,
        dual_use_note: Some(tr(lang, row.5, row.6).to_string()),
        is_windows_binary: true,
        is_lolbas_class: true,
        source_label: "TrixWinTweaker Offline KB",
    }
}

fn is_known_windows_dll_name(name_low: &str) -> bool {
    matches!(
        name_low,
        "hal.dll"
            | "kernel32.dll"
            | "kernelbase.dll"
            | "ntdll.dll"
            | "user32.dll"
            | "gdi32.dll"
            | "advapi32.dll"
            | "shell32.dll"
            | "ole32.dll"
            | "oleaut32.dll"
            | "ws2_32.dll"
            | "bcrypt.dll"
            | "crypt32.dll"
            | "wintrust.dll"
            | "ucrtbase.dll"
            | "msvcrt.dll"
            | "combase.dll"
            | "rpcrt4.dll"
            | "sechost.dll"
            | "winhttp.dll"
            | "d3d11.dll"
            | "d3d12.dll"
            | "dxgi.dll"
            | "version.dll"
            | "shlwapi.dll"
    )
}

/// Core Windows binaries that normally reside strictly inside system folders.
/// Finding a file with one of these names (or `OriginalFilename`) outside system dirs suggests masquerading.
pub const CRITICAL_SYSTEM_BINARIES: &[&str] = &[
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "dwm.exe",
    "explorer.exe",
    "ntoskrnl.exe",
    "taskhostw.exe",
    "conhost.exe",
    "spoolsv.exe",
    "ctfmon.exe",
    "dllhost.exe",
    "sihost.exe",
    "runtimebroker.exe",
    "smartscreen.exe",
    "securityhealthservice.exe",
    "msmpeng.exe",
    "searchindexer.exe",
    "audiodg.exe",
    "fontdrvhost.exe",
    "cmd.exe",
    "powershell.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "mshta.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "schtasks.exe",
    "sc.exe",
    "wmic.exe",
    "msiexec.exe",
    "ntdll.dll",
    "kernel32.dll",
    "kernelbase.dll",
    "user32.dll",
    "advapi32.dll",
    "shell32.dll",
    "ws2_32.dll",
    "crypt32.dll",
    "wintrust.dll",
];

/// Returns `true` when the path points inside a legitimate Windows OS or Defender system folder.
pub fn is_windows_system_directory(full_path: &str) -> bool {
    let norm = full_path.replace('/', "\\").to_lowercase();
    let rest = if norm.len() >= 3 && norm.as_bytes()[1] == b':' && norm.as_bytes()[2] == b'\\' {
        &norm[2..]
    } else {
        norm.as_str()
    };
    const SYS_PREFIXES: &[&str] = &[
        r"\windows\system32\",
        r"\windows\syswow64\",
        r"\windows\winsxs\",
        r"\windows\servicing\",
        r"\windows\systemapps\",
        r"\windows\immersivecontrolpanel\",
        r"\windows\microsoft.net\",
        r"\windows\sysarm32\",
        r"\windows\systemresources\",
        r"\programdata\microsoft\windows defender\platform\",
        r"\program files\windows defender\",
    ];
    if SYS_PREFIXES.iter().any(|p| rest.starts_with(p)) {
        return true;
    }
    // Direct child of C:\Windows\ (e.g. explorer.exe, regedit.exe, notepad.exe)
    if let Some(after_win) = rest.strip_prefix(r"\windows\") {
        if !after_win.is_empty() && !after_win.contains('\\') {
            return true;
        }
    }
    false
}

/// Detects suspicious placement of critical Windows binaries or mismatched PE `OriginalFilename`.
pub fn detect_path_masquerading(
    name_lower: &str,
    full_path: &str,
    original_filename: Option<&str>,
    lang: Language,
) -> Option<String> {
    if is_windows_system_directory(full_path) {
        return None;
    }
    let norm = full_path.replace('/', "\\").to_lowercase();
    // Skip archival/backup/trash folders so old Windows backups aren't falsely flagged
    if norm.contains(r"\windows.old\") || norm.contains(r"\$recycle.bin\") {
        return None;
    }
    if CRITICAL_SYSTEM_BINARIES.contains(&name_lower) {
        return Some(
            match lang {
                Language::Ru => format!(
                    "Возможная маскировка: системный файл «{name_lower}» находится вне системных папок Windows!"
                ),
                Language::En => format!(
                    "Possible masquerading: system binary “{name_lower}” is located outside Windows system directories!"
                ),
            },
        );
    }
    if let Some(orig_raw) = original_filename {
        let orig = orig_raw.trim().to_lowercase();
        if !orig.is_empty() && CRITICAL_SYSTEM_BINARIES.contains(&orig.as_str()) {
            return Some(
                match lang {
                    Language::Ru => format!(
                        "Несовпадение PE OriginalFilename («{orig}») с расположением файла вне системных каталогов Windows — возможная подделка/копия системного бинарника!"
                    ),
                    Language::En => format!(
                        "PE OriginalFilename (“{orig}”) belongs to a critical Windows binary outside system folders — possible spoof or unauthorized copy!"
                    ),
                },
            );
        }
    }
    None
}

/// Original RU/EN metadata for ~30 built-in dual-use Windows utilities (inspired by security knowledge, zero GPLv3 data copied).
const DUAL_USE_BINARIES: &[DualUseRow] = &[
    (
        "certutil.exe",
        "Утилита Windows (двойного назначения)",
        "Windows Utility (Dual-Use)",
        "Штатная утилита управления сертификатами и службами криптографии Windows.",
        "Built-in Windows utility for managing certificates and cryptography services.",
        "Двойного назначения: легитимно обслуживает сертификаты, но злоумышленники иногда злоупотребляют ею для загрузки файлов или декодирования Base64.",
        "Dual-use tool: legitimate for certificate tasks, sometimes abused to download payloads or decode Base64.",
    ),
    (
        "mshta.exe",
        "Утилита Windows (двойного назначения)",
        "Windows Utility (Dual-Use)",
        "Исполняет HTML-приложения (.hta) в Windows.",
        "Microsoft HTML Application host for running .hta apps.",
        "Двойного назначения: запускает старые HTA-скрипты, но часто используется в атаках для скрытого выполнения VBScript/JScript.",
        "Dual-use tool: executes legacy HTA apps, frequently abused for script execution in malware delivery.",
    ),
    (
        "rundll32.exe",
        "Утилита Windows (двойного назначения)",
        "Windows Utility (Dual-Use)",
        "Запускает функции из библиотек DLL как отдельные команды Windows.",
        "Executes exported functions from DLL files as standalone Windows commands.",
        "Двойного назначения: необходима самой Windows, но иногда применяется для незаметного запуска вредоносных DLL.",
        "Dual-use tool: required by Windows, occasionally abused to load untrusted DLL payloads.",
    ),
    (
        "regsvr32.exe",
        "Утилита Windows (двойного назначения)",
        "Windows Utility (Dual-Use)",
        "Регистрирует и отменяет регистрацию COM-компонентов (DLL/OCX) в реестре.",
        "Registers and unregisters COM/ActiveX DLL and OCX components.",
        "Двойного назначения: нужна установщикам ПО, но может использоваться для обхода ограничений запуска скриптов.",
        "Dual-use tool: legitimate COM registration utility, sometimes abused for scriptlet proxy execution.",
    ),
    (
        "powershell.exe",
        "Оболочка Windows (двойного назначения)",
        "Windows Shell (Dual-Use)",
        "Командная оболочка и язык автоматизации Windows PowerShell 5.1.",
        "Windows PowerShell 5.1 automation shell and scripting engine.",
        "Двойного назначения: критически важна для администрирования, но широко применяется вредоносными скриптами без сохранения на диск.",
        "Dual-use shell: essential for administration, widely leveraged by fileless malicious scripts.",
    ),
    (
        "pwsh.exe",
        "Оболочка PowerShell 7 (двойного назначения)",
        "PowerShell 7 Shell (Dual-Use)",
        "Современная кроссплатформенная версия оболочки PowerShell 7.",
        "Modern cross-platform PowerShell 7 shell and scripting host.",
        "Двойного назначения: легитимный инструмент разработчиков и админов; запускать незнакомые скрипты опасно.",
        "Dual-use shell: legitimate admin/dev tool; inspect unfamiliar scripts before execution.",
    ),
    (
        "cmd.exe",
        "Командная строка Windows (двойного назначения)",
        "Windows Command Prompt (Dual-Use)",
        "Классический интерпретатор команд и сценариев .bat / .cmd.",
        "Classic Windows command-line interpreter for commands and .bat/.cmd scripts.",
        "Двойного назначения: базовый компонент ОС; подозрителен, если копия обнаружена вне System32/SysWOW64.",
        "Dual-use OS component; treat any copy outside System32/SysWOW64 as suspicious.",
    ),
    (
        "wmic.exe",
        "Утилита WMI (двойного назначения)",
        "WMI CLI (Dual-Use)",
        "Консольный интерфейс к инструментарию управления Windows (WMI).",
        "Command-line interface for Windows Management Instrumentation (WMI).",
        "Двойного назначения: устаревает в Windows 11; иногда применяется для разведки системы и удалённого запуска процессов.",
        "Dual-use utility: deprecated in newer Windows 11 builds; sometimes abused for recon or process execution.",
    ),
    (
        "bitsadmin.exe",
        "Утилита BITS (двойного назначения)",
        "BITS CLI (Dual-Use)",
        "Управляет фоновой службой интеллектуальной передачи файлов (BITS).",
        "Manages Background Intelligent Transfer Service (BITS) jobs.",
        "Двойного назначения: обслуживает обновления, но может использоваться для скрытой фоновой загрузки файлов.",
        "Dual-use tool: built for updates, sometimes abused for stealthy background downloads.",
    ),
    (
        "msiexec.exe",
        "Установщик Windows (двойного назначения)",
        "Windows Installer (Dual-Use)",
        "Официальная служба и утилита установки/удаления пакетов .msi и .msp.",
        "Official Windows Installer engine for .msi and .msp packages.",
        "Двойного назначения: штатный установщик, однако вредоносы иногда запускают удалённые MSI-пакеты в тихом режиме.",
        "Dual-use engine: legitimate installer, occasionally abused to silently launch untrusted MSI packages.",
    ),
    (
        "cscript.exe",
        "Сервер сценариев Windows (двойного назначения)",
        "Windows Script Host CLI (Dual-Use)",
        "Консольный запуск скриптов VBScript и JScript (.vbs, .js).",
        "Console host for running VBScript and JScript files.",
        "Двойного назначения: легитимен для админ-скриптов, но часто запускает вредоносные вложения .vbs/.js.",
        "Dual-use host: legitimate for admin scripts, commonly abused to run malicious .vbs/.js files.",
    ),
    (
        "wscript.exe",
        "Сервер сценариев Windows (двойного назначения)",
        "Windows Script Host GUI (Dual-Use)",
        "Графический запуск скриптов VBScript и JScript (.vbs, .js, .wsf).",
        "GUI host for executing VBScript, JScript, and WSF scripts.",
        "Двойного назначения: может скрыто запускать скрипты без консольного окна.",
        "Dual-use host: capable of executing scripts silently without a visible console window.",
    ),
    (
        "schtasks.exe",
        "Планировщик заданий (двойного назначения)",
        "Task Scheduler CLI (Dual-Use)",
        "Создание, изменение и удаление задач в Планировщике Windows.",
        "Creates, edits, and removes Windows Task Scheduler jobs.",
        "Двойного назначения: удобно для автоматизации, но часто используется для закрепления в автозагрузке.",
        "Dual-use tool: legitimate automation utility, frequently used for malware persistence.",
    ),
    (
        "sc.exe",
        "Диспетчер служб Windows (двойного назначения)",
        "Service Control CLI (Dual-Use)",
        "Управление системными службами и драйверами через консоль.",
        "Command-line tool to query and control Windows services and drivers.",
        "Двойного назначения: админская утилита; злоумышленники применяют для создания служб или отключения защиты.",
        "Dual-use admin tool; can be abused to register malicious services or stop security tools.",
    ),
    (
        "reg.exe",
        "Консоль реестра Windows (двойного назначения)",
        "Registry CLI (Dual-Use)",
        "Чтение, экспорт, импорт и изменение параметров реестра Windows.",
        "Reads, exports, imports, and modifies Windows Registry keys.",
        "Двойного назначения: штатный инструмент, но позволяет менять автозагрузку и политики безопасности.",
        "Dual-use utility: can alter autorun entries and Windows security policies.",
    ),
    (
        "regasm.exe",
        "Регистрация сборок .NET (двойного назначения)",
        ".NET Assembly Reg (Dual-Use)",
        "Регистрирует сборки .NET Framework для работы через COM.",
        "Registers .NET Framework assemblies for COM interoperability.",
        "Двойного назначения: утилита SDK/.NET, иногда используется для обхода белых списков приложений.",
        "Dual-use .NET tool; sometimes abused to proxy untrusted code past application allowlists.",
    ),
    (
        "installutil.exe",
        "Установщик .NET (двойного назначения)",
        ".NET Installer Tool (Dual-Use)",
        "Выполняет действия установки/удаления внутри сборок .NET.",
        "Executes installer actions inside .NET Framework assemblies.",
        "Двойного назначения: может запускать встроенный код при проверке этапа Uninstall.",
        "Dual-use .NET utility; can execute embedded assembly code via install/uninstall hooks.",
    ),
    (
        "msbuild.exe",
        "Сборщик проектов MSBuild (двойного назначения)",
        "MSBuild Engine (Dual-Use)",
        "Официальная система сборки проектов C#/C++/.NET.",
        "Official Microsoft build platform for C#, C++, and .NET projects.",
        "Двойного назначения: необходим разработчикам, но способен компилировать и запускать встроенные задачи из XML-проектов.",
        "Dual-use dev tool; capable of compiling and executing inline tasks from XML project files.",
    ),
    (
        "cmstp.exe",
        "Установщик профилей подключений (двойного назначения)",
        "Connection Manager Installer (Dual-Use)",
        "Устанавливает профили сетевых подключений из файлов .inf.",
        "Installs network Connection Manager service profiles from .inf files.",
        "Двойного назначения: редко нужна обычным пользователям, иногда используется для обхода UAC/контроля приложений.",
        "Dual-use utility: rarely needed by home users; sometimes abused for allowlist or UAC bypass.",
    ),
    (
        "forfiles.exe",
        "Пакетная обработка файлов (двойного назначения)",
        "Batch File Iterator (Dual-Use)",
        "Выполняет заданную команду для группы файлов по маске/дате.",
        "Runs a command on each file matching a mask or age filter.",
        "Двойного назначения: удобна для резервных копий и чистки; может служить прокси-запуском команд.",
        "Dual-use CLI: handy for batch cleanup; can act as an indirect command launcher.",
    ),
    (
        "hh.exe",
        "Просмотр справки HTML (двойного назначения)",
        "HTML Help Viewer (Dual-Use)",
        "Открывает классические файлы локальной справки .chm.",
        "Opens compiled Windows HTML Help (.chm) documentation files.",
        "Двойного назначения: безопасна для штатной справки, но не стоит открывать ненадёжные .chm из сети.",
        "Dual-use viewer: safe for official docs, avoid opening untrusted .chm files from the web.",
    ),
    (
        "odbcconf.exe",
        "Конфигуратор ODBC (двойного назначения)",
        "ODBC Configurator (Dual-Use)",
        "Настраивает драйверы и источники данных ODBC.",
        "Configures ODBC drivers and data source names.",
        "Двойного назначения: может регистрировать сторонние DLL через ответные файлы.",
        "Dual-use utility: capable of loading arbitrary DLLs via response-file actions.",
    ),
    (
        "pcalua.exe",
        "Помощник совместимости программ (двойного назначения)",
        "Program Compatibility Assistant (Dual-Use)",
        "Перезапускает старые программы в режиме совместимости Windows.",
        "Launches legacy applications under Windows compatibility shims.",
        "Двойного назначения: системная утилита, иногда используемая для косвенного запуска исполняемых файлов.",
        "Dual-use OS tool: occasionally abused for indirect program execution.",
    ),
    (
        "presentationhost.exe",
        "Хост приложений XBAP (двойного назначения)",
        "WPF Browser App Host (Dual-Use)",
        "Запускает устаревшие браузерные WPF-приложения (.xbap).",
        "Hosts legacy WPF XAML Browser Applications (.xbap).",
        "Двойного назначения: редко используется сегодня, может быть точкой запуска недоверенных пакетов.",
        "Dual-use legacy host: rarely needed today; avoid untrusted .xbap packages.",
    ),
    (
        "wuauclt.exe",
        "Клиент Центра обновлений (двойного назначения)",
        "Windows Update Client (Dual-Use)",
        "Служебный компонент службы Windows Update.",
        "Legacy client component for Windows Update.",
        "Двойного назначения: проверяйте расположение — должен находиться только в System32/WinSxS.",
        "Dual-use system binary: must reside exclusively in System32/WinSxS.",
    ),
    (
        "curl.exe",
        "Сетевая утилита cURL (двойного назначения)",
        "cURL CLI (Dual-Use)",
        "Встроенная в Windows 10/11 утилита передачи данных по HTTP/HTTPS/FTP.",
        "Built-in Windows 10/11 command-line HTTP/HTTPS/FTP transfer tool.",
        "Двойного назначения: безопасна сама по себе, но часто применяется в скриптах для скачивания файлов.",
        "Dual-use tool: legitimate network client frequently used in scripts to fetch remote payloads.",
    ),
    (
        "tar.exe",
        "Архиватор tar (двойного назначения)",
        "bsdtar Archive CLI (Dual-Use)",
        "Встроенная утилита Windows для распаковки .tar/.gz/.zip архивов.",
        "Built-in Windows utility for handling .tar, .gz, and .zip archives.",
        "Двойного назначения: стандартный архиватор; может использоваться скриптами для упаковки/выгрузки данных.",
        "Dual-use archiver: legitimate utility occasionally leveraged in automated staging.",
    ),
    (
        "robocopy.exe",
        "Копирование файлов Robocopy (двойного назначения)",
        "Robocopy CLI (Dual-Use)",
        "Надёжная утилита зеркалирования и копирования больших каталогов.",
        "Robust Windows utility for mirroring and copying large directory trees.",
        "Двойного назначения: популярна для бэкапов; в неверных руках быстро копирует данные или стирает каталог с /MIR.",
        "Dual-use tool: great for backups; misuse of /MIR can wipe directories or exfiltrate bulk files.",
    ),
    (
        "netsh.exe",
        "Настройка сети Windows (двойного назначения)",
        "Network Shell CLI (Dual-Use)",
        "Управление сетевыми адаптерами, брандмауэром, прокси и Wi-Fi.",
        "Configures network adapters, firewall rules, proxies, and Wi-Fi profiles.",
        "Двойного назначения: штатная утилита админа; позволяет открывать порты и менять правила брандмауэра.",
        "Dual-use utility: can modify Windows Firewall rules, port forwarding, and proxy settings.",
    ),
    (
        "vssadmin.exe",
        "Управление теневыми копиями (двойного назначения)",
        "VSS Admin CLI (Dual-Use)",
        "Управляет теневыми копиями томов и точками восстановления Windows.",
        "Administers Volume Shadow Copy Service (VSS) snapshots and restore points.",
        "Двойного назначения: важный инструмент восстановления; программы-вымогатели часто пытаются удалить через него теневые копии.",
        "Dual-use admin tool: ransomware commonly invokes it to delete Windows shadow backups.",
    ),
];

const EXACT_FILES: &[KbRow] = &[
    (
        "hiberfil.sys",
        "Гибернация Windows",
        "Windows Hibernation",
        "Снимок оперативной памяти для гибернации и быстрого запуска Windows.",
        "RAM snapshot used for Windows hibernation and Fast Startup.",
        "Не удаляйте вручную. Чтобы освободить место, выполните powercfg -h off.",
        "Do not delete manually. Disable hibernation via powercfg -h off to free space.",
        RiskLevel::Danger,
    ),
    (
        "pagefile.sys",
        "Файл подкачки",
        "Paging File",
        "Виртуальная память Windows на диске, дополняющая оперативную память.",
        "Windows virtual memory file supplementing physical RAM.",
        "Нельзя удалять вручную — размер настраивается в параметрах быстродействия Windows.",
        "Cannot be deleted manually; adjust its size in Windows Performance Options.",
        RiskLevel::Danger,
    ),
    (
        "swapfile.sys",
        "Файл подкачки UWP",
        "UWP Swap File",
        "Компактный файл подкачки для приостановленных современных приложений Windows (UWP).",
        "Compact swap file for suspended modern Windows (UWP) apps.",
        "Управляется Windows автоматически — не удаляйте.",
        "Managed automatically by Windows — do not delete.",
        RiskLevel::Danger,
    ),
    (
        "$mft",
        "Таблица NTFS",
        "NTFS Master File Table",
        "Главная таблица файловой системы NTFS со списком всех файлов и папок диска.",
        "Primary NTFS index storing metadata for every file and folder on the volume.",
        "Критически важный метафайл NTFS — удаление невозможно и разрушит том.",
        "Critical NTFS metadata file — deleting would corrupt the volume.",
        RiskLevel::Danger,
    ),
    (
        "$mftmirr",
        "Зеркало $MFT",
        "NTFS MFT Mirror",
        "Резервная копия первых записей главной таблицы файлов NTFS.",
        "Backup copy of the first records of the NTFS Master File Table.",
        "Служебный метафайл NTFS — не трогать.",
        "Critical NTFS metadata — do not modify.",
        RiskLevel::Danger,
    ),
    (
        "$logfile",
        "Журнал NTFS",
        "NTFS Transaction Log",
        "Журнал операций NTFS для восстановления диска после внезапного выключения.",
        "NTFS journal ensuring filesystem recovery after sudden power loss.",
        "Критически важный метафайл NTFS.",
        "Critical NTFS metadata file.",
        RiskLevel::Danger,
    ),
    (
        "$usnjrnl",
        "Журнал изменений USN",
        "NTFS USN Journal",
        "Лог изменений файлов на томе для индексации, резервного копирования и поиска.",
        "Tracks file changes on the volume for indexing, backup, and fast search.",
        "Служебный файл NTFS — не удаляйте вручную.",
        "NTFS system journal — do not delete manually.",
        RiskLevel::Danger,
    ),
    (
        "$bitmap",
        "Карта кластеров NTFS",
        "NTFS Cluster Bitmap",
        "Отслеживает, какие кластеры на диске заняты, а какие свободны.",
        "Tracks which disk clusters are allocated or free.",
        "Критически важный метафайл NTFS.",
        "Critical NTFS metadata file.",
        RiskLevel::Danger,
    ),
    (
        "$boot",
        "Загрузочный сектор",
        "NTFS Boot Sector",
        "Сектор загрузки тома NTFS, необходимый для старта ОС и монтирования диска.",
        "Volume boot sector required to mount NTFS and boot Windows.",
        "Критически важный метафайл NTFS.",
        "Critical NTFS metadata file.",
        RiskLevel::Danger,
    ),
    (
        "$secure",
        "Права доступа NTFS",
        "NTFS Security Descriptors",
        "Хранилище списков прав доступа (ACL) для файлов и папок на томе.",
        "Stores access control lists (ACLs) for files and folders on the volume.",
        "Критически важный метафайл NTFS.",
        "Critical NTFS metadata file.",
        RiskLevel::Danger,
    ),
    (
        "ntuser.dat",
        "Куст реестра пользователя",
        "User Registry Hive",
        "Главный файл личных настроек профиля пользователя (HKCU).",
        "Stores the user's personal registry settings (HKCU).",
        "Удаление сбросит и повредит профиль пользователя — заблокировано.",
        "Deleting corrupts the user profile — blocked.",
        RiskLevel::Danger,
    ),
    (
        "usrclass.dat",
        "Реестр классов профиля",
        "User Classes Hive",
        "Ассоциации файлов и параметры UWP/COM для текущего пользователя.",
        "Per-user file associations and UWP/COM class registrations.",
        "Не удаляйте — сломает меню Пуск и ассоциации файлов.",
        "Do not delete — breaks Start menu and file associations.",
        RiskLevel::Danger,
    ),
    (
        "bootmgr",
        "Загрузчик Windows",
        "Windows Boot Manager",
        "Отвечает за запуск Windows при включении компьютера.",
        "Starts the Windows operating system during boot.",
        "Удаление сделает систему незагружаемой.",
        "Deleting prevents Windows from booting.",
        RiskLevel::Danger,
    ),
    (
        "bootnxt",
        "Файл загрузчика",
        "Boot Manager File",
        "Вспомогательный системный файл загрузчика Windows.",
        "Auxiliary Windows boot loader component.",
        "Не удаляйте — нужен для загрузки системы.",
        "Do not delete — required for boot.",
        RiskLevel::Danger,
    ),
    (
        "bcd",
        "Хранилище загрузки",
        "Boot Configuration Data",
        "База данных параметров загрузки Windows (выбор ОС, режимы старта).",
        "Database holding Windows boot configuration entries.",
        "Удаление сломает загрузку Windows.",
        "Deleting breaks Windows startup.",
        RiskLevel::Danger,
    ),
    (
        "winload.efi",
        "Загрузчик UEFI",
        "UEFI OS Loader",
        "Загружает ядро Windows в режиме UEFI.",
        "Loads the Windows kernel in UEFI boot mode.",
        "Критический системный файл.",
        "Critical system file.",
        RiskLevel::Danger,
    ),
    (
        "ntoskrnl.exe",
        "Ядро Windows",
        "Windows Kernel",
        "Главный файл ядра операционной системы Windows.",
        "Core Windows NT operating system kernel executable.",
        "Критический системный файл — ни в коем случае не трогать.",
        "Critical OS kernel — never modify or delete.",
        RiskLevel::Danger,
    ),
    (
        "hal.dll",
        "Уровень аппаратной абстракции",
        "Hardware Abstraction Layer",
        "Связывает ядро Windows с оборудованием компьютера.",
        "Connects the Windows kernel to underlying hardware.",
        "Критический системный файл.",
        "Critical system file.",
        RiskLevel::Danger,
    ),
    (
        "explorer.exe",
        "Оболочка Windows",
        "Windows Shell",
        "Рабочий стол, панель задач, меню «Пуск» и Проводник.",
        "Desktop, taskbar, Start menu, and File Explorer shell.",
        "Критический системный компонент.",
        "Critical Windows component.",
        RiskLevel::Danger,
    ),
    (
        "svchost.exe",
        "Хост служб Windows",
        "Service Host Process",
        "Системный процесс, запускающий встроенные службы Windows из DLL-библиотек.",
        "Hosts built-in Windows services running from DLL libraries.",
        "Критический системный файл. Легитимный находится в C:\\Windows\\System32.",
        "Critical system file. Legitimate copy lives in C:\\Windows\\System32.",
        RiskLevel::Danger,
    ),
    (
        "dwm.exe",
        "Диспетчер окон рабочего стола",
        "Desktop Window Manager",
        "Отвечает за отрисовку окон, прозрачность, анимации и композитинг экрана.",
        "Renders desktop windows, transparency, animations, and display compositing.",
        "Критический системный компонент.",
        "Critical system component.",
        RiskLevel::Danger,
    ),
    (
        "csrss.exe",
        "Подсистема среды Windows",
        "Client/Server Runtime",
        "Управляет консолями, потоками и графической подсистемой Win32.",
        "Manages Win32 threads, console windows, and shutdown.",
        "Критический процесс — не трогать.",
        "Critical Windows process — do not touch.",
        RiskLevel::Danger,
    ),
    (
        "lsass.exe",
        "Служба безопасности",
        "Local Security Authority",
        "Проверяет вход пользователей, пароли, токены и политики безопасности.",
        "Handles user logins, tokens, and Windows security policies.",
        "Критический системный процесс. Легитимный — только в System32.",
        "Critical security process. Legitimate copy only in System32.",
        RiskLevel::Danger,
    ),
    (
        "winlogon.exe",
        "Вход в Windows",
        "Windows Logon",
        "Управляет экраном входа, блокировкой сеанса и Ctrl+Alt+Del.",
        "Manages sign-in, session locking, and Ctrl+Alt+Del.",
        "Критический системный файл.",
        "Critical system file.",
        RiskLevel::Danger,
    ),
    (
        "smss.exe",
        "Диспетчер сеансов",
        "Session Manager",
        "Запускается одним из первых при старте системы и поднимает пользовательские сеансы.",
        "Initializes Windows user sessions early during boot.",
        "Критический системный файл.",
        "Critical system file.",
        RiskLevel::Danger,
    ),
    (
        "services.exe",
        "Диспетчер служб",
        "Service Control Manager",
        "Запускает, останавливает и контролирует все службы Windows.",
        "Starts, stops, and coordinates all Windows services.",
        "Критический системный файл.",
        "Critical system file.",
        RiskLevel::Danger,
    ),
    (
        "taskhostw.exe",
        "Хост задач Windows",
        "Task Host Process",
        "Выполняет фоновые системные задачи из DLL-библиотек по расписанию.",
        "Runs scheduled background Windows DLL tasks.",
        "Системный компонент — не удалять.",
        "System component — do not delete.",
        RiskLevel::Danger,
    ),
    (
        "searchindexer.exe",
        "Индексатор поиска",
        "Windows Search Indexer",
        "Строит поисковый индекс файлов, чтобы поиск в Проводнике работал мгновенно.",
        "Builds the search index so File Explorer finds files quickly.",
        "Системный файл Windows.",
        "Windows system file.",
        RiskLevel::Danger,
    ),
    (
        "msmpeng.exe",
        "Защитник Windows",
        "Microsoft Defender Engine",
        "Основной антивирусный движок встроенного Защитника Windows.",
        "Core scanning engine of built-in Microsoft Defender Antivirus.",
        "Защитный системный компонент — не удалять.",
        "Security component — do not delete.",
        RiskLevel::Danger,
    ),
    (
        "sam",
        "Куст реестра SAM",
        "SAM Registry Hive",
        "База локальных учётных записей и хэшей паролей Windows.",
        "Local Windows user account and password hash database.",
        "Критический файл безопасности системы.",
        "Critical Windows security hive.",
        RiskLevel::Danger,
    ),
    (
        "system",
        "Куст реестра SYSTEM",
        "SYSTEM Registry Hive",
        "Параметры загрузки ядра, служб и драйверов (HKLM\\SYSTEM).",
        "Kernel boot, driver, and service settings (HKLM\\SYSTEM).",
        "Критический куст реестра — удаление сломает Windows.",
        "Critical registry hive — deleting breaks Windows.",
        RiskLevel::Danger,
    ),
    (
        "software",
        "Куст реестра SOFTWARE",
        "SOFTWARE Registry Hive",
        "Настройки ОС и установленных программ (HKLM\\SOFTWARE).",
        "OS and installed software configuration (HKLM\\SOFTWARE).",
        "Критический куст реестра.",
        "Critical registry hive.",
        RiskLevel::Danger,
    ),
    (
        "security",
        "Куст реестра SECURITY",
        "SECURITY Registry Hive",
        "Локальные политики безопасности и аудита Windows.",
        "Local Windows security and audit policies.",
        "Критический куст реестра.",
        "Critical registry hive.",
        RiskLevel::Danger,
    ),
    (
        "default",
        "Профиль по умолчанию",
        "DEFAULT Registry Hive",
        "Базовый профиль настроек для экрана входа и новых пользователей.",
        "Default profile hive for the logon screen and new users.",
        "Системный куст реестра — не удалять.",
        "System registry hive — do not delete.",
        RiskLevel::Danger,
    ),
    (
        "memory.dmp",
        "Полный дамп памяти",
        "Full Crash Dump",
        "Снимок оперативной памяти после синего экрана (BSOD) для диагностики сбоев.",
        "Memory dump captured after a BSOD crash for debugging.",
        "Можно безопасно удалить, если не планируете анализировать последний сбой.",
        "Safe to delete unless you need to debug the last BSOD.",
        RiskLevel::Safe,
    ),
    (
        "windows.edb",
        "Индекс поиска Windows",
        "Windows Search Index",
        "База данных быстрого поиска Windows; при удалении пересоздаётся автоматически.",
        "Database backing Windows Search; automatically rebuilt if reset.",
        "Осторожно: очищайте только при остановленной службе WSearch (или через вкладку «Чистка»).",
        "Caution: only reset while WSearch service is stopped.",
        RiskLevel::Caution,
    ),
    (
        "webcachev01.dat",
        "Кэш Edge/IE",
        "Legacy Web Cache DB",
        "База данных кэша, истории и куки WebView/старого IE и системных панелей.",
        "Database caching web history and temporary data for Windows/WebView components.",
        "Можно очищать только при закрытых программах и компонентах Edge/WebView.",
        "Only clear when Edge/WebView components are closed.",
        RiskLevel::Caution,
    ),
    (
        "iconcache.db",
        "Кэш иконок",
        "Icon Cache",
        "Ускоряет показ значков файлов в Проводнике Windows.",
        "Caches Explorer file icons for fast display.",
        "Безопасно пересоздаётся Windows после перезапуска Проводника.",
        "Safely rebuilt by Windows after Explorer restarts.",
        RiskLevel::Safe,
    ),
    (
        "dumpstack.log",
        "Лог стека сбоев",
        "Crash Dump Stack Log",
        "Технический журнал подсистемы записи дампов Windows.",
        "Diagnostic log written by the Windows crash-dump subsystem.",
        "Обычно безопасен для удаления (кроме занятого системой варианта).",
        "Generally safe to remove when unlocked.",
        RiskLevel::Safe,
    ),
    (
        "dumpstack.log.tmp",
        "Временный лог дампов",
        "Active Dump Stack Log",
        "Активный служебный файл журнала дампов, открытый ядром Windows.",
        "Active dump stack log currently held open by Windows.",
        "Чаще всего заблокирован системой — можно игнорировать.",
        "Usually locked by the OS — safe to leave alone.",
        RiskLevel::Caution,
    ),
    (
        "cbs.log",
        "Журнал обновлений CBS",
        "Component-Based Servicing Log",
        "Подробный лог установки обновлений и проверки файлов SFC/DISM.",
        "Detailed log of Windows Updates and SFC/DISM repairs.",
        "Безопасно удалять (Windows создаст новый при следующем обслуживании).",
        "Safe to delete; recreated on next servicing pass.",
        RiskLevel::Safe,
    ),
    (
        "dism.log",
        "Журнал DISM",
        "DISM Log",
        "Лог утилиты обслуживания системных образов DISM.",
        "Diagnostic log from Windows DISM servicing operations.",
        "Безопасно удалять.",
        "Safe to delete.",
        RiskLevel::Safe,
    ),
    (
        "setupact.log",
        "Журнал установки Windows",
        "Windows Setup Log",
        "Записи о ходе последней установки или крупного обновления Windows.",
        "Detailed actions from Windows setup or feature upgrades.",
        "Безопасно удалять после завершения обновлений.",
        "Safe to delete after upgrades complete.",
        RiskLevel::Safe,
    ),
    (
        "ext4.vhdx",
        "Виртуальный диск WSL2 / Docker",
        "WSL2 / Docker Virtual Disk",
        "Образ Linux-файловой системы со всеми контейнерами, пакетами и файлами WSL2.",
        "Virtual Linux disk holding WSL2 distros, Docker images, and volumes.",
        "Удаление сотрёт все данные внутри WSL2/Docker! Для сжатия используйте diskpart / wsl --manage.",
        "Deleting wipes all WSL2/Docker data inside! Compact it instead of deleting.",
        RiskLevel::Danger,
    ),
    (
        "desktop.ini",
        "Параметры папки",
        "Folder View Config",
        "Скрытый текстовый файл со значком, локализованным именем и видом папки.",
        "Hidden config storing custom folder icon and display name.",
        "Удаление сбросит кастомный вид и русское название системной папки.",
        "Deleting resets custom folder icon or localized name.",
        RiskLevel::Caution,
    ),
    (
        "thumbs.db",
        "Кэш эскизов",
        "Thumbnail Cache",
        "Миниатюры изображений для быстрого просмотра в старых версиях Проводника.",
        "Cached image thumbnails for fast folder browsing.",
        "Можно безопасно удалить — при необходимости создастся заново.",
        "Safe to delete; recreated automatically if needed.",
        RiskLevel::Safe,
    ),
    // Core Windows system DLLs
    ("kernel32.dll", "Системная DLL Windows", "Core Windows DLL", "Базовая библиотека Win32 API: память, потоки, файлы и процессы.", "Core Win32 API library handling memory, threads, files, and processes.", "Критическая библиотека Windows — удаление невозможно/разрушит систему.", "Critical Windows library — do not delete.", RiskLevel::Danger),
    ("kernelbase.dll", "Системная DLL Windows", "Core Windows DLL", "Базовый уровень реализации API ядра Windows для Kernel32 и Advapi32.", "Low-level base API implementation backing Kernel32 and Advapi32.", "Критическая библиотека Windows.", "Critical Windows system library.", RiskLevel::Danger),
    ("ntdll.dll", "Системная DLL Windows", "Core Windows DLL", "Слой взаимодействия пользовательских программ с ядром Windows NT.", "Native NT API bridge between user-mode apps and the Windows kernel.", "Критическая библиотека Windows.", "Critical Windows system library.", RiskLevel::Danger),
    ("user32.dll", "Системная DLL Windows", "Core Windows DLL", "Отвечает за окна, меню, курсор, клавиатуру и сообщения интерфейса Windows.", "Manages Windows UI windows, menus, input, and message loops.", "Критическая библиотека Windows.", "Critical Windows system library.", RiskLevel::Danger),
    ("gdi32.dll", "Системная DLL Windows", "Core Windows DLL", "Графическая подсистема Windows GDI для отрисовки шрифтов и базовой графики.", "Graphics Device Interface (GDI) library for fonts and 2D drawing.", "Критическая библиотека Windows.", "Critical Windows system library.", RiskLevel::Danger),
    ("advapi32.dll", "Системная DLL Windows", "Core Windows DLL", "Доступ к реестру, службам, безопасности и учётным записям Windows.", "Provides Registry, Service Control Manager, and security APIs.", "Критическая библиотека Windows.", "Critical Windows system library.", RiskLevel::Danger),
    ("shell32.dll", "Системная DLL Windows", "Core Windows DLL", "Библиотека оболочки Windows: Проводник, ярлыки, Корзина и диалоги.", "Windows Shell library covering Explorer, shortcuts, Recycle Bin, and dialogs.", "Критическая библиотека Windows.", "Critical Windows system library.", RiskLevel::Danger),
    ("ole32.dll", "Системная DLL Windows", "Core Windows DLL", "Поддержка COM/OLE объектов, буфера обмена и перетаскивания.", "COM/OLE runtime library backing clipboard and drag-and-drop.", "Критическая библиотека Windows.", "Critical Windows system library.", RiskLevel::Danger),
    ("oleaut32.dll", "Системная DLL Windows", "Core Windows DLL", "Библиотека автоматизации COM (OLE Automation) для скриптов и программ.", "COM Automation library used by scripts and desktop apps.", "Критическая библиотека Windows.", "Critical Windows system library.", RiskLevel::Danger),
    ("ws2_32.dll", "Системная DLL Windows", "Core Windows DLL", "Сетевая библиотека Winsock 2 для TCP/UDP соединений.", "Windows Sockets 2 networking library for TCP/UDP traffic.", "Критическая библиотека Windows.", "Critical Windows system library.", RiskLevel::Danger),
    ("bcrypt.dll", "Системная DLL Windows", "Core Windows DLL", "Криптографические примитивы Windows (CNG): хэши, шифрование и ключи.", "Windows Cryptography API: Next Generation (CNG) library.", "Критическая библиотека Windows.", "Critical Windows system library.", RiskLevel::Danger),
    ("crypt32.dll", "Системная DLL Windows", "Core Windows DLL", "Работа с цифровыми сертификатами, хранилищами доверия и DPAPI.", "Certificate stores, CryptoAPI, and DPAPI encryption services.", "Критическая библиотека Windows.", "Critical Windows system library.", RiskLevel::Danger),
    ("wintrust.dll", "Системная DLL Windows", "Core Windows DLL", "Проверка подлинности цифровых подписей Authenticode и каталогов .cat.", "Authenticode signature and Windows catalog verification library.", "Критическая библиотека Windows.", "Critical Windows system library.", RiskLevel::Danger),
    ("ucrtbase.dll", "Системный рантайм C", "Universal C Runtime", "Универсальная стандартная библиотека C, используемая большинством программ.", "Microsoft Universal C Runtime library used by modern Windows apps.", "Критическая библиотека ОС.", "Critical OS runtime library.", RiskLevel::Danger),
    ("msvcrt.dll", "Системный рантайм C", "Windows C Runtime", "Системная библиотека времени выполнения Microsoft C для старых и штатных программ.", "Legacy/inbox Microsoft C Runtime shared library.", "Критическая библиотека ОС.", "Critical OS runtime library.", RiskLevel::Danger),
    ("combase.dll", "Системная DLL Windows", "Core Windows DLL", "Ядро инфраструктуры COM и WinRT в современных версиях Windows.", "Core COM and Windows Runtime (WinRT) infrastructure DLL.", "Критическая библиотека ОС.", "Critical OS runtime library.", RiskLevel::Danger),
    ("rpcrt4.dll", "Системная DLL Windows", "Core Windows DLL", "Поддержка удалённого вызова процедур (RPC) между службами Windows.", "Remote Procedure Call runtime powering Windows inter-service comms.", "Критическая библиотека ОС.", "Critical OS runtime library.", RiskLevel::Danger),
    ("sechost.dll", "Системная DLL Windows", "Core Windows DLL", "Библиотека хоста подсистем безопасности, SCM и журналов событий.", "Security host DLL backing service control and audit APIs.", "Критическая библиотека ОС.", "Critical OS runtime library.", RiskLevel::Danger),
    ("winhttp.dll", "Системная DLL Windows", "Core Windows DLL", "Клиент HTTP/HTTPS Windows для служб и обновлений программ.", "Windows HTTP Services client used by services and updaters.", "Критическая библиотека ОС.", "Critical OS runtime library.", RiskLevel::Danger),
    ("d3d11.dll", "DirectX Graphics", "DirectX Graphics", "Системная библиотека 3D-графики Direct3D 11.", "Microsoft Direct3D 11 graphics runtime library.", "Критическая библиотека графики Windows.", "Critical Windows graphics runtime.", RiskLevel::Danger),
    ("d3d12.dll", "DirectX Graphics", "DirectX Graphics", "Системная библиотека низкоуровневой 3D-графики Direct3D 12.", "Microsoft Direct3D 12 low-level graphics runtime.", "Критическая библиотека графики Windows.", "Critical Windows graphics runtime.", RiskLevel::Danger),
    ("dxgi.dll", "DirectX Graphics", "DirectX Graphics", "Инфраструктура графических адаптеров DirectX (вывод кадров, мониторы).", "DirectX Graphics Infrastructure managing swap chains and adapters.", "Критическая библиотека графики Windows.", "Critical Windows graphics runtime.", RiskLevel::Danger),
    ("version.dll", "Системная DLL Windows", "Core Windows DLL", "Чтение информации о версиях и издателях PE-файлов.", "Reads version resources from Windows PE executables and DLLs.", "Критическая библиотека ОС.", "Critical OS runtime library.", RiskLevel::Danger),
    ("shlwapi.dll", "Системная DLL Windows", "Core Windows DLL", "Вспомогательные функции путей, URL и строк оболочки Windows.", "Shell Lightweight Utility API for paths, URLs, and strings.", "Критическая библиотека ОС.", "Critical OS runtime library.", RiskLevel::Danger),
    // Visual C++ Redistributable runtimes
    ("vcruntime140.dll", "Visual C++ Runtime", "Visual C++ Runtime", "Библиотека Microsoft Visual C++ 2015–2022 для запуска игр и программ.", "Microsoft Visual C++ 2015–2022 core runtime library.", "Не удаляйте — перестанут запускаться программы и игры.", "Do not delete — breaks dependent apps and games.", RiskLevel::Caution),
    ("vcruntime140_1.dll", "Visual C++ Runtime", "Visual C++ Runtime", "Расширение обработки исключений Visual C++ 2019/2022 (x64).", "Visual C++ 2019/2022 x64 exception-handling runtime component.", "Не удаляйте вручную.", "Do not delete manually.", RiskLevel::Caution),
    ("msvcp140.dll", "Visual C++ Runtime", "Visual C++ Runtime", "Стандартная библиотека C++ из пакета Microsoft Visual C++ 2015–2022.", "Microsoft Visual C++ 2015–2022 standard C++ library.", "Не удаляйте вручную.", "Do not delete manually.", RiskLevel::Caution),
    ("msvcp140_1.dll", "Visual C++ Runtime", "Visual C++ Runtime", "Дополнительный модуль C++ Runtime (2015–2022).", "Additional Visual C++ 2015–2022 runtime module.", "Не удаляйте вручную.", "Do not delete manually.", RiskLevel::Caution),
    ("concrt140.dll", "Visual C++ Runtime", "Visual C++ Runtime", "Среда многопоточного выполнения Microsoft Concurrency Runtime.", "Microsoft C++ Concurrency Runtime DLL.", "Не удаляйте вручную.", "Do not delete manually.", RiskLevel::Caution),
    ("mfc140u.dll", "Visual C++ Runtime", "Visual C++ Runtime", "Библиотека интерфейса Microsoft Foundation Classes (Unicode).", "Microsoft Foundation Classes (Unicode) UI library.", "Не удаляйте вручную.", "Do not delete manually.", RiskLevel::Caution),
    ("vcomp140.dll", "Visual C++ Runtime", "Visual C++ Runtime", "Поддержка параллельных вычислений OpenMP для C++ программ.", "Visual C++ OpenMP parallel runtime DLL.", "Не удаляйте вручную.", "Do not delete manually.", RiskLevel::Caution),
    ("msvcr120.dll", "Visual C++ Runtime", "Visual C++ Runtime", "Библиотека C из пакета Visual C++ 2013 (старые игры/ПО).", "Visual C++ 2013 C runtime library required by older apps/games.", "Не удаляйте вручную.", "Do not delete manually.", RiskLevel::Caution),
    ("msvcp120.dll", "Visual C++ Runtime", "Visual C++ Runtime", "Стандартная библиотека C++ из пакета Visual C++ 2013.", "Visual C++ 2013 C++ standard library.", "Не удаляйте вручную.", "Do not delete manually.", RiskLevel::Caution),
    ("msvcr100.dll", "Visual C++ Runtime", "Visual C++ Runtime", "Библиотека C из пакета Visual C++ 2010.", "Visual C++ 2010 C runtime library.", "Не удаляйте вручную.", "Do not delete manually.", RiskLevel::Caution),
    ("msvcp100.dll", "Visual C++ Runtime", "Visual C++ Runtime", "Стандартная библиотека C++ из пакета Visual C++ 2010.", "Visual C++ 2010 C++ standard library.", "Не удаляйте вручную.", "Do not delete manually.", RiskLevel::Caution),
    // Graphics / GPU / AI runtimes
    ("d3dcompiler_47.dll", "DirectX Shader Compiler", "DirectX Shader Compiler", "Компилятор HLSL-шейдеров Direct3D для игр, браузеров и Electron.", "Direct3D HLSL shader compiler used by games, browsers, and UI engines.", "Не удаляйте из папок Windows и программ.", "Leave intact inside Windows and app folders.", RiskLevel::Caution),
    ("xinput1_3.dll", "DirectX Input", "DirectX Input", "Поддержка геймпадов Xbox в старых DirectX 9 играх.", "Legacy Xbox controller input library for DirectX games.", "Не удаляйте вручную.", "Do not delete manually.", RiskLevel::Caution),
    ("xinput1_4.dll", "DirectX Input", "DirectX Input", "Современная системная библиотека поддержки геймпадов Xbox.", "Inbox Windows XInput library for Xbox controllers.", "Не удаляйте из системных каталогов.", "Do not delete from system directories.", RiskLevel::Danger),
    ("vulkan-1.dll", "Графика Vulkan", "Vulkan Loader", "Загрузчик графического API Vulkan для игр, эмуляторов и 3D-ПО.", "Vulkan API loader used by modern games, emulators, and 3D software.", "Не удаляйте — обновляется с драйвером видеокарты.", "Leave intact — managed by GPU driver installer.", RiskLevel::Caution),
    ("opencl.dll", "Вычисления OpenCL", "OpenCL ICD Loader", "Загрузчик OpenCL для ускорения задач на GPU и CPU.", "OpenCL Installable Client Driver loader for GPU compute.", "Не удаляйте вручную.", "Do not delete manually.", RiskLevel::Caution),
    ("nvngx_dlss.dll", "NVIDIA DLSS", "NVIDIA DLSS", "Модель апскейлинга изображений NVIDIA DLSS для поддерживаемых игр.", "NVIDIA DLSS AI upscaling library bundled with games.", "Не удаляйте из папки игры (сломает DLSS или проверку файлов).", "Do not remove from game folders.", RiskLevel::Caution),
    ("nvngx_dlssg.dll", "NVIDIA DLSS-G", "NVIDIA Frame Generation", "Модуль генерации кадров NVIDIA DLSS 3 Frame Generation.", "NVIDIA DLSS Frame Generation library.", "Не удаляйте из папки игры.", "Do not remove from game folders.", RiskLevel::Caution),
    ("nvcuda.dll", "NVIDIA CUDA", "NVIDIA CUDA Driver", "Основной драйвер вычислений CUDA для нейросетей и рендера.", "NVIDIA CUDA driver API library for AI and rendering.", "Управляется драйвером NVIDIA — не удаляйте.", "Managed by NVIDIA display driver — do not delete.", RiskLevel::Caution),
    ("nvapi64.dll", "NVIDIA API", "NVIDIA Driver API", "Интерфейс программного доступа к параметрам драйвера NVIDIA.", "NVIDIA GPU control and telemetry API library.", "Управляется драйвером NVIDIA.", "Managed by NVIDIA GPU driver.", RiskLevel::Caution),
    ("amd_ags_x64.dll", "AMD GPU Services", "AMD GPU Services", "Вспомогательная библиотека игр для оптимизации под видеокарты AMD.", "AMD GPU Services library bundled with PC games.", "Не удаляйте из папки игры.", "Keep inside game folder.", RiskLevel::Caution),
    ("atiadlxx.dll", "AMD Display Library", "AMD Display Library", "Библиотека управления параметрами и датчиками драйвера AMD.", "AMD Display Library for GPU telemetry and driver control.", "Управляется драйвером AMD.", "Managed by AMD driver.", RiskLevel::Caution),
    ("libxess.dll", "Intel XeSS", "Intel XeSS Upscaler", "Библиотека ИИ-апскейлинга Intel XeSS для игр.", "Intel XeSS AI upscaling runtime library.", "Не удаляйте из папки игры.", "Keep inside game folder.", RiskLevel::Caution),
    ("onnxruntime.dll", "AI / ONNX Runtime", "ONNX Runtime", "Движок выполнения нейросетевых моделей ONNX в приложениях и Windows.", "Microsoft ONNX Runtime inference engine for AI models.", "Не удаляйте из папок активных программ.", "Do not remove from active app folders.", RiskLevel::Caution),
    // Electron / Chromium / Frameworks
    ("libcef.dll", "Chromium Embedded", "CEF Browser Engine", "Встроенный движок браузера Chromium (Discord, Steam, лаунчеры, редакторы).", "Chromium Embedded Framework rendering engine used inside desktop apps.", "Не удаляйте — приложение перестанет открывать интерфейс.", "Do not delete — breaks the host app UI.", RiskLevel::Caution),
    ("chrome_elf.dll", "Chromium ELF", "Chromium Loader Helper", "Служебный загрузчик и перехватчик сбоев для Chromium/Electron.", "Early-loading helper and crash hook for Chromium/Electron apps.", "Не удаляйте отдельно от браузера или программы.", "Do not remove separately from its app.", RiskLevel::Caution),
    ("ffmpeg.dll", "Мультимедиа FFmpeg", "FFmpeg Media Engine", "Декодирование аудио и видео в Chromium, Electron, Discord и играх.", "FFmpeg audio/video codec library bundled with Electron/desktop apps.", "Не удаляйте из папок программ.", "Do not delete inside app directories.", RiskLevel::Caution),
    ("libegl.dll", "Графика ANGLE EGL", "ANGLE EGL Library", "Транслятор OpenGL ES → DirectX для Electron, браузеров и Qt.", "ANGLE EGL graphics layer used by Chromium, Electron, and Qt apps.", "Не удаляйте из папок программ.", "Do not delete inside app directories.", RiskLevel::Caution),
    ("libglesv2.dll", "Графика ANGLE GLES", "ANGLE GLESv2 Library", "Графический бэкенд OpenGL ES 2/3 (ANGLE) для UI и веб-движков.", "ANGLE OpenGL ES 2/3 graphics library for Chromium/Qt UI.", "Не удаляйте из папок программ.", "Do not delete inside app directories.", RiskLevel::Caution),
    ("vk_swiftshader.dll", "SwiftShader CPU Vulkan", "SwiftShader Renderer", "Программный рендерер Vulkan на процессоре (резервный режим Chromium).", "Software CPU Vulkan fallback renderer bundled with Chromium apps.", "Не удаляйте отдельно от программы.", "Do not remove separately from its app.", RiskLevel::Caution),
    ("webview2loader.dll", "Edge WebView2", "WebView2 Loader", "Загрузчик встроенного браузерного компонента Microsoft Edge WebView2.", "Loader DLL for embedded Microsoft Edge WebView2 UI controls.", "Не удаляйте из папок программ.", "Do not delete inside app directories.", RiskLevel::Caution),
    ("coreclr.dll", ".NET Runtime", ".NET CoreCLR", "Главный исполняемый движок приложений на .NET 5/6/7/8/9.", "Core Common Language Runtime engine for modern .NET apps.", "Не удаляйте вручную.", "Do not delete manually.", RiskLevel::Caution),
    ("hostfxr.dll", ".NET Host", ".NET Host Resolver", "Находит установленную версию рантайма .NET перед запуском приложения.", ".NET host resolver locating the required runtime version.", "Не удаляйте вручную.", "Do not delete manually.", RiskLevel::Caution),
    ("clr.dll", ".NET Framework", ".NET Framework CLR", "Среда выполнения классических приложений .NET Framework 4.x.", "Classic .NET Framework 4.x Common Language Runtime.", "Системный компонент Windows — не удаляйте.", "Windows system component — do not delete.", RiskLevel::Danger),
    ("jvm.dll", "Java Runtime", "Java Virtual Machine", "Виртуальная машина Java для запуска программ и игр (например, Minecraft).", "Java Virtual Machine runtime library.", "Не удаляйте из папки активного приложения/JDK.", "Keep inside active app/JDK directories.", RiskLevel::Caution),
    ("qt5core.dll", "Qt 5 Framework", "Qt 5 Core Library", "Базовая библиотека популярного UI-фреймворка Qt 5.", "Core runtime library of the Qt 5 GUI framework.", "Не удаляйте из папок программ.", "Do not delete inside app directories.", RiskLevel::Caution),
    ("qt6core.dll", "Qt 6 Framework", "Qt 6 Core Library", "Базовая библиотека современного UI-фреймворка Qt 6.", "Core runtime library of the Qt 6 GUI framework.", "Не удаляйте из папок программ.", "Do not delete inside app directories.", RiskLevel::Caution),
    ("sqlite3.dll", "База данных SQLite", "SQLite Engine", "Встроенная библиотека работы с локальными базами данных SQLite.", "Embedded SQLite database engine library.", "Не удаляйте из папок программ.", "Do not delete inside app directories.", RiskLevel::Caution),
    ("zlib1.dll", "Сжатие zlib", "zlib Compression Library", "Широко используемая библиотека сжатия данных DEFLATE.", "Common DEFLATE data compression library.", "Не удаляйте из папок программ.", "Do not delete inside app directories.", RiskLevel::Caution),
    ("sdl2.dll", "Библиотека SDL2", "Simple DirectMedia Layer 2", "Библиотека ввода, звука и окон для игр, эмуляторов и медиа-приложений.", "Cross-platform input, audio, and windowing library for games.", "Не удаляйте из папок игр и программ.", "Do not delete inside game/app folders.", RiskLevel::Caution),
    // Games & Anti-Cheat
    ("steam_api.dll", "Steamworks SDK", "Steamworks API (32-bit)", "Связывает 32-битную игру со Steam (облако, достижения, DRM).", "Steamworks API bridge for 32-bit games (achievements, cloud saves).", "Не удаляйте из папки игры.", "Do not delete from game folders.", RiskLevel::Caution),
    ("steam_api64.dll", "Steamworks SDK", "Steamworks API (64-bit)", "Связывает 64-битную игру со Steam (облако, достижения, сетевая игра).", "Steamworks API bridge for 64-bit games.", "Не удаляйте из папки игры.", "Do not delete from game folders.", RiskLevel::Caution),
    ("eossdk-win64-shipping.dll", "Epic Online Services", "Epic Online Services SDK", "Сетевая библиотека Epic Games (кроссплей, оверлей, лобби).", "Epic Online Services networking and overlay SDK.", "Не удаляйте из папки игры.", "Do not delete from game folders.", RiskLevel::Caution),
    ("galaxy64.dll", "GOG Galaxy SDK", "GOG Galaxy SDK", "Интеграция игры с достижениями и облачными сохранениями GOG.", "GOG Galaxy client integration DLL.", "Не удаляйте из папки игры.", "Do not delete from game folders.", RiskLevel::Caution),
    ("easyanticheat.sys", "Драйвер античита", "Easy Anti-Cheat Driver", "Драйвер уровня ядра античита Easy Anti-Cheat (используется онлайн-играми).", "Kernel-mode Easy Anti-Cheat driver for multiplayer games.", "Не удаляйте вручную — удаляйте вместе с игрой.", "Do not delete manually — remove via game uninstaller.", RiskLevel::Caution),
    ("easyanticheat_eos.sys", "Драйвер античита", "Easy Anti-Cheat EOS Driver", "Обновлённый драйвер ядра Easy Anti-Cheat (Epic Online Services).", "Updated EOS kernel-mode Easy Anti-Cheat driver.", "Не удаляйте вручную.", "Do not delete manually.", RiskLevel::Caution),
    ("bedaisy.sys", "Драйвер античита", "BattlEye Driver", "Драйвер уровня ядра античита BattlEye.", "Kernel-mode BattlEye anti-cheat driver.", "Не удаляйте вручную — штатно удаляется с играми.", "Do not delete manually — managed by BattlEye games.", RiskLevel::Caution),
    ("vgk.sys", "Драйвер античита", "Riot Vanguard Driver", "Загружаемый при старте Windows драйвер ядра античита Riot Vanguard.", "Boot-time Riot Vanguard kernel anti-cheat driver.", "Удаляйте только штатным деинсталлятором Riot Vanguard!", "Remove only via the official Riot Vanguard uninstaller!", RiskLevel::Caution),
    ("vgc.exe", "Служба античита", "Riot Vanguard Service", "Пользовательская служба античита Riot Vanguard.", "Riot Vanguard anti-cheat companion service executable.", "Удаляйте только штатно вместе с Valorant/LoL.", "Remove only via Riot Vanguard uninstaller.", RiskLevel::Caution),
    ("physxcommon_x64.dll", "NVIDIA PhysX", "NVIDIA PhysX Runtime", "Физический движок NVIDIA PhysX для 3D-игр.", "NVIDIA PhysX physics simulation library for PC games.", "Не удаляйте из папки игры.", "Keep inside game folder.", RiskLevel::Caution),
    ("fmod.dll", "Звуковой движок FMOD", "FMOD Audio Engine", "Аудиодвижок для музыки и пространственного звука в играх.", "FMOD interactive audio engine library used by games.", "Не удаляйте из папки игры.", "Keep inside game folder.", RiskLevel::Caution),
    ("fmodstudio.dll", "Звуковой движок FMOD", "FMOD Studio Engine", "Расширенный модуль адаптивного звука FMOD Studio в играх.", "FMOD Studio adaptive audio runtime for games.", "Не удаляйте из папки игры.", "Keep inside game folder.", RiskLevel::Caution),
    ("bink2w64.dll", "Видеодвижок Bink", "Bink Video 2 Codec", "Кодек воспроизведения игровых видеороликов RAD Game Tools Bink 2.", "RAD Bink 2 video playback library used in games.", "Не удаляйте из папки игры.", "Keep inside game folder.", RiskLevel::Caution),
    ("unityplayer.dll", "Движок Unity", "Unity Engine Player", "Главный исполняемый модуль 3D-движка Unity для игр и приложений.", "Core Unity game engine runtime library.", "Не удаляйте из папки игры.", "Keep inside game folder.", RiskLevel::Caution),
    ("gameassembly.dll", "Сборка Unity IL2CPP", "Unity IL2CPP Assembly", "Скомпилированная логика игры на Unity (IL2CPP).", "Compiled game logic library generated by Unity IL2CPP.", "Не удаляйте из папки игры.", "Keep inside game folder.", RiskLevel::Caution),
];

const KNOWN_FOLDERS: &[KbRow] = &[
    (
        "windows",
        "Операционная система",
        "Operating System",
        "Основная системная директория Windows: ядро, драйверы, библиотеки и службы.",
        "Core Windows operating system folder containing kernel, drivers, and services.",
        "Удаление заблокировано — система перестанет работать.",
        "Deletion is blocked — OS will stop booting.",
        RiskLevel::Danger,
    ),
    (
        "system32",
        "Системные файлы Windows",
        "Windows System32",
        "64-битные системные библиотеки, службы, утилиты командной строки и драйверы.",
        "64-bit core Windows DLLs, services, CLI utilities, and drivers.",
        "Критическая папка системы — ничего не удаляйте вручную.",
        "Critical OS folder — never delete files manually.",
        RiskLevel::Danger,
    ),
    (
        "syswow64",
        "32-битные библиотеки Windows",
        "Windows SysWOW64",
        "Системные DLL, необходимые для работы 32-битных программ и игр на 64-битной ОС.",
        "32-bit Windows libraries needed for 32-bit apps and games.",
        "Критическая папка системы — не удаляйте.",
        "Critical OS folder — do not delete.",
        RiskLevel::Danger,
    ),
    (
        "winsxs",
        "Хранилище компонентов Windows",
        "Windows Component Store",
        "Содержит компоненты ОС, обновления и резервные копии для отката и sfc /scannow.",
        "Stores OS components, updates, and side-by-side assemblies for servicing.",
        "Не удаляйте вручную! Сжимайте только штатной командой DISM /StartComponentCleanup.",
        "Never delete manually; shrink safely via DISM /StartComponentCleanup.",
        RiskLevel::Danger,
    ),
    (
        "installer",
        "Кэш установщиков MSI",
        "Windows Installer Cache",
        "Содержит .msi/.msp пакеты для обновления, восстановления и удаления установленных программ.",
        "Holds cached .msi/.msp packages needed to repair or uninstall programs.",
        "Удаление вручную сломает обновление и удаление программ (используйте безопасные утилиты).",
        "Manual deletion breaks repairing and uninstalling software.",
        RiskLevel::Danger,
    ),
    (
        "softwaredistribution",
        "Кэш Центра обновлений",
        "Windows Update Cache",
        "Скачанные пакеты обновлений Windows и журнал обновлений.",
        "Downloaded Windows Update packages and staging data.",
        "Очищайте только при остановленной службе wuauserv (через вкладку «Чистка»).",
        "Clear only while Windows Update service (wuauserv) is stopped.",
        RiskLevel::Caution,
    ),
    (
        "driverstore",
        "Хранилище драйверов",
        "Windows Driver Store",
        "Установленные пакеты драйверов видеокарт, чипсетов и периферии.",
        "Repository of installed GPU, chipset, and peripheral driver packages.",
        "Не удаляйте вручную! Старые драйверы убирайте через pnputil или вкладку «Чистка».",
        "Do not delete manually; remove old drivers via pnputil or Cleanup tab.",
        RiskLevel::Danger,
    ),
    (
        "filerepository",
        "Репозиторий драйверов",
        "Driver FileRepository",
        "Распакованные копии всех версий драйверов в DriverStore.",
        "Unpacked driver package versions stored inside DriverStore.",
        "Удаление активной версии сломает устройство (особенно GPU/сеть/диск).",
        "Deleting active drivers can break GPU, network, or storage.",
        RiskLevel::Danger,
    ),
    (
        "assembly",
        "Кэш .NET сборок (GAC)",
        ".NET Global Assembly Cache",
        "Общие системные библиотеки .NET Framework, нужные множеству программ.",
        "Shared .NET Framework assemblies used by desktop applications.",
        "Не удаляйте — перестанут запускаться программы на .NET.",
        "Do not delete — breaks .NET applications.",
        RiskLevel::Danger,
    ),
    (
        "serviceprofiles",
        "Профили служб Windows",
        "Windows Service Profiles",
        "Служебные профили LocalService и NetworkService (включая их Temp/AppData).",
        "Profiles for LocalService and NetworkService accounts (including temp/cache).",
        "Осторожно: проверьте содержимое, часто раздувается подпапка Temp.",
        "Caution: inspect inside — Temp subfolder can grow very large.",
        RiskLevel::Caution,
    ),
    (
        "prefetch",
        "Кэш предзагрузки",
        "Windows Prefetch",
        "Данные об ускорении запуска часто открываемых программ.",
        "Boot and application launch trace files speeding up startup.",
        "Безопасно очищать, но на время первый запуск программ станет чуть медленнее.",
        "Safe to clean; Windows gradually rebuilds it as apps launch.",
        RiskLevel::Safe,
    ),
    (
        "temp",
        "Временные файлы",
        "Temporary Files",
        "Рабочий мусор установщиков, браузеров, программ и архиваторов.",
        "Scratch space for installers, browsers, apps, and archivers.",
        "Безопасно очищать (занятые открытыми программами файлы просто пропустятся).",
        "Safe to clean (files held by running apps will be skipped).",
        RiskLevel::Safe,
    ),
    (
        "tmp",
        "Временные файлы",
        "Temporary Files",
        "Временное хранилище рабочих файлов программ и скриптов.",
        "Temporary scratch files created by apps and scripts.",
        "Обычно безопасно очищать после закрытия программ.",
        "Usually safe to clean when apps are closed.",
        RiskLevel::Safe,
    ),
    (
        "logs",
        "Журналы и логи",
        "Log Files",
        "Текстовые отчёты и диагностические записи системы или программ.",
        "Diagnostic logs produced by Windows or applications.",
        "Обычно безопасно удалять старые логи, если не расследуете сбой.",
        "Usually safe to clear old logs.",
        RiskLevel::Safe,
    ),
    (
        "minidump",
        "Минидампы BSOD",
        "BSOD Minidumps",
        "Компактные снимки последних синих экранов смерти.",
        "Small crash dumps captured during blue-screen errors.",
        "Безопасно удалять, если диагностика сбоев не требуется.",
        "Safe to delete if you no longer need crash analysis.",
        RiskLevel::Safe,
    ),
    (
        "system volume information",
        "Точки восстановления и VSS",
        "Restore Points & VSS",
        "Служебное хранилище теневых копий, точек восстановления и индекса NTFS.",
        "Hidden storage for Windows Restore Points and Volume Shadow Copies.",
        "Удаление заблокировано — освобождайте место через управление точками восстановления.",
        "Blocked — manage space via System Restore settings instead.",
        RiskLevel::Danger,
    ),
    (
        "recovery",
        "Среда восстановления",
        "Windows Recovery",
        "Образ восстановления WinRE (сброс ПК, безопасный режим, откат).",
        "Windows Recovery Environment image (reset, safe mode, repair).",
        "Удаление заблокировано — лишит систему встроенного восстановления.",
        "Deletion is blocked — breaks built-in recovery tools.",
        RiskLevel::Danger,
    ),
    (
        "boot",
        "Файлы загрузки",
        "Boot Folder",
        "Критически важные компоненты загрузки Windows.",
        "Critical Windows startup and boot loader files.",
        "Удаление заблокировано.",
        "Deletion is blocked.",
        RiskLevel::Danger,
    ),
    (
        "efi",
        "Раздел UEFI/EFI",
        "EFI Boot Folder",
        "Загрузчики Windows/Linux для материнских плат UEFI.",
        "UEFI operating system boot loaders.",
        "Удаление заблокировано.",
        "Deletion is blocked.",
        RiskLevel::Danger,
    ),
    (
        "$recycle.bin",
        "Системная Корзина",
        "Recycle Bin",
        "Хранилище удалённых файлов до их окончательной очистки.",
        "Holds deleted files until permanently emptied.",
        "Очищайте штатной командой «Очистить корзину», а не удалением самой папки.",
        "Empty via Recycle Bin instead of deleting the folder itself.",
        RiskLevel::Caution,
    ),
    (
        "$extend",
        "Служебные потоки NTFS",
        "NTFS Extended Metadata",
        "Внутренняя системная папка файловой системы NTFS (включая UsnJrnl и ObjId).",
        "Internal NTFS extended metadata folder (UsnJrnl, ObjId, Quota).",
        "Удаление заблокировано.",
        "Deletion is blocked.",
        RiskLevel::Danger,
    ),
    (
        "program files",
        "Установленные программы (x64)",
        "Installed Programs (x64)",
        "64-битные программы, установленные в Windows.",
        "64-bit installed applications.",
        "Лучше удалять через вкладку «Удаление программ», а не вручную.",
        "Use the Uninstall Apps tab instead of manual deletion.",
        RiskLevel::Caution,
    ),
    (
        "program files (x86)",
        "Установленные программы (x86)",
        "Installed Programs (x86)",
        "32-битные программы, игры и их общие компоненты.",
        "32-bit installed applications and shared libraries.",
        "Удаляйте программы через деинсталлятор, чтобы не оставлять хвосты.",
        "Remove apps via their uninstaller to avoid broken leftovers.",
        RiskLevel::Caution,
    ),
    (
        "programdata",
        "Общие данные программ",
        "Shared App Data",
        "Настройки, лицензии, антивирусные базы и кэши для всех пользователей.",
        "Shared configs, licenses, antivirus definitions, and caches.",
        "Проверяйте конкретные подпапки — не удаляйте целиком.",
        "Inspect individual subfolders; never wipe the whole directory.",
        RiskLevel::Caution,
    ),
    (
        "windowsapps",
        "Приложения Microsoft Store",
        "Microsoft Store Apps",
        "Защищённые пакеты приложений и игр из Microsoft Store / Xbox.",
        "Protected MSIX/UWP apps and Xbox games from Microsoft Store.",
        "Удаляйте только через Параметры Windows или вкладку «Удаление программ».",
        "Uninstall via Windows Settings or Uninstall Apps tab only.",
        RiskLevel::Danger,
    ),
    (
        "users",
        "Профили пользователей",
        "User Profiles",
        "Личные файлы, рабочие столы, загрузки и настройки всех учётных записей.",
        "Personal documents, desktops, downloads, and app configs for all accounts.",
        "Будьте осторожны — внутри ваши личные данные и профили.",
        "Be careful — contains personal files and account profiles.",
        RiskLevel::Caution,
    ),
    (
        "appdata",
        "Данные приложений",
        "Application Data",
        "Настройки программ, сохранения игр, профили браузеров и крупные кэши.",
        "App settings, game saves, browser profiles, and caches.",
        "Проверяйте подпапки по отдельности — здесь могут быть важные сохранения.",
        "Inspect subfolders individually — may hold important saves/settings.",
        RiskLevel::Caution,
    ),
    (
        "local",
        "Локальные данные приложений",
        "AppData Local",
        "Кэши, базы браузеров, временные файлы и локальные установки программ.",
        "Per-PC caches, browser data, temp folders, and local app installs.",
        "Часто содержит гигабайты безопасного кэша, но внутри бывают и профили программ.",
        "Often holds gigabytes of cache, alongside active app installations.",
        RiskLevel::Caution,
    ),
    (
        "roaming",
        "Переносимые настройки",
        "AppData Roaming",
        "Настройки, плагины и сохранения игр (Telegram, VS Code, Minecraft и др.).",
        "User settings, plugins, and game saves (Telegram, VS Code, games).",
        "Осторожно: удаление сбросит настройки или удалит сохранения.",
        "Caution: deleting resets configs or wipes game saves.",
        RiskLevel::Caution,
    ),
    (
        "locallow",
        "Низкопривилегированные данные",
        "AppData LocalLow",
        "Данные и кэши Unity-игр, браузеров и песочниц.",
        "Data and caches for Unity games, browsers, and sandboxed apps.",
        "Проверяйте содержимое — внутри бывают сохранения Unity-игр.",
        "Check contents first — may contain Unity game saves.",
        RiskLevel::Caution,
    ),
    (
        "downloads",
        "Загрузки",
        "Downloads",
        "Скачанные из браузера архивы, установщики и файлы.",
        "Files, installers, and archives downloaded by browsers.",
        "Безопасно удалять ненужные файлы после проверки.",
        "Safe to delete unwanted downloads after reviewing.",
        RiskLevel::Safe,
    ),
    (
        "documents",
        "Документы",
        "Documents",
        "Личные документы, проекты и сохранения большинства ПК-игр.",
        "Personal documents, projects, and most PC game saves.",
        "Внимательно проверяйте перед удалением — там часто лежат сохранения игр.",
        "Review carefully before deleting — often stores game saves.",
        RiskLevel::Caution,
    ),
    (
        "desktop",
        "Рабочий стол",
        "Desktop",
        "Файлы, папки и ярлыки на вашем рабочем столе.",
        "Files, folders, and shortcuts placed on your Desktop.",
        "Проверяйте содержимое перед удалением.",
        "Review contents before deleting.",
        RiskLevel::Caution,
    ),
    (
        "glcache",
        "Кэш шейдеров OpenGL",
        "OpenGL Shader Cache",
        "Скомпилированные шейдеры видеодрайвера NVIDIA/AMD для ускорения игр.",
        "Compiled GPU OpenGL shaders to prevent stuttering in games.",
        "Безопасно очищать — пересоберётся автоматически при запуске игр.",
        "Safe to clear — automatically rebuilt when games launch.",
        RiskLevel::Safe,
    ),
    (
        "dxcache",
        "Кэш шейдеров DirectX",
        "DirectX Shader Cache",
        "Скомпилированные шейдеры DirectX 11/12 для плавного запуска игр.",
        "Compiled DirectX 11/12 shaders accelerating game startup.",
        "Безопасно очищать — игры скомпилируют шейдеры заново при старте.",
        "Safe to clear — rebuilt automatically by games.",
        RiskLevel::Safe,
    ),
    (
        "nv_cache",
        "Кэш драйвера NVIDIA",
        "NVIDIA Shader Cache",
        "Скомпилированные шейдеры и служебный кэш видеодрайвера NVIDIA.",
        "Compiled shader cache stored by NVIDIA graphics driver.",
        "Безопасно очищать.",
        "Safe to clear.",
        RiskLevel::Safe,
    ),
    (
        "shadercache",
        "Кэш шейдеров",
        "Shader Cache",
        "Кэш шейдеров игр, лаунчеров или браузеров.",
        "Precompiled shader cache for games, launchers, or browsers.",
        "Безопасно очищать — при первом запуске будет краткая компиляция.",
        "Safe to clear; rebuilt automatically on next launch.",
        RiskLevel::Safe,
    ),
    (
        "d3dscache",
        "Кэш Direct3D Windows",
        "Direct3D Shader Cache",
        "Системный кэш скомпилированных шейдеров Direct3D.",
        "System-level Direct3D shader cache.",
        "Безопасно очищать.",
        "Safe to clear.",
        RiskLevel::Safe,
    ),
    (
        "crashdumps",
        "Дампы сбоев программ",
        "App Crash Dumps",
        "Файлы .dmp, сохранённые Windows после зависаний и вылетов программ.",
        "Crash dump (.dmp) files saved after application crashes.",
        "Безопасно удалять — нужны только разработчикам для отладки.",
        "Safe to delete — only useful for crash debugging.",
        RiskLevel::Safe,
    ),
    (
        "crashpad",
        "Отчёты о сбоях Chromium",
        "Crashpad Reports",
        "Логи и минидампы вылетов браузеров, Discord, Electron-приложений.",
        "Crash reports from Chromium browsers, Discord, and Electron apps.",
        "Безопасно очищать.",
        "Safe to clear.",
        RiskLevel::Safe,
    ),
    (
        "cache",
        "Кэш приложения",
        "Application Cache",
        "Временные копии картинок, скриптов и ответов сети для ускорения работы.",
        "Cached images, scripts, and web assets speeding up app loading.",
        "Обычно безопасно очищать (при закрытом приложении).",
        "Usually safe to clear while the app is closed.",
        RiskLevel::Safe,
    ),
    (
        "code cache",
        "Кэш JS/WASM кода",
        "Browser Code Cache",
        "Скомпилированный байткод сайтов в Chromium/Electron-браузерах.",
        "Compiled JavaScript/WASM bytecode cache for Chromium/Electron apps.",
        "Безопасно очищать — не трогает пароли, вкладки и закладки.",
        "Safe to clear — keeps logins, tabs, and bookmarks intact.",
        RiskLevel::Safe,
    ),
    (
        "gpucache",
        "Графический кэш",
        "GPU Cache",
        "Кэш видеоускорения интерфейса в Chromium/Electron-приложениях.",
        "GPU shader cache for Chromium/Electron interfaces.",
        "Безопасно очищать.",
        "Safe to clear.",
        RiskLevel::Safe,
    ),
    (
        "cache_data",
        "Данные кэша Chromium",
        "Chromium Cache Data",
        "Кэшированные веб-файлы, изображения и медиа из WebView/браузеров.",
        "Cached web files, images, and media from browsers/WebView2.",
        "Безопасно очищать.",
        "Safe to clear.",
        RiskLevel::Safe,
    ),
    (
        "steam",
        "Клиент и библиотека Steam",
        "Steam Client",
        "Установленные игры Steam, моды из Мастерской и кэш загрузок.",
        "Steam client, installed games, Workshop mods, and download cache.",
        "Удаляйте игры через сам Steam, чтобы не терять облачные сохранения и учёт.",
        "Uninstall games through Steam directly.",
        RiskLevel::Caution,
    ),
    (
        "steamapps",
        "Игры Steam",
        "Steam Games Library",
        "Основные файлы установленных игр и модов Steam (common, workshop).",
        "Installed Steam games and Workshop content.",
        "Удаляйте отдельные игры через клиент Steam.",
        "Manage installed games inside Steam.",
        RiskLevel::Caution,
    ),
    (
        "epic games",
        "Библиотека Epic Games",
        "Epic Games Library",
        "Установленные игры и кэш Epic Games Launcher.",
        "Installed games and assets from Epic Games Launcher.",
        "Удаляйте игры через Epic Games Launcher.",
        "Uninstall games via Epic Games Launcher.",
        RiskLevel::Caution,
    ),
    (
        "node_modules",
        "Зависимости Node.js",
        "Node.js Packages",
        "Тысячи скачанных npm-пакетов для JavaScript/TypeScript проекта.",
        "Downloaded npm packages for a JavaScript/TypeScript project.",
        "Безопасно удалять у старых проектов — восстанавливается командой npm install.",
        "Safe to delete for old projects; restore with npm install.",
        RiskLevel::Safe,
    ),
    (
        ".cargo",
        "Кэш пакетов Rust (Cargo)",
        "Rust Cargo Cache",
        "Скачанные исходники крейтов, индекс crates.io и утилиты Rust.",
        "Downloaded Rust crates cache, registry index, and installed tools.",
        "Безопасно чистить подпапку registry/cache; bin лучше оставить.",
        "registry/cache is safe to clean; keep bin folder.",
        RiskLevel::Caution,
    ),
    (
        ".rustup",
        "Тулчейны Rust",
        "Rust Toolchains",
        "Установленные версии компилятора Rust (stable/nightly) и стандартные библиотеки.",
        "Installed Rust compiler toolchains and targets.",
        "Осторожно: удаляйте старые версии командой rustup toolchain uninstall.",
        "Remove unused toolchains via rustup toolchain uninstall.",
        RiskLevel::Caution,
    ),
    (
        ".gradle",
        "Кэш сборки Gradle",
        "Gradle Build Cache",
        "Скачанные Java/Kotlin/Android зависимости и артефакты сборок.",
        "Cached Java/Kotlin/Android dependencies and build artifacts.",
        "Папку caches можно безопасно удалить — Gradle перекачает нужное при сборке.",
        "caches subfolder is safe to clean; re-downloaded on next build.",
        RiskLevel::Safe,
    ),
    (
        ".m2",
        "Репозиторий Maven",
        "Maven Repository",
        "Локальный кэш Java-библиотек (.jar), загруженных Maven.",
        "Local cache of downloaded Java (.jar) dependencies.",
        "Безопасно очищать — нужные библиотеки скачаются заново.",
        "Safe to clean; dependencies re-download when building.",
        RiskLevel::Safe,
    ),
    (
        ".nuget",
        "Кэш пакетов NuGet",
        "NuGet Package Cache",
        "Локальный кэш библиотек для .NET/C# проектов.",
        "Cached .NET/C# packages downloaded by NuGet.",
        "Безопасно очищать командой dotnet nuget locals all --clear.",
        "Safe to clear via dotnet nuget locals all --clear.",
        RiskLevel::Safe,
    ),
    (
        "target",
        "Артефакты сборки Rust/Java",
        "Build Output Directory",
        "Временные скомпилированные файлы проектов (особенно debug-сборки Rust).",
        "Compiled intermediate build artifacts (especially large Rust debug outputs).",
        "Обычно безопасно удалять у неактивных проектов — пересоберётся заново.",
        "Usually safe to remove for inactive projects (rebuilt on demand).",
        RiskLevel::Safe,
    ),
    (
        "__pycache__",
        "Кэш байткода Python",
        "Python Bytecode Cache",
        "Предкомпилированные .pyc файлы для ускорения импорта модулей Python.",
        "Compiled .pyc bytecode files speeding up Python imports.",
        "Полностью безопасно удалять.",
        "Completely safe to delete.",
        RiskLevel::Safe,
    ),
    (
        ".venv",
        "Виртуальное окружение Python",
        "Python Virtual Environment",
        "Изолированная папка с интерпретатором и библиотеками pip для проекта.",
        "Isolated Python interpreter and pip libraries for a project.",
        "Безопасно удалять только если проект больше не используется (или есть requirements.txt).",
        "Safe only for unused projects or when requirements.txt exists.",
        RiskLevel::Caution,
    ),
    (
        "venv",
        "Виртуальное окружение Python",
        "Python Virtual Environment",
        "Изолированные библиотеки pip для Python-проекта.",
        "Isolated pip libraries for a Python project.",
        "Проверьте, нужен ли проект, перед удалением.",
        "Confirm the project is no longer needed before deleting.",
        RiskLevel::Caution,
    ),
    (
        "comfyui",
        "Нейросети ComfyUI",
        "ComfyUI Workspace",
        "Локальная установка ComfyUI с моделями, узлами (custom_nodes) и результатами генерации.",
        "Local ComfyUI installation containing AI models, custom nodes, and outputs.",
        "Осторожно: внутри хранятся крупные модели (models) и ваши картинки (output).",
        "Caution: contains multi-GB models and generated images.",
        RiskLevel::Caution,
    ),
    (
        "huggingface",
        "Кэш моделей Hugging Face",
        "Hugging Face Model Cache",
        "Скачанные веса нейросетей и токенайзеры (hub/cache).",
        "Downloaded AI model weights and tokenizers.",
        "Можно удалять неиспользуемые модели — нужные скачаются повторно.",
        "Unused models can be safely deleted and re-downloaded later.",
        RiskLevel::Caution,
    ),
    (
        "ollama",
        "Модели Ollama",
        "Ollama Local LLMs",
        "Локально загруженные языковые модели (LLM) для Ollama.",
        "Locally stored large language models for Ollama.",
        "Удаляйте ненужные модели командой ollama rm <имя>.",
        "Remove unused models via ollama rm <name>.",
        RiskLevel::Caution,
    ),
    (
        "discord",
        "Данные и кэш Discord",
        "Discord App Data",
        "Файлы приложения, медиа-кэш, старые версии обновлений и настройки Discord.",
        "Discord application files, media cache, and update packages.",
        "Кэш чистить безопасно, настройки лучше оставить.",
        "Caches are safe to clean; keep settings subfolders.",
        RiskLevel::Caution,
    ),
    (
        "telegram desktop",
        "Данные Telegram",
        "Telegram Desktop Data",
        "Кэш фото/видео и папка сессии tdata (вход в аккаунт!).",
        "Telegram media cache and tdata login session folder.",
        "Осторожно: не удаляйте папку tdata, иначе разлогинит из аккаунта!",
        "Caution: do NOT delete tdata or you will be signed out!",
        RiskLevel::Caution,
    ),
    (
        "onedrive",
        "Облако Microsoft OneDrive",
        "Microsoft OneDrive",
        "Синхронизированные файлы (облачные заглушки отображаются как 0 Б на диске).",
        "Synced cloud files (online-only placeholders count as 0 B on disk).",
        "Осторожно: удаление синхронизирует удаление в облаке! Используйте «Освободить место».",
        "Deleting synced files also removes them from the cloud!",
        RiskLevel::Caution,
    ),
    (
        "nvidia",
        "Данные NVIDIA",
        "NVIDIA Data",
        "Установщики драйверов, кэши шейдеров, GeForce/NVIDIA App и логи.",
        "Driver installers, shader caches, NVIDIA App data, and logs.",
        "Кэши и старые распакованные установщики чистить безопасно.",
        "Old extracted installers and caches are safe to clean.",
        RiskLevel::Caution,
    ),
    (
        "amd",
        "Данные AMD",
        "AMD Data",
        "Распакованные установщики драйверов Radeon/Chipset и кэши.",
        "Extracted AMD Radeon/Chipset driver installers and caches.",
        "Старые папки Packages/Install можно безопасно удалить после установки драйвера.",
        "Extracted installer folders can be safely removed after driver setup.",
        RiskLevel::Caution,
    ),
];

const EXTENSIONS: &[KbRow] = &[
    // System / Executables
    ("exe", "Исполняемая программа", "Executable", "Приложение или установщик Windows (PE-бинарник).", "Windows application or installer binary (PE format).", "Системные и нужные программы удаляйте через деинсталлятор.", "Remove installed apps via their uninstaller.", RiskLevel::Caution),
    ("dll", "Динамическая библиотека", "Dynamic Library", "Файл общего кода, который загружают программы и службы Windows.", "Shared library loaded by Windows and applications.", "Не удаляйте отдельные DLL вручную — программы перестанут запускаться.", "Do not delete individual DLLs manually.", RiskLevel::Danger),
    ("sys", "Драйвер / файл системы", "System Driver", "Драйвер ядра Windows или компонент ОС.", "Kernel-mode driver or low-level Windows system file.", "Критически важно для стабильности и загрузки ОС — не трогать.", "Critical for boot and hardware stability — do not touch.", RiskLevel::Danger),
    ("drv", "Драйвер устройства", "Device Driver", "Драйвер оборудования (чаще устаревших или аудио/принтерных модулей).", "Legacy or device driver binary.", "Не удаляйте вручную.", "Do not delete manually.", RiskLevel::Danger),
    ("ocx", "Элемент ActiveX", "ActiveX Control", "Встраиваемый модуль интерфейса для классических программ Windows.", "Embedded UI component for classic Windows apps.", "Не удаляйте вручную — может сломать старое ПО.", "Do not remove manually.", RiskLevel::Danger),
    ("cpl", "Панель управления", "Control Panel Applet", "Модуль встроенной классической Панели управления Windows.", "Classic Windows Control Panel module.", "Системный компонент — не удалять.", "System component — do not delete.", RiskLevel::Danger),
    ("scr", "Заставка / бинарник", "Screensaver", "Исполняемый файл заставки экрана Windows (аналог .exe).", "Windows screensaver executable (PE format).", "Внимание: иногда маскирует вредоносные файлы — проверяйте подпись.", "Sometimes abused by malware — verify signature if unknown.", RiskLevel::Caution),
    ("msi", "Установщик MSI", "Windows Installer", "Пакет установки Microsoft Windows Installer.", "Microsoft Windows Installer package.", "В C:\\Windows\\Installer не трогать! В «Загрузках» можно удалять.", "Never touch inside Windows\\Installer; safe in Downloads.", RiskLevel::Caution),
    ("msix", "Пакет приложения", "MSIX Package", "Современный подписанный пакет установки для Windows 10/11.", "Modern signed Windows 10/11 app package.", "Установщик из «Загрузок» можно безопасно удалить после установки.", "Installer copies in Downloads are safe to delete after setup.", RiskLevel::Safe),
    ("appx", "Пакет Microsoft Store", "AppX Package", "Установочный пакет приложения UWP / Microsoft Store.", "UWP / Microsoft Store installation package.", "Установщик из «Загрузок» можно удалить после установки.", "Downloaded installer copies are safe to remove.", RiskLevel::Safe),
    ("msp", "Патч установщика", "MSI Patch", "Файл обновления для установленного пакета Windows Installer.", "Update patch for an existing MSI installation.", "Не удаляйте из системного кэша Windows\\Installer.", "Do not delete from Windows\\Installer cache.", RiskLevel::Danger),
    ("inf", "Сведения о драйвере", "Driver Setup Info", "Текстовый сценарий установки драйвера Windows.", "Driver installation descriptor file.", "Системный файл драйвера — не удалять.", "System driver descriptor — do not delete.", RiskLevel::Danger),
    ("cat", "Каталог подписи", "Security Catalog", "Файл цифровой подписи, подтверждающий подлинность драйвера или пакета ОС.", "Digital signature catalog verifying drivers or OS packages.", "Не удаляйте — нарушит проверку подлинности драйверов.", "Do not delete — breaks signature verification.", RiskLevel::Danger),
    ("mui", "Языковой ресурс", "Language Resource", "Переводы интерфейса Windows (кнопки, меню, диалоги).", "Localized Windows UI strings and dialogs.", "Системный компонент — не удалять.", "System component — do not delete.", RiskLevel::Danger),
    ("mum", "Манифест обновления", "Update Manifest", "Описание установленного обновления компонента Windows (CBS).", "Windows servicing package manifest.", "Не удаляйте — сломает Центр обновлений и DISM.", "Do not delete — breaks Windows Update and DISM.", RiskLevel::Danger),
    ("manifest", "Манифест сборки", "Assembly Manifest", "XML-описание версий и зависимостей библиотек Windows/WinSxS.", "XML dependency metadata for Windows/WinSxS assemblies.", "Служебный файл — не трогать.", "System metadata — leave alone.", RiskLevel::Danger),
    ("bat", "Командный скрипт", "Batch Script", "Сценарий командной строки Windows (cmd.exe).", "Windows Command Prompt script.", "Проверяйте содержимое перед запуском или удалением.", "Inspect before running or deleting.", RiskLevel::Caution),
    ("cmd", "Командный скрипт", "Command Script", "Сценарий командной строки Windows (cmd.exe).", "Windows Command Prompt script.", "Проверяйте содержимое перед запуском.", "Inspect contents before running.", RiskLevel::Caution),
    ("ps1", "Скрипт PowerShell", "PowerShell Script", "Сценарий автоматизации Microsoft PowerShell.", "Microsoft PowerShell automation script.", "Не запускайте незнакомые .ps1 скрипты.", "Do not run untrusted .ps1 scripts.", RiskLevel::Caution),
    ("vbs", "Скрипт VBScript", "VBScript File", "Устаревший скрипт автоматизации Windows Script Host.", "Legacy Windows Script Host script.", "Иногда используется вредоносным ПО — будьте внимательны.", "Sometimes used by malware — inspect carefully.", RiskLevel::Caution),
    ("reg", "Файл реестра", "Registry File", "Экспортированные настройки или твики реестра Windows.", "Exported Windows registry entries.", "Безопасно удалять, если изменения уже внесены или не нужны.", "Safe to delete if no longer needed.", RiskLevel::Safe),
    ("lnk", "Ярлык Windows", "Shortcut", "Ссылка на программу, папку или документ (сам файл не занимает место).", "Link pointing to a target file or folder.", "Безопасно удалять неработающие ярлыки.", "Safe to remove broken shortcuts.", RiskLevel::Safe),

    // Dumps / Logs / Temp
    ("dmp", "Дамп памяти", "Memory Dump", "Снимок состояния памяти после сбоя программы или Windows (BSOD).", "Memory snapshot saved after an app or OS crash.", "Безопасно удалять, если отладка сбоя не нужна.", "Safe to delete unless debugging a crash.", RiskLevel::Safe),
    ("mdmp", "Минидамп сбоя", "Minidump", "Компактный отчёт о падении игры или программы.", "Compact crash report created by games or apps.", "Безопасно удалять.", "Safe to delete.", RiskLevel::Safe),
    ("etl", "Лог трассировки", "Event Trace Log", "Бинарный журнал производительности и диагностики Windows.", "Binary Windows performance and diagnostic trace log.", "Обычно безопасно удалять старые логи вне активной диагностики.", "Usually safe to delete old trace logs.", RiskLevel::Safe),
    ("evtx", "Журнал событий", "Windows Event Log", "Записи системного Просмотра событий (ошибки, входы, службы).", "Windows Event Viewer log database.", "Очищайте штатно через Просмотр событий, а не вручную.", "Clear via Event Viewer instead of manual deletion.", RiskLevel::Caution),
    ("log", "Текстовый лог", "Log File", "Журнал работы программы, установщика или службы.", "Plain-text diagnostic log file.", "Обычно безопасно удалять.", "Usually safe to delete.", RiskLevel::Safe),
    ("tmp", "Временный файл", "Temporary File", "Временные данные, созданные системой или приложением.", "Temporary scratch file created by an app or OS.", "Безопасно удалять, если не заблокирован работающей программой.", "Safe to delete if not locked by a running app.", RiskLevel::Safe),
    ("temp", "Временный файл", "Temporary File", "Временный служебный файл приложения.", "Temporary application scratch file.", "Безопасно удалять.", "Safe to delete.", RiskLevel::Safe),
    ("bak", "Резервная копия", "Backup File", "Автоматическая резервная копия документа, конфига или базы.", "Backup copy of a document, config, or database.", "Удаляйте только если уверены, что свежий оригинал в порядке.", "Delete only once you confirm the original is intact.", RiskLevel::Caution),
    ("old", "Устаревшая копия", "Old File Backup", "Старая версия файла, оставленная после обновления.", "Previous file version kept after an update.", "Обычно безопасно удалять после проверки работы программы.", "Usually safe to remove after verifying the update.", RiskLevel::Safe),
    ("cache", "Файл кэша", "Cache File", "Кэшированные данные для ускорения повторной загрузки.", "Cached data for faster reloading.", "Обычно безопасно удалять.", "Usually safe to delete.", RiskLevel::Safe),
    ("part", "Недокачанный файл", "Partial Download", "Незавершённая загрузка браузера или менеджера закачек.", "Incomplete download left by a browser or downloader.", "Безопасно удалять, если загрузка отменена.", "Safe to delete if the download was cancelled.", RiskLevel::Safe),
    ("crdownload", "Недокачанный файл Chrome", "Partial Chrome Download", "Временный файл незавершённой загрузки Chromium/Chrome/Edge.", "In-progress or aborted Chromium/Chrome/Edge download.", "Безопасно удалять, если загрузка остановлена.", "Safe to remove if not actively downloading.", RiskLevel::Safe),

    // Virtual Disks / Images
    ("iso", "Образ диска ISO", "ISO Disc Image", "Точный образ установочного диска Windows, Linux, игры или CD/DVD.", "Optical disc image (OS installer, game, or backup).", "Если образ уже записан или не нужен — безопасно удалять.", "Safe to delete if no longer needed.", RiskLevel::Safe),
    ("img", "Образ диска/флешки", "Disk Image", "Сырой образ носителя, прошивки или установочного диска.", "Raw disk, firmware, or media image.", "Проверьте содержимое перед удалением.", "Confirm contents before deleting.", RiskLevel::Caution),
    ("vhd", "Виртуальный диск VHD", "Virtual Hard Disk", "Файл виртуального жёсткого диска Hyper-V / VirtualPC.", "Virtual machine disk image (Hyper-V).", "Внутри может быть целая ОС или важные файлы!", "May hold an entire VM or important data!", RiskLevel::Caution),
    ("vhdx", "Виртуальный диск VHDX", "Virtual Hard Disk", "Образ диска виртуальной машины, WSL2 или Docker Desktop.", "Virtual disk for Hyper-V, WSL2, or Docker.", "Удаление уничтожит все данные внутри виртуальной машины/WSL2.", "Deleting destroys all data inside the VM/WSL2.", RiskLevel::Caution),
    ("vmdk", "Диск VMware", "VMware Virtual Disk", "Файл виртуального жёсткого диска VMware.", "Virtual disk used by VMware.", "Проверьте, не используется ли виртуальной машиной.", "Verify no VM depends on it before deleting.", RiskLevel::Caution),
    ("vdi", "Диск VirtualBox", "VirtualBox Disk", "Образ диска виртуальной машины Oracle VirtualBox.", "Virtual disk image for Oracle VirtualBox.", "Внутри хранятся данные виртуальной машины.", "Contains virtual machine data.", RiskLevel::Caution),
    ("qcow2", "Диск QEMU/KVM", "QEMU Virtual Disk", "Образ виртуального диска QEMU/KVM.", "Virtual disk image for QEMU/KVM.", "Внутри хранятся данные виртуальной машины.", "Contains virtual machine data.", RiskLevel::Caution),
    ("wim", "Образ Windows WIM", "Windows Imaging Format", "Сжатый образ операционной системы (установщик или Recovery).", "Compressed Windows OS image used by setup or recovery.", "Системный образ восстановления трогать нельзя; в «Загрузках» — можно.", "Keep inside Recovery; old copies in Downloads are safe.", RiskLevel::Caution),
    ("esd", "Сжатый образ Windows", "Electronic Software Download", "Сильно сжатый образ установки Windows из Microsoft.", "Heavily compressed Windows installation image.", "Обычно безопасен вне папок восстановления.", "Usually safe if outside Recovery folders.", RiskLevel::Caution),
    ("dmg", "Образ диска macOS", "macOS Disk Image", "Установочный образ программ для macOS.", "macOS installer disk image.", "На Windows не используется — можно удалять, если не храните для Mac.", "Unused on Windows — safe to remove if unneeded.", RiskLevel::Safe),
    ("bin", "Бинарный файл", "Binary Data", "Сырые двоичные данные: ресурсы игры, кэш, прошивка или часть установщика.", "Raw binary data: game assets, cache, firmware, or installer data.", "Зависит от папки — проверьте путь перед удалением.", "Context-dependent — check the parent folder first.", RiskLevel::Caution),
    ("tib", "Резервная копия Acronis", "Acronis Backup", "Архив/образ диска, созданный программой Acronis True Image.", "System or disk backup created by Acronis.", "Удаляйте только если уверены, что есть более свежая копия.", "Keep unless superseded by a newer backup.", RiskLevel::Caution),

    // AI / ML Models
    ("safetensors", "Модель нейросети", "AI Model (SafeTensors)", "Безопасный формат хранения весов ИИ-моделей (Stable Diffusion, FLUX, LLM).", "Safe tensor format storing AI model weights (SD, FLUX, LLM).", "Неиспользуемые модели можно удалять — занимают гигабайты.", "Unused models can be deleted to reclaim gigabytes.", RiskLevel::Safe),
    ("gguf", "Квантованная LLM", "AI Model (GGUF)", "Сжатая локальная языковая модель для llama.cpp / LM Studio / Ollama.", "Quantized local LLM weights for llama.cpp / Ollama / LM Studio.", "Можно удалять неиспользуемые модели.", "Unused models can be safely deleted.", RiskLevel::Safe),
    ("ggml", "Модель нейросети (GGML)", "AI Model (GGML)", "Устаревший формат локальных ИИ-моделей (предшественник GGUF).", "Legacy quantized AI model format.", "Можно удалять, если перешли на GGUF.", "Safe to delete if unused.", RiskLevel::Safe),
    ("ckpt", "Чекпоинт нейросети", "AI Checkpoint", "Веса нейросети в формате PyTorch pickle (загружайте только из проверенных источников!).", "PyTorch model checkpoint (can execute pickle code — trust source).", "Осторожно при открытии из неизвестных источников; старые безопасно удалять.", "Use caution with untrusted .ckpt files; old ones are safe to delete.", RiskLevel::Caution),
    ("pt", "Модель PyTorch", "PyTorch Model", "Сохранённые веса или граф нейросети PyTorch.", "Saved PyTorch model or tensor file.", "Неиспользуемые модели безопасно удалять.", "Safe to delete if no longer needed.", RiskLevel::Safe),
    ("pth", "Веса PyTorch", "PyTorch Weights", "Файл весов обученной нейросети (PyTorch / RVC / TTS).", "Trained PyTorch neural network weights.", "Неиспользуемые модели безопасно удалять.", "Safe to delete if unused.", RiskLevel::Safe),
    ("onnx", "Модель ONNX", "ONNX Model", "Универсальный формат нейросетей для быстрого запуска на CPU/GPU.", "Cross-platform ONNX neural network model.", "Часто лежит внутри программ (ИИ-фильтры, апскейлеры) — не трогать внутри Program Files.", "Often bundled inside apps — do not delete inside Program Files.", RiskLevel::Caution),
    ("h5", "Данные HDF5 / Keras", "HDF5 Dataset / Model", "Научный датасет или веса нейросети Keras/TensorFlow.", "Scientific dataset or Keras/TensorFlow model weights.", "Проверьте принадлежность перед удалением.", "Check parent folder before removing.", RiskLevel::Caution),
    ("pkl", "Объект Python Pickle", "Python Pickle File", "Сериализованный объект Python или старая модель ML.", "Serialized Python object or ML model.", "Не загружайте из недоверенных источников.", "Do not unpickle untrusted files.", RiskLevel::Caution),
    ("parquet", "Колоночная таблица", "Apache Parquet", "Сжатый датасет для аналитики и обучения ИИ.", "Columnar dataset format used for analytics and ML.", "Зависит от проекта.", "Depends on the owning project.", RiskLevel::Safe),
    ("npy", "Массив NumPy", "NumPy Array", "Сохранённые числовые данные Python NumPy.", "Saved NumPy numerical array.", "Обычно промежуточные данные скриптов.", "Usually intermediate script/ML data.", RiskLevel::Safe),

    // Game Packages
    ("pak", "Архив ресурсов игры", "Game PAK Archive", "Упакованные текстуры, звуки, уровни и модели (Unreal Engine, игры).", "Packed game assets (textures, audio, maps) for Unreal/games.", "Не удаляйте из папки с установленной игрой — игра сломается.", "Do not delete inside installed game folders.", RiskLevel::Caution),
    ("ucas", "Контейнер Unreal Engine 5", "UE5 IoStore Container", "Сжатые ассеты современных игр на Unreal Engine 5.", "Compressed asset container for Unreal Engine 5 games.", "Не трогайте, пока игра установлена.", "Do not delete while the game is installed.", RiskLevel::Caution),
    ("utoc", "Индекс Unreal Engine 5", "UE5 IoStore Index", "Оглавление для контейнера ресурсов .ucas.", "Index table paired with a .ucas UE5 asset file.", "Не трогайте без удаления всей игры.", "Do not delete separately from the game.", RiskLevel::Caution),
    ("vpk", "Архив Valve (Source)", "Valve Pak Archive", "Ресурсы игр Source/Source 2 (CS2, Dota 2, Half-Life, Portal).", "Game asset package for Valve Source/Source 2 games.", "Удаляйте только вместе с игрой через Steam.", "Remove only by uninstalling the game in Steam.", RiskLevel::Caution),
    ("rpf", "Архив Rockstar Games", "Rockstar RPF Archive", "Ресурсы игр GTA V / Red Dead Redemption 2.", "Asset archive for Rockstar games (GTA V, RDR2).", "Не удаляйте вручную.", "Do not delete manually.", RiskLevel::Caution),
    ("bsa", "Архив Bethesda", "Bethesda Archive", "Текстуры, скрипты и звуки Skyrim/Fallout/Oblivion.", "Asset archive for Bethesda games.", "Удаление сломает игру или моды.", "Deleting breaks the game or mods.", RiskLevel::Caution),
    ("ba2", "Архив Bethesda (FO4/SF)", "Bethesda BA2 Archive", "Упакованные ресурсы Fallout 4 / Starfield.", "Asset archive for Fallout 4 / Starfield.", "Не удаляйте вручную.", "Do not delete manually.", RiskLevel::Caution),
    ("pck", "Звуковой пакет Wwise", "Wwise Sound Bank", "Сжатые звуки, музыка и озвучка в играх.", "Game audio/voiceover bank (Wwise/Godot).", "Не удаляйте из папки игры.", "Do not delete inside a game directory.", RiskLevel::Caution),
    ("wad", "Архив ресурсов", "WAD Asset File", "Упакованные ресурсы игр (Doom, League of Legends и др.).", "Packed game data archive.", "Не удаляйте из папки игры.", "Do not delete inside a game directory.", RiskLevel::Caution),
    ("assets", "Ресурсы Unity", "Unity Assets File", "Уровни, модели и текстуры игр на движке Unity.", "Asset bundle for Unity engine games.", "Не удаляйте из папки игры.", "Do not delete inside a game directory.", RiskLevel::Caution),
    ("unity3d", "Сборка Unity", "Unity3D Package", "Упакованная сцена или ассеты Unity.", "Bundled Unity engine assets or scene.", "Не удаляйте из папки игры.", "Do not delete inside a game directory.", RiskLevel::Caution),
    ("uasset", "Ассет Unreal Engine", "Unreal Asset", "Отдельная текстура, материал или чертёж Unreal Engine.", "Individual Unreal Engine asset file.", "Не трогайте внутри проектов или установленных игр.", "Do not touch inside active projects or games.", RiskLevel::Caution),
    ("bik", "Игровое видео (Bink)", "Bink Video", "Видеоролики заставок и катсцен в играх.", "Cutscene video encoded with Bink Video.", "Не удаляйте из игры, иначе возможны вылеты на заставках.", "Do not remove from games or cutscenes may crash.", RiskLevel::Caution),
    ("bk2", "Игровое видео (Bink 2)", "Bink 2 Video", "Высококачественные катсцены современных игр.", "Modern Bink 2 game cutscene video.", "Не удаляйте из папки установленной игры.", "Do not remove from installed games.", RiskLevel::Caution),
    ("sav", "Сохранение игры", "Game Save File", "Прогресс прохождения игры.", "Saved game progress.", "Осторожно: удаление безвозвратно сотрёт прогресс!", "Caution: deleting permanently erases game progress!", RiskLevel::Caution),

    // Archives
    ("zip", "Архив ZIP", "ZIP Archive", "Сжатая папка с файлами.", "Compressed file archive.", "Безопасно удалять, если содержимое уже распаковано.", "Safe to delete if contents are extracted.", RiskLevel::Safe),
    ("rar", "Архив RAR", "RAR Archive", "Сжатый архив WinRAR.", "WinRAR compressed archive.", "Проверьте, распакованы ли нужные файлы.", "Check whether contents were extracted first.", RiskLevel::Safe),
    ("7z", "Архив 7-Zip", "7-Zip Archive", "Высокосжатый архив формата 7-Zip.", "High-compression 7-Zip archive.", "Проверьте, распакованы ли нужные файлы.", "Verify contents are backed up or extracted.", RiskLevel::Safe),
    ("tar", "Контейнер TAR", "TAR Archive", "Несжатый архив файлов (часто из Linux/SDK).", "Uncompressed tape archive container.", "Безопасно удалять, если не нужен.", "Safe to delete if unneeded.", RiskLevel::Safe),
    ("gz", "Сжатие Gzip", "Gzip File", "Файл, сжатый алгоритмом gzip (логи, пакеты, архивы).", "Gzip-compressed file or tarball.", "Обычно безопасно удалять старые архивы/логи.", "Usually safe to delete old archives.", RiskLevel::Safe),
    ("bz2", "Сжатие Bzip2", "Bzip2 Archive", "Сжатый файл или архив bzip2.", "Bzip2-compressed archive.", "Безопасно удалять, если не нужен.", "Safe to delete if unneeded.", RiskLevel::Safe),
    ("xz", "Сжатие XZ", "XZ Archive", "Сильно сжатый файл LZMA2/XZ.", "High-ratio LZMA2/XZ archive.", "Безопасно удалять, если не нужен.", "Safe to delete if unneeded.", RiskLevel::Safe),
    ("zst", "Архив Zstandard", "Zstd Archive", "Быстросжатый архив Zstd (пакеты, кэши, снимки диска).", "Fast Zstandard compressed archive or snapshot.", "Проверьте папку перед удалением.", "Check the folder before removing.", RiskLevel::Safe),
    ("cab", "Архив Windows CAB", "Cabinet Archive", "Внутренний архив установщиков, обновлений и драйверов Windows.", "Windows installer, update, or driver archive.", "Не удаляйте внутри C:\\Windows и программ.", "Do not delete inside C:\\Windows or installed apps.", RiskLevel::Caution),
    ("jar", "Пакет Java (JAR)", "Java Archive", "Библиотека, программа или мод на Java (Minecraft и др.).", "Java library, application, or mod archive.", "Не удаляйте из папок установленных программ или сборок игр.", "Do not remove from apps or game mod folders.", RiskLevel::Caution),
    ("apk", "Пакет Android", "Android Package", "Установщик приложения для Android.", "Android application installer.", "На Windows можно безопасно удалять, если не храните копию.", "Safe to delete if no longer needed.", RiskLevel::Safe),
    ("nupkg", "Пакет NuGet", "NuGet Package", "Архив библиотеки .NET/C#.", ".NET/C# NuGet package archive.", "В кэше безопасно чистить — перекачается при сборке.", "Safe to clear from package caches.", RiskLevel::Safe),
    ("whl", "Пакет Python Wheel", "Python Wheel", "Готовый установочный архив библиотеки Python.", "Prebuilt Python library installer archive.", "В кэше pip безопасно очищать.", "Safe to clear from pip cache.", RiskLevel::Safe),
    ("vsix", "Расширение VS / VS Code", "Visual Studio Extension", "Упакованный плагин для Visual Studio или VS Code.", "Packaged extension for Visual Studio or VS Code.", "Старые установщики в кэше можно удалять.", "Cached installers can be removed if unused.", RiskLevel::Safe),

    // Media / 3D / Fonts
    ("mp4", "Видео MP4", "MP4 Video", "Популярный формат видеофайла (H.264/H.265/AV1).", "Standard MP4 video container.", "Личные видео — удаляйте только проверенные дубли и ненужные ролики.", "Review before deleting personal videos.", RiskLevel::Safe),
    ("mkv", "Видео MKV", "Matroska Video", "Видеоконтейнер для фильмов и записей OBS в высоком качестве.", "High-quality video container (movies, OBS recordings).", "Часто занимает десятки гигабайт — проверьте перед удалением.", "Often multi-GB — review before deleting.", RiskLevel::Safe),
    ("avi", "Видео AVI", "AVI Video", "Классический видеоконтейнер Windows.", "Classic AVI video file.", "Безопасно удалять ненужные записи.", "Safe to delete unneeded clips.", RiskLevel::Safe),
    ("mov", "Видео MOV", "QuickTime Video", "Видеофайл Apple QuickTime / iPhone / монтажных программ.", "QuickTime / iPhone / editing video file.", "Проверьте перед удалением.", "Review before deleting.", RiskLevel::Safe),
    ("webm", "Видео WebM", "WebM Video", "Лёгкий веб-формат видео (браузеры, YouTube, Discord).", "Web-optimized video file.", "Безопасно удалять ненужные файлы.", "Safe to delete if unneeded.", RiskLevel::Safe),
    ("wmv", "Видео WMV", "Windows Media Video", "Видеофайл формата Windows Media.", "Windows Media video file.", "Безопасно удалять, если не нужен.", "Safe to delete if unneeded.", RiskLevel::Safe),
    ("mp3", "Аудио MP3", "MP3 Audio", "Сжатый музыкальный или голосовой файл.", "Compressed MP3 audio track.", "Проверьте перед удалением.", "Review before deleting.", RiskLevel::Safe),
    ("flac", "Аудио без потерь", "FLAC Audio", "Музыка без потери качества (высокий размер файла).", "Lossless compressed audio file.", "Проверьте перед удалением.", "Review before deleting.", RiskLevel::Safe),
    ("wav", "Несжатое аудио", "WAV Audio", "Студийный или игровой звуковой файл без сжатия.", "Uncompressed PCM audio file.", "В папках программ/игр не трогать.", "Leave alone inside app/game folders.", RiskLevel::Safe),
    ("ogg", "Аудио Ogg Vorbis", "Ogg Audio", "Сжатые звуки и музыка (популярно в играх и Telegram).", "Compressed audio common in games and messaging.", "Не удаляйте из папок игр.", "Avoid deleting inside game folders.", RiskLevel::Safe),
    ("aac", "Аудио AAC", "AAC Audio", "Современный сжатый аудиоформат.", "Compressed AAC audio file.", "Безопасно удалять ненужные записи.", "Safe to delete if unneeded.", RiskLevel::Safe),
    ("m4a", "Аудио M4A", "M4A Audio", "Музыка, подкасты или голосовые заметки Apple/MPEG-4.", "MPEG-4 audio / voice memo file.", "Безопасно удалять ненужные файлы.", "Safe to delete if unneeded.", RiskLevel::Safe),
    ("opus", "Аудио Opus", "Opus Audio", "Высокоэффективный формат голосовых сообщений и стримов.", "Efficient voice/streaming audio file.", "Обычно из кэшей мессенджеров.", "Common in messenger voice caches.", RiskLevel::Safe),
    ("png", "Изображение PNG", "PNG Image", "Картинка без потерь качества с поддержкой прозрачности.", "Lossless raster image with transparency.", "Не удаляйте ресурсы из папок программ/игр.", "Leave untouched inside app/game asset folders.", RiskLevel::Safe),
    ("jpg", "Фото JPEG", "JPEG Image", "Сжатая фотография или картинка.", "Lossy compressed photo/image.", "Проверьте перед удалением личных фото.", "Review before deleting personal photos.", RiskLevel::Safe),
    ("jpeg", "Фото JPEG", "JPEG Image", "Сжатая фотография или картинка.", "Lossy compressed photo/image.", "Проверьте перед удалением личных фото.", "Review before deleting personal photos.", RiskLevel::Safe),
    ("webp", "Изображение WebP", "WebP Image", "Современный веб-формат картинок.", "Modern web image format.", "Безопасно удалять ненужные сохранения/кэш.", "Safe to delete cached/unneeded images.", RiskLevel::Safe),
    ("gif", "Анимация GIF", "GIF Animation", "Анимированная картинка с палитрой 256 цветов.", "Animated or simple raster image.", "Безопасно удалять, если не нужна.", "Safe to delete if unneeded.", RiskLevel::Safe),
    ("bmp", "Растр BMP", "Bitmap Image", "Несжатое изображение Windows.", "Uncompressed Windows bitmap image.", "Не удаляйте системные ресурсы.", "Avoid deleting app/system resources.", RiskLevel::Safe),
    ("tiff", "Изображение TIFF", "TIFF Image", "Высококачественное изображение для печати/сканов.", "High-quality image for print or scans.", "Проверьте перед удалением.", "Review before deleting.", RiskLevel::Safe),
    ("svg", "Вектор SVG", "SVG Vector", "Масштабируемая векторная графика в формате XML.", "Scalable vector graphic (XML).", "Не удаляйте из папок программ.", "Leave intact inside app folders.", RiskLevel::Safe),
    ("ico", "Иконка Windows", "Windows Icon", "Файл значка программы, ярлыка или сайта.", "Icon file for apps, shortcuts, or sites.", "Не удаляйте из папок установленных программ.", "Leave intact inside app folders.", RiskLevel::Safe),
    ("psd", "Проект Photoshop", "Photoshop Document", "Исходник изображения со слоями Adobe Photoshop.", "Layered Adobe Photoshop source project.", "Осторожно — содержит исходные слои работы!", "Caution — holds editable source layers!", RiskLevel::Caution),
    ("raw", "Сырое фото RAW", "Camera RAW Photo", "Необработанный снимок с матрицы фотоаппарата.", "Unprocessed camera sensor image.", "Осторожно — личный исходник.", "Caution — original camera file.", RiskLevel::Caution),
    ("heic", "Фото HEIC", "HEIC Image", "Сжатая фотография iPhone/современных камер.", "High-efficiency iPhone/camera photo.", "Проверьте перед удалением.", "Review before deleting.", RiskLevel::Safe),
    ("avif", "Изображение AVIF", "AVIF Image", "Высокосжатый современный формат изображений.", "Modern high-compression image format.", "Безопасно удалять из кэша.", "Safe to remove from caches.", RiskLevel::Safe),
    ("dds", "Текстура DirectDraw", "DDS Texture", "Сжатая текстура видеокарты для 3D-игр.", "GPU-compressed texture used by 3D games.", "Не удаляйте из папок игр.", "Do not delete inside game folders.", RiskLevel::Caution),
    ("tga", "Текстура Targa", "Targa Image", "Текстура или графика высокого качества для игр и 3D.", "Graphics/texture format used in 3D and games.", "Не удаляйте из проектов и игр.", "Keep inside active projects and games.", RiskLevel::Safe),
    ("exr", "HDR-изображение OpenEXR", "OpenEXR HDR Image", "Изображение с расширенным динамическим диапазоном для 3D/VFX.", "High-dynamic-range image for 3D rendering and VFX.", "Проверьте, не является ли исходником рендера.", "Verify it is not a needed render source.", RiskLevel::Safe),
    ("blend", "Сцена Blender", "Blender Project", "Файл 3D-модели или сцены программы Blender.", "3D scene or model project file for Blender.", "Осторожно — исходник 3D-проекта.", "Caution — editable 3D project.", RiskLevel::Caution),
    ("fbx", "3D-модель FBX", "Autodesk FBX Model", "Обменный формат 3D-моделей с анимацией.", "3D model and animation exchange file.", "Проверьте перед удалением.", "Review before deleting.", RiskLevel::Safe),
    ("obj", "3D-модель / Объектный файл", "3D OBJ / Compiler Obj", "Либо 3D-геометрия Wavefront, либо промежуточный файл компилятора C/C++.", "Either a Wavefront 3D mesh or a C/C++ compiled object.", "В папках target/Debug можно удалять; в 3D-проектах — проверьте.", "Safe inside build folders; check in 3D projects.", RiskLevel::Safe),
    ("glb", "3D-модель glTF", "Binary glTF 3D", "Компактная 3D-модель с текстурами.", "Compact binary 3D model with textures.", "Проверьте перед удалением.", "Review before deleting.", RiskLevel::Safe),
    ("stl", "3D-печать STL", "STL 3D Mesh", "Модель для 3D-принтера или CAD.", "3D-printing mesh model.", "Проверьте перед удалением.", "Review before deleting.", RiskLevel::Safe),
    ("ttf", "Шрифт TrueType", "TrueType Font", "Файл векторного шрифта Windows.", "Vector font file.", "Не удаляйте из C:\\Windows\\Fonts.", "Do not delete inside C:\\Windows\\Fonts.", RiskLevel::Caution),
    ("otf", "Шрифт OpenType", "OpenType Font", "Профессиональный файл шрифта.", "OpenType vector font file.", "Не удаляйте из системной папки Fonts.", "Do not delete from Windows Fonts folder.", RiskLevel::Caution),
    ("woff", "Веб-шрифт WOFF", "Web Font", "Сжатый шрифт сайтов и интерфейсов.", "Compressed web font file.", "Не удаляйте из папок программ.", "Leave alone inside app folders.", RiskLevel::Safe),
    ("woff2", "Веб-шрифт WOFF2", "Web Font 2", "Современный сжатый веб-шрифт.", "Modern compressed web font file.", "Не удаляйте из папок программ.", "Leave alone inside app folders.", RiskLevel::Safe),

    // Docs / DB / Dev / Certs
    ("pdf", "Документ PDF", "PDF Document", "Электронный документ, книга, чек или инструкция.", "Portable Document Format file.", "Проверьте перед удалением.", "Review before deleting.", RiskLevel::Safe),
    ("doc", "Документ Word", "Word Document", "Текстовый документ Microsoft Word (старый формат).", "Legacy Microsoft Word document.", "Личный документ — проверьте.", "Personal document — verify first.", RiskLevel::Safe),
    ("docx", "Документ Word", "Word Document", "Текстовый документ Microsoft Word.", "Microsoft Word document.", "Личный документ — проверьте.", "Personal document — verify first.", RiskLevel::Safe),
    ("xls", "Таблица Excel", "Excel Spreadsheet", "Электронная таблица Microsoft Excel (старый формат).", "Legacy Microsoft Excel spreadsheet.", "Личный файл — проверьте.", "Personal spreadsheet — verify first.", RiskLevel::Safe),
    ("xlsx", "Таблица Excel", "Excel Spreadsheet", "Электронная таблица Microsoft Excel.", "Microsoft Excel spreadsheet.", "Личный файл — проверьте.", "Personal spreadsheet — verify first.", RiskLevel::Safe),
    ("ppt", "Презентация PowerPoint", "PowerPoint Deck", "Слайды презентации (старый формат).", "Legacy PowerPoint presentation.", "Проверьте перед удалением.", "Review before deleting.", RiskLevel::Safe),
    ("pptx", "Презентация PowerPoint", "PowerPoint Deck", "Слайды презентации Microsoft PowerPoint.", "Microsoft PowerPoint presentation.", "Проверьте перед удалением.", "Review before deleting.", RiskLevel::Safe),
    ("txt", "Текст", "Plain Text", "Простой текстовый документ или заметка.", "Plain text document or note.", "Безопасно удалять только ненужные заметки/логи.", "Review personal notes before deleting.", RiskLevel::Safe),
    ("md", "Markdown-документ", "Markdown Document", "Форматированный текст (документация, README, заметки).", "Formatted Markdown text/docs.", "Проверьте, не относится ли к проекту.", "Check if part of an active project.", RiskLevel::Safe),
    ("csv", "Таблица CSV", "CSV Data", "Табличные данные, разделённые запятыми.", "Comma-separated tabular data.", "Проверьте перед удалением.", "Review before deleting.", RiskLevel::Safe),
    ("tsv", "Таблица TSV", "TSV Data", "Табличные данные, разделённые табуляцией.", "Tab-separated tabular data.", "Проверьте перед удалением.", "Review before deleting.", RiskLevel::Safe),
    ("epub", "Электронная книга", "EPUB eBook", "Книга в популярном формате EPUB.", "Electronic book (EPUB).", "Проверьте перед удалением.", "Review before deleting.", RiskLevel::Safe),
    ("fb2", "Электронная книга", "FB2 eBook", "Книга в формате FictionBook.", "FictionBook electronic book.", "Проверьте перед удалением.", "Review before deleting.", RiskLevel::Safe),
    ("db", "База данных", "Database File", "Локальная база данных (история, индекс, настройки программ).", "Local database storing history, index, or app data.", "Не удаляйте из активных папок программ.", "Avoid deleting inside active app data folders.", RiskLevel::Caution),
    ("sqlite", "База SQLite", "SQLite Database", "Компактная база данных настроек, истории браузера или мессенджера.", "Embedded SQLite database (history, app state).", "Удаление сотрёт историю/данные приложения.", "Deleting wipes stored app data/history.", RiskLevel::Caution),
    ("sqlite3", "База SQLite", "SQLite Database", "База данных формата SQLite 3.", "SQLite 3 embedded database.", "Удаление сотрёт данные приложения.", "Deleting wipes stored app data.", RiskLevel::Caution),
    ("edb", "База Windows ESE", "ESE Database", "Служебная база индекса поиска или системной почты/обновлений Windows.", "Windows Extensible Storage Engine database.", "Осторожно: удаляйте только штатно при остановленной службе.", "Reset only with the owning service stopped.", RiskLevel::Caution),
    ("dat", "Файл данных", "Data File", "Внутренние данные программ, кэш или куст реестра Windows.", "Generic app data file or Windows registry hive.", "В профиле/Windows не трогать без уверенности!", "Never delete blindly inside Windows or user profile!", RiskLevel::Caution),
    ("idx", "Индексный файл", "Index File", "Указатель для быстрого поиска внутри архива, игры или кэша.", "Search index paired with a data archive.", "Не удаляйте отдельно от основного файла данных.", "Do not delete separately from its data file.", RiskLevel::Caution),
    ("json", "Данные JSON", "JSON File", "Структурированные настройки, метаданные или конфиг приложения.", "Structured JSON config or metadata file.", "В папках программ не удалять — сбросит настройки.", "Leave inside app folders to preserve settings.", RiskLevel::Caution),
    ("xml", "Данные XML", "XML File", "Конфигурация, манифест или структурированные данные.", "Structured XML config or manifest.", "Не удаляйте из папок Windows/программ.", "Keep inside Windows/app directories.", RiskLevel::Caution),
    ("yaml", "Конфиг YAML", "YAML Config", "Читаемый файл конфигурации проекта или Docker/CI.", "Human-readable YAML config file.", "Проверьте перед удалением.", "Review before deleting.", RiskLevel::Safe),
    ("yml", "Конфиг YAML", "YAML Config", "Файл конфигурации проекта или сервиса.", "YAML configuration file.", "Проверьте перед удалением.", "Review before deleting.", RiskLevel::Safe),
    ("toml", "Конфиг TOML", "TOML Config", "Файл настроек (Cargo/Rust, Python, утилиты).", "TOML configuration file (Rust/Python/tools).", "Проверьте перед удалением.", "Review before deleting.", RiskLevel::Safe),
    ("ini", "Конфиг INI", "INI Settings", "Классический файл настроек Windows и игр.", "Classic Windows or game configuration file.", "Удаление может сбросить настройки программы.", "Deleting may reset app/game settings.", RiskLevel::Caution),
    ("cfg", "Конфиг CFG", "Config File", "Файл настроек программы или игры.", "Application or game configuration file.", "Удаление может сбросить настройки.", "Deleting may reset settings.", RiskLevel::Caution),
    ("sql", "Скрипт SQL", "SQL Script", "Запросы или дамп структуры базы данных.", "SQL queries or database schema/dump.", "Проверьте перед удалением.", "Review before deleting.", RiskLevel::Safe),
    ("rs", "Код Rust", "Rust Source", "Исходный файл на языке программирования Rust.", "Rust source code file.", "Исходник проекта — не удаляйте случайно.", "Project source code — review carefully.", RiskLevel::Safe),
    ("py", "Код Python", "Python Script", "Исходный скрипт на языке Python.", "Python source script.", "Исходник проекта — проверьте перед удалением.", "Project source — review carefully.", RiskLevel::Safe),
    ("js", "Код JavaScript", "JavaScript Source", "Скрипт JavaScript (сайты, Node.js, Electron).", "JavaScript source or bundle.", "В Program Files / node_modules не ломайте рабочие пакеты.", "Do not delete single files inside working apps.", RiskLevel::Safe),
    ("ts", "Код TypeScript", "TypeScript Source", "Исходный код TypeScript.", "TypeScript source code file.", "Исходник проекта.", "Project source file.", RiskLevel::Safe),
    ("tsx", "Код React TSX", "TypeScript JSX", "Компонент интерфейса на React + TypeScript.", "React + TypeScript component source.", "Исходник проекта.", "Project source file.", RiskLevel::Safe),
    ("c", "Код C", "C Source", "Исходный файл на языке C.", "C programming language source.", "Исходник проекта.", "Project source file.", RiskLevel::Safe),
    ("cpp", "Код C++", "C++ Source", "Исходный файл на языке C++.", "C++ programming language source.", "Исходник проекта.", "Project source file.", RiskLevel::Safe),
    ("h", "Заголовок C/C++", "C/C++ Header", "Заголовочный файл с объявлениями функций C/C++.", "C/C++ header declarations.", "Исходник проекта.", "Project source file.", RiskLevel::Safe),
    ("cs", "Код C#", "C# Source", "Исходный файл .NET/C#.", "C# source code file.", "Исходник проекта.", "Project source file.", RiskLevel::Safe),
    ("java", "Код Java", "Java Source", "Исходный файл на языке Java.", "Java source code file.", "Исходник проекта.", "Project source file.", RiskLevel::Safe),
    ("go", "Код Go", "Go Source", "Исходный файл на языке Go.", "Go source code file.", "Исходник проекта.", "Project source file.", RiskLevel::Safe),
    ("html", "Веб-страница HTML", "HTML Document", "Разметка веб-страницы или локальной справки.", "HTML web page or offline doc.", "Безопасно удалять ненужные сохранения.", "Safe to delete unneeded saved pages.", RiskLevel::Safe),
    ("css", "Стили CSS", "Stylesheet", "Оформление веб-страницы или UI.", "Cascading Style Sheet.", "Не удаляйте из папок программ.", "Leave inside app directories.", RiskLevel::Safe),
    ("wasm", "Модуль WebAssembly", "WebAssembly Binary", "Скомпилированный быстрый код для браузеров и рантаймов.", "Compiled WebAssembly binary module.", "Не удаляйте из папок установленных программ.", "Leave inside app folders.", RiskLevel::Safe),
    ("lib", "Статическая библиотека", "Static Library", "Файл скомпилированных функций для сборки C/C++/Rust.", "Static linker library for C/C++/Rust builds.", "В build/target можно чистить; в SDK не трогать.", "Safe in build outputs; keep inside SDKs.", RiskLevel::Safe),
    ("pdb", "Символы отладки", "Debug Symbols", "Информация для отладки сбоев и трассировки кода (занимают много места).", "Program debug symbols (often large in target/build folders).", "В сборках проектов обычно безопасно удалять.", "Usually safe to delete in old build outputs.", RiskLevel::Safe),
    ("rlib", "Библиотека Rust", "Rust Library", "Скомпилированный крейт Rust внутри target.", "Compiled Rust crate artifact in target folder.", "Безопасно удалять вместе с папкой target.", "Safe to remove with project target dir.", RiskLevel::Safe),
    ("so", "Библиотека Linux (.so)", "Shared Object", "Динамическая библиотека Linux/Android/Python-расширений.", "Shared object library used by Linux/Android/Python.", "Внутри Python/WSL/приложений не удалять.", "Do not delete inside Python/WSL/apps.", RiskLevel::Caution),
    ("pyc", "Байткод Python", "Python Bytecode", "Скомпилированный кэш Python-скрипта.", "Compiled Python bytecode cache.", "Полностью безопасно удалять.", "Completely safe to delete.", RiskLevel::Safe),
    ("cer", "Сертификат", "Certificate", "Цифровой сертификат подлинности или шифрования.", "Digital trust certificate.", "Не удаляйте незнакомые сертификаты из системных папок.", "Avoid removing system trust certificates.", RiskLevel::Caution),
    ("crt", "Сертификат", "Certificate", "Цифровой сертификат SSL/TLS.", "SSL/TLS public certificate.", "Не удаляйте из системных или рабочих папок.", "Leave intact in system/app directories.", RiskLevel::Caution),
    ("pem", "Ключ / сертификат PEM", "PEM Certificate/Key", "Сертификат или приватный криптографический ключ!", "Certificate or private cryptographic key!", "Осторожно: может содержать приватные ключи доступа!", "Caution: may contain private access keys!", RiskLevel::Caution),
    ("pfx", "Контейнер ключей PFX", "PFX Private Key", "Зашифрованный контейнер сертификата и приватного ключа.", "PKCS#12 container holding certificate and private key.", "Осторожно: хранит критичные ключи подписи/доступа!", "Caution: holds sensitive signing/auth keys!", RiskLevel::Danger),
];

fn lookup_dll_family_pattern(name_low: &str, lang: Language) -> Option<FileKnowledge> {
    let make = |cat_ru, cat_en, pur_ru, pur_en, adv_ru, adv_en, ds: DeletionSafety, win_bin: bool| {
        FileKnowledge {
            category_label: tr(lang, cat_ru, cat_en).to_string(),
            purpose: tr(lang, pur_ru, pur_en).to_string(),
            deletion_advice: tr(lang, adv_ru, adv_en).to_string(),
            deletion_safety: ds,
            risk: ds.to_legacy_risk(),
            exact_match: true,
            expect_system_dir: false,
            dual_use_note: None,
            is_windows_binary: win_bin,
            is_lolbas_class: false,
            source_label: "TrixWinTweaker Offline KB",
        }
    };

    if name_low.ends_with(".dll") {
        if name_low.starts_with("api-ms-win-") || name_low.starts_with("ext-ms-win-") {
            return Some(make(
                "Модуль Windows API Set",
                "Windows API Set Forwarder",
                "Служебная библиотека-переадресатор функций современного Win32/UCRT API.",
                "Virtual/forwarder DLL routing calls to core Windows API implementations.",
                "Не удаляйте — сломает запуск многих программ и игр.",
                "Do not delete — breaks many apps and games.",
                DeletionSafety::NotRecommended,
                true,
            ));
        }
        if name_low.starts_with("python3") {
            return Some(make(
                "Интерпретатор Python",
                "Python Runtime DLL",
                "Библиотека среды выполнения Python 3.x для скриптов, ИИ и утилит.",
                "Python 3.x runtime DLL powering scripts, AI tools, and apps.",
                "Не удаляйте из активной папки Python или программы.",
                "Do not delete from an active Python or app folder.",
                DeletionSafety::Caution,
                false,
            ));
        }
        if name_low.starts_with("vcruntime")
            || name_low.starts_with("msvcp")
            || name_low.starts_with("msvcr")
        {
            return Some(make(
                "Visual C++ Runtime",
                "Visual C++ Runtime DLL",
                "Компонент распространяемого пакета Microsoft Visual C++ Redistributable.",
                "Microsoft Visual C++ Redistributable runtime component.",
                "Не удаляйте вручную — нужен установленным программам.",
                "Do not delete manually — required by installed apps.",
                DeletionSafety::Caution,
                false,
            ));
        }
        if name_low.starts_with("libssl-") || name_low.starts_with("libcrypto-") {
            return Some(make(
                "Криптография OpenSSL",
                "OpenSSL Library",
                "Библиотека защищённых TLS/SSL-соединений и шифрования OpenSSL.",
                "OpenSSL TLS/SSL and cryptography shared library.",
                "Не удаляйте из папок программ — сломает сеть и авторизацию.",
                "Leave intact inside app folders — required for HTTPS/crypto.",
                DeletionSafety::Caution,
                false,
            ));
        }
        if name_low.starts_with("qt5") || name_low.starts_with("qt6") {
            return Some(make(
                "Фреймворк Qt",
                "Qt GUI Framework DLL",
                "Модуль кроссплатформенного графического фреймворка Qt 5/6.",
                "Qt 5/6 cross-platform GUI framework module.",
                "Не удаляйте из папок установленных программ.",
                "Do not delete inside installed app folders.",
                DeletionSafety::Caution,
                false,
            ));
        }
        if name_low.starts_with("avcodec-")
            || name_low.starts_with("avformat-")
            || name_low.starts_with("avutil-")
            || name_low.starts_with("swscale-")
            || name_low.starts_with("swresample-")
        {
            return Some(make(
                "Мультимедиа FFmpeg",
                "FFmpeg Codec Library",
                "Компонент декодирования/кодирования видео и аудио FFmpeg.",
                "FFmpeg audio/video codec and processing component.",
                "Не удаляйте из папок плееров, редакторов и лаунчеров.",
                "Leave intact inside media apps and editors.",
                DeletionSafety::Caution,
                false,
            ));
        }
        if name_low.starts_with("cudart64_")
            || name_low.starts_with("cublas64_")
            || name_low.starts_with("cudnn")
        {
            return Some(make(
                "NVIDIA CUDA / cuDNN",
                "NVIDIA CUDA / cuDNN DLL",
                "Библиотека ускорения ИИ и математических вычислений на GPU NVIDIA.",
                "NVIDIA CUDA / cuDNN GPU acceleration runtime library.",
                "Не удаляйте из рабочих AI-проектов и драйверов.",
                "Do not delete from active AI projects or runtimes.",
                DeletionSafety::Caution,
                false,
            ));
        }
        if name_low.starts_with("nvngx_") {
            return Some(make(
                "NVIDIA NGX / DLSS",
                "NVIDIA NGX AI Module",
                "Модуль графических AI-технологий NVIDIA (DLSS/RR/FG).",
                "NVIDIA NGX graphics AI technology module (DLSS/RR/FG).",
                "Не удаляйте из папок игр и драйверов.",
                "Keep inside game and driver folders.",
                DeletionSafety::Caution,
                false,
            ));
        }
    }
    None
}

/// Looks up offline knowledge for a file or folder:
/// verified overlay (by filename) -> built-in dual-use/exact entries -> DLL family patterns -> extensions / folders / Winapp2.
pub fn lookup_file_knowledge(
    name: &str,
    full_path: &str,
    is_dir: bool,
    ext_lower: &str,
    lang: Language,
) -> Option<FileKnowledge> {
    let name_low = name.trim().trim_end_matches('\\').to_lowercase();
    let path_low = full_path.replace('/', "\\").to_lowercase();

    if !is_dir {
        // 1. Optional user-imported verified KB overlay
        if let Ok(guard) = overlay_slot().read() {
            if let Some(ref loaded) = *guard {
                if let Some(entry) = loaded
                    .bundle
                    .file_entries
                    .iter()
                    .find(|f| f.name_lower == name_low)
                {
                    let dual = match lang {
                        Language::Ru => entry.dual_use_ru.clone(),
                        Language::En => entry.dual_use_en.clone(),
                    };
                    let pick = |ru: &str, en: &str| match lang {
                        Language::Ru => ru.to_string(),
                        Language::En => en.to_string(),
                    };
                    return Some(FileKnowledge {
                        category_label: pick(&entry.category_ru, &entry.category_en),
                        purpose: pick(&entry.purpose_ru, &entry.purpose_en),
                        deletion_advice: pick(&entry.deletion_advice_ru, &entry.deletion_advice_en),
                        deletion_safety: entry.deletion_safety,
                        risk: entry.deletion_safety.to_legacy_risk(),
                        exact_match: true,
                        expect_system_dir: entry.expect_system_dir,
                        is_lolbas_class: dual.is_some(),
                        dual_use_note: dual,
                        is_windows_binary: entry.expect_system_dir,
                        source_label: "Verified KB Overlay",
                    });
                }
            }
        }

        // 2. Built-in dual-use Windows utilities
        if let Some(row) = DUAL_USE_BINARIES.iter().find(|r| r.0 == name_low) {
            return Some(to_dual_use_knowledge(row, lang));
        }

        // 3. Built-in exact files (OS files, core DLLs, VC++, GPU, Electron, anti-cheat)
        if let Some(row) = EXACT_FILES.iter().find(|r| r.0 == name_low) {
            return Some(to_knowledge(row, lang, true));
        }

        if name_low.starts_with("thumbcache_") && name_low.ends_with(".db") {
            return Some(FileKnowledge {
                category_label: tr(lang, "Кэш эскизов Windows", "Windows Thumbnail Cache")
                    .to_string(),
                purpose: tr(
                    lang,
                    "Миниатюры фотографий, видео и документов в Проводнике Windows.",
                    "Cached photo, video, and document thumbnails for File Explorer.",
                )
                .to_string(),
                deletion_advice: tr(
                    lang,
                    "Безопасно очищать — Windows создаст свежий кэш автоматически.",
                    "Safe to clear — rebuilt automatically by Windows.",
                )
                .to_string(),
                deletion_safety: DeletionSafety::SafeToDelete,
                risk: RiskLevel::Safe,
                exact_match: true,
                expect_system_dir: false,
                dual_use_note: None,
                is_windows_binary: false,
                is_lolbas_class: false,
                source_label: "TrixWinTweaker Offline KB",
            });
        }
        if name_low.starts_with("iconcache_") && name_low.ends_with(".db") {
            return Some(FileKnowledge {
                category_label: tr(lang, "Кэш значков Windows", "Windows Icon Cache")
                    .to_string(),
                purpose: tr(
                    lang,
                    "Кэш иконок программ и файлов для быстрого отображения в Проводнике.",
                    "Cached app and file icons for fast Explorer rendering.",
                )
                .to_string(),
                deletion_advice: tr(
                    lang,
                    "Безопасно очищать — пересоздаётся автоматически.",
                    "Safe to clear — automatically rebuilt.",
                )
                .to_string(),
                deletion_safety: DeletionSafety::SafeToDelete,
                risk: RiskLevel::Safe,
                exact_match: true,
                expect_system_dir: false,
                dual_use_note: None,
                is_windows_binary: false,
                is_lolbas_class: false,
                source_label: "TrixWinTweaker Offline KB",
            });
        }

        // 4. Known DLL family patterns
        if let Some(pat) = lookup_dll_family_pattern(&name_low, lang) {
            return Some(pat);
        }

        // 5. Extension fallback
        if !ext_lower.is_empty() {
            if let Some(row) = EXTENSIONS.iter().find(|r| r.0 == ext_lower) {
                return Some(to_extension_knowledge(row, lang));
            }
        }
        return None;
    }

    // Folder match: exact name first, then well-known path suffix cues
    if let Some(row) = KNOWN_FOLDERS.iter().find(|r| r.0 == name_low) {
        return Some(to_knowledge(row, lang, true));
    }
    for row in KNOWN_FOLDERS {
        let suffix = format!("\\{}", row.0);
        if path_low.ends_with(&suffix) {
            return Some(to_knowledge(row, lang, true));
        }
    }
    if let Some((cat, advice, risk)) = crate::tweaks::winapp2::describe_winapp2_path(&path_low, lang)
    {
        let ds = DeletionSafety::from_legacy_soft(risk);
        return Some(FileKnowledge {
            category_label: cat.to_string(),
            purpose: tr(
                lang,
                "Папка распознана встроенной базой очистки Winapp2 / Winsys.",
                "Recognized by the built-in Winapp2 / Winsys cleanup database.",
            )
            .to_string(),
            deletion_advice: advice.to_string(),
            deletion_safety: ds,
            risk: ds.to_legacy_risk(),
            exact_match: true,
            expect_system_dir: false,
            dual_use_note: None,
            is_windows_binary: false,
            is_lolbas_class: false,
            source_label: "TrixWinTweaker Offline KB",
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_exact_system_files_folders_and_extensions() {
        let hib = lookup_file_knowledge("hiberfil.sys", r"C:\hiberfil.sys", false, "sys", Language::Ru)
            .expect("hiberfil.sys");
        assert_eq!(hib.risk, RiskLevel::Danger);
        assert_eq!(hib.deletion_safety, DeletionSafety::Blocked);
        assert!(hib.exact_match);

        let svc = lookup_file_knowledge("svchost.exe", r"C:\Windows\System32\svchost.exe", false, "exe", Language::En)
            .expect("svchost.exe");
        assert_eq!(svc.risk, RiskLevel::Danger);
        assert_eq!(svc.deletion_safety, DeletionSafety::Blocked);
        assert!(svc.purpose.contains("services"));

        let sxs = lookup_file_knowledge("WinSxS", r"C:\Windows\WinSxS", true, "", Language::Ru)
            .expect("WinSxS");
        assert_eq!(sxs.risk, RiskLevel::Danger);
        assert_eq!(sxs.deletion_safety, DeletionSafety::Blocked);

        let gl = lookup_file_knowledge("GLCache", r"C:\Users\trix\AppData\Local\NVIDIA\GLCache", true, "", Language::Ru)
            .expect("GLCache");
        assert_eq!(gl.risk, RiskLevel::Safe);
        assert_eq!(gl.deletion_safety, DeletionSafety::SafeToDelete);

        let nm = lookup_file_knowledge("node_modules", r"D:\app\node_modules", true, "", Language::En)
            .expect("node_modules");
        assert_eq!(nm.risk, RiskLevel::Safe);

        let thumb = lookup_file_knowledge("thumbcache_256.db", r"C:\Users\trix\thumbcache_256.db", false, "db", Language::Ru)
            .expect("thumbcache_256.db");
        assert_eq!(thumb.risk, RiskLevel::Safe);

        let ai = lookup_file_knowledge("model.safetensors", r"D:\models\model.safetensors", false, "safetensors", Language::Ru)
            .expect(".safetensors");
        assert_eq!(ai.risk, RiskLevel::Safe);

        let pak = lookup_file_knowledge("pakchunk0.pak", r"D:\Games\pakchunk0.pak", false, "pak", Language::Ru)
            .expect(".pak");
        assert_eq!(pak.risk, RiskLevel::Caution);

        let dmp = lookup_file_knowledge("crash.dmp", r"C:\crash.dmp", false, "dmp", Language::Ru)
            .expect(".dmp");
        assert_eq!(dmp.risk, RiskLevel::Safe);

        let pfx = lookup_file_knowledge("cert.pfx", r"D:\cert.pfx", false, "pfx", Language::En)
            .expect(".pfx");
        assert_eq!(pfx.deletion_safety, DeletionSafety::NotRecommended);

        // Winapp2 fallback hint works without overriding OS critical entries
        let vs_pkg = lookup_file_knowledge(
            "Packages",
            r"C:\ProgramData\Microsoft\VisualStudio\Packages",
            true,
            "",
            Language::Ru,
        )
        .expect("VS Packages Winapp2 hint");
        assert_eq!(vs_pkg.deletion_safety, DeletionSafety::NotRecommended);

        let ota = lookup_file_knowledge(
            "ota-artifacts",
            r"C:\ProgramData\NVIDIA Corporation\NVIDIA App\UpdateFramework\ota-artifacts",
            true,
            "",
            Language::En,
        )
        .expect("NVIDIA ota-artifacts Winapp2 hint");
        assert_eq!(ota.risk, RiskLevel::Safe);
    }

    #[test]
    fn resolves_expanded_dll_and_dual_use_entries() {
        let vc = lookup_file_knowledge("vcruntime140.dll", r"C:\app\vcruntime140.dll", false, "dll", Language::En)
            .expect("vcruntime140.dll");
        assert_eq!(vc.deletion_safety, DeletionSafety::Caution);
        assert!(vc.purpose.contains("Visual C++"));

        let dlss = lookup_file_knowledge("nvngx_dlss.dll", r"D:\Games\nvngx_dlss.dll", false, "dll", Language::Ru)
            .expect("nvngx_dlss.dll");
        assert!(dlss.category_label.contains("DLSS"));

        let apiset = lookup_file_knowledge(
            "api-ms-win-core-file-l1-1-0.dll",
            r"C:\Windows\System32\api-ms-win-core-file-l1-1-0.dll",
            false,
            "dll",
            Language::En,
        )
        .expect("api-ms-win forwarder");
        assert!(apiset.is_windows_binary);
        assert_eq!(apiset.deletion_safety, DeletionSafety::NotRecommended);

        let certutil = lookup_file_knowledge(
            "certutil.exe",
            r"C:\Windows\System32\certutil.exe",
            false,
            "exe",
            Language::Ru,
        )
        .expect("certutil.exe");
        assert!(certutil.is_lolbas_class);
        assert!(certutil.dual_use_note.is_some());
        assert_eq!(certutil.deletion_safety, DeletionSafety::Blocked);

        let vgk = lookup_file_knowledge("vgk.sys", r"C:\Program Files\Riot Vanguard\vgk.sys", false, "sys", Language::En)
            .expect("vgk.sys");
        assert!(vgk.purpose.contains("Vanguard"));
    }

    #[test]
    fn detects_path_masquerading_for_critical_binaries() {
        assert!(detect_path_masquerading(
            "svchost.exe",
            r"C:\Windows\System32\svchost.exe",
            Some("svchost.exe"),
            Language::Ru,
        )
        .is_none());

        assert!(detect_path_masquerading(
            "svchost.exe",
            r"C:\Users\trix\AppData\Local\Temp\svchost.exe",
            None,
            Language::Ru,
        )
        .is_some());

        assert!(detect_path_masquerading(
            "helper.exe",
            r"C:\Users\trix\Downloads\helper.exe",
            Some("lsass.exe"),
            Language::En,
        )
        .is_some());

        assert!(detect_path_masquerading(
            "svchost.exe",
            r"C:\Windows.old\Windows\System32\svchost.exe",
            Some("svchost.exe"),
            Language::En,
        )
        .is_none());
    }

    #[test]
    fn kb_bundle_zstd_sha256_roundtrip_and_rejection_checks() {
        #[cfg(target_os = "windows")]
        {
            let test_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
            let bundle = KbOverlayBundle {
                schema_version: KB_SCHEMA_VERSION,
                data_version: "2026.05.99".to_string(),
                source_label: "UnitTest KB".to_string(),
                hash_entries: vec![KbHashEntry {
                    sha256: test_hash.to_string(),
                    name: "evil_sample.dll".to_string(),
                    publisher: None,
                    category_ru: "Тест".to_string(),
                    category_en: "Test".to_string(),
                    purpose_ru: "Тестовый хэш".to_string(),
                    purpose_en: "Test hash".to_string(),
                    deletion_advice_ru: "Удалить".to_string(),
                    deletion_advice_en: "Delete".to_string(),
                    deletion_safety: DeletionSafety::SafeToDelete,
                    is_known_threat: true,
                    is_known_legitimate: false,
                    source: "UnitTest".to_string(),
                }],
                file_entries: vec![],
            };
            let (zst, sha) = encode_kb_bundle(&bundle).expect("encode");
            let decoded = verify_and_decode_kb_bundle(&zst, &sha).expect("verify ok");
            assert_eq!(decoded.data_version, "2026.05.99");
            assert_eq!(decoded.hash_entries.len(), 1);

            // Wrong SHA-256 rejected BEFORE decompressing
            let bad_sha = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
            assert!(verify_and_decode_kb_bundle(&zst, bad_sha).is_err());

            // Corrupt zstd rejected
            let bad_bytes = b"not-zstd";
            let bad_bytes_sha = sha256_bytes_hex(bad_bytes).unwrap();
            assert!(verify_and_decode_kb_bundle(bad_bytes, &bad_bytes_sha).is_err());

            // Incompatible schema version rejected
            let mut bad_schema = bundle.clone();
            bad_schema.schema_version = KB_SCHEMA_VERSION + 99;
            let raw = serde_json::to_vec(&bad_schema).unwrap();
            let comp = zstd_native::compress(&raw, 3).unwrap();
            let comp_sha = sha256_bytes_hex(&comp).unwrap();
            assert!(verify_and_decode_kb_bundle(&comp, &comp_sha).is_err());

            // Invalid hash entry digest rejected
            let mut bad_entry = bundle.clone();
            bad_entry.hash_entries[0].sha256 = "short".to_string();
            let raw2 = serde_json::to_vec(&bad_entry).unwrap();
            let comp2 = zstd_native::compress(&raw2, 3).unwrap();
            let comp2_sha = sha256_bytes_hex(&comp2).unwrap();
            assert!(verify_and_decode_kb_bundle(&comp2, &comp2_sha).is_err());

            // Activate overlay in memory slot temporarily and confirm SHA-256 lookup works
            {
                let mut g = overlay_slot().write().unwrap();
                *g = Some(LoadedKbOverlay {
                    bundle: decoded,
                    sha256: sha,
                });
            }
            let hit = lookup_hash_knowledge(test_hash).expect("hash hit");
            assert!(hit.is_known_threat);
            assert_eq!(hit.name, "evil_sample.dll");
            {
                let mut g = overlay_slot().write().unwrap();
                *g = None;
            }
        }
    }

    #[test]
    fn combines_risk_and_deletion_safety_choosing_strictest() {
        assert_eq!(combine_risk(RiskLevel::Safe, RiskLevel::Safe), RiskLevel::Safe);
        assert_eq!(combine_risk(RiskLevel::Safe, RiskLevel::Caution), RiskLevel::Caution);
        assert_eq!(combine_risk(RiskLevel::Caution, RiskLevel::Danger), RiskLevel::Danger);
        assert_eq!(combine_risk(RiskLevel::Danger, RiskLevel::Safe), RiskLevel::Danger);

        assert_eq!(
            DeletionSafety::combine(DeletionSafety::SafeToDelete, DeletionSafety::Caution),
            DeletionSafety::Caution
        );
        assert_eq!(
            DeletionSafety::combine(DeletionSafety::Caution, DeletionSafety::NotRecommended),
            DeletionSafety::NotRecommended
        );
        assert_eq!(
            DeletionSafety::combine(DeletionSafety::NotRecommended, DeletionSafety::Blocked),
            DeletionSafety::Blocked
        );
        assert_eq!(
            DeletionSafety::combine(DeletionSafety::Blocked, DeletionSafety::SafeToDelete),
            DeletionSafety::Blocked
        );
        assert_eq!(KB_SOURCE_AUDIT.len(), 6);
    }
}
