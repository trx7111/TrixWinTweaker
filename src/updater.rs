use std::cmp::Ordering;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;

use serde_json::Value;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const GITHUB_REPO: &str = "trx7111/TrixWinTweaker";
pub const RELEASES_PAGE_URL: &str = "https://github.com/trx7111/TrixWinTweaker/releases";
const POST_UPDATE_VERIFY_PREFIX: &str = "--post-update-verify=";
const MIN_RELEASE_EXE_BYTES: u64 = 1024 * 1024;

static POST_UPDATE_EVENT_NAME: OnceLock<Option<String>> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub version: String,
    pub name: String,
    pub body: String,
    pub html_url: String,
    pub download_url: Option<String>,
    pub asset_size: u64,
    pub sha256_digest: Option<String>,
    pub sha256_asset_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckResult {
    UpToDate { latest_tag: String },
    UpdateAvailable(ReleaseInfo),
}

#[derive(Debug, Clone, Copy)]
pub struct UpdateDownloadProgress {
    pub downloaded: u64,
    pub total: u64,
}

#[derive(Debug, Clone)]
pub enum UpdateUiState {
    Idle,
    Checking,
    UpToDate { latest_tag: String },
    Available(ReleaseInfo),
    Downloading {
        version: String,
        downloaded: u64,
        total: u64,
    },
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreReleaseId {
    Numeric(u64),
    AlphaNum(String),
}

impl Ord for PreReleaseId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (PreReleaseId::Numeric(a), PreReleaseId::Numeric(b)) => a.cmp(b),
            (PreReleaseId::AlphaNum(a), PreReleaseId::AlphaNum(b)) => a.cmp(b),
            // SemVer 2.0.0 §11.4.3: Numeric identifiers always have lower precedence than non-numeric.
            (PreReleaseId::Numeric(_), PreReleaseId::AlphaNum(_)) => Ordering::Less,
            (PreReleaseId::AlphaNum(_), PreReleaseId::Numeric(_)) => Ordering::Greater,
        }
    }
}

impl PartialOrd for PreReleaseId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub prerelease: Vec<PreReleaseId>,
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                (true, true) => Ordering::Equal,
                // SemVer 2.0.0 §11.3: Normal version has higher precedence than a pre-release version.
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.prerelease.cmp(&other.prerelease),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Strictly parses a semantic version tag like `"v0.16.0"`, `"0.16.0"`, `"v0.17.0-beta.1"`, or `"1.0.0-rc.2+build.5"`.
pub fn parse_semver_full(tag: &str) -> Option<SemVer> {
    let trimmed = tag.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_v = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    if without_v.is_empty() {
        return None;
    }

    let (ver_and_pre, build_meta) = match without_v.split_once('+') {
        Some((left, right)) => (left, Some(right)),
        None => (without_v, None),
    };
    if let Some(meta) = build_meta {
        if meta.is_empty()
            || meta
                .split('.')
                .any(|seg| seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        {
            return None;
        }
    }

    let (core, pre_opt) = match ver_and_pre.split_once('-') {
        Some((left, right)) => (left, Some(right)),
        None => (ver_and_pre, None),
    };

    let mut parts = core.split('.');
    let parse_num = |s: &str| -> Option<u32> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u32>().ok()
    };
    let major = parse_num(parts.next()?)?;
    let minor = parse_num(parts.next()?)?;
    let patch = parse_num(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }

    let mut prerelease = Vec::new();
    if let Some(pre_str) = pre_opt {
        if pre_str.is_empty() {
            return None;
        }
        for seg in pre_str.split('.') {
            if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return None;
            }
            if seg.bytes().all(|b| b.is_ascii_digit()) {
                prerelease.push(PreReleaseId::Numeric(seg.parse::<u64>().ok()?));
            } else {
                prerelease.push(PreReleaseId::AlphaNum(seg.to_ascii_lowercase()));
            }
        }
    }

    Some(SemVer {
        major,
        minor,
        patch,
        prerelease,
    })
}

/// Parses `(major, minor, patch)` from a semantic version tag.
#[allow(dead_code)]
pub fn parse_semver(tag: &str) -> Option<(u32, u32, u32)> {
    parse_semver_full(tag).map(|v| (v.major, v.minor, v.patch))
}

/// Compares two semantic versions according to SemVer 2.0.0 §11.
#[allow(dead_code)]
pub fn compare_semver(a: &str, b: &str) -> Option<Ordering> {
    Some(parse_semver_full(a)?.cmp(&parse_semver_full(b)?))
}

/// Returns `true` if `remote` is an eligible newer update for `current`.
/// Stable installations never auto-upgrade to pre-release (beta/rc) builds;
/// pre-release installations can upgrade to newer pre-releases or stable builds.
pub fn is_newer_version(current: &str, remote: &str) -> bool {
    let (Some(cur), Some(rem)) = (parse_semver_full(current), parse_semver_full(remote)) else {
        return false;
    };
    if cur.prerelease.is_empty() && !rem.prerelease.is_empty() {
        return false;
    }
    rem > cur
}

/// Parses `(host, port, path_and_query)` from an HTTPS URL.
pub fn parse_https_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "Поддерживаются только защищённые HTTPS-ссылки".to_string())?;
    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            let port_num = p
                .parse::<u16>()
                .map_err(|_| format!("Некорректный порт в URL: {p}"))?;
            (h.to_string(), port_num)
        }
        None => (authority.to_string(), 443u16),
    };
    if host.is_empty() {
        return Err("Пустой хост в URL обновления".to_string());
    }
    Ok((host, port, path_part.to_string()))
}

/// Parses a GitHub Releases `/latest` JSON payload into `UpdateCheckResult`.
pub fn parse_github_release_json(current_version: &str, body: &str) -> Result<UpdateCheckResult, String> {
    let val: Value =
        serde_json::from_str(body).map_err(|e| format!("Ошибка разбора ответа GitHub: {e}"))?;
    let tag_name = val
        .get("tag_name")
        .and_then(Value::as_str)
        .ok_or_else(|| "В ответе GitHub отсутствует tag_name".to_string())?
        .trim()
        .to_string();

    if !is_newer_version(current_version, &tag_name) {
        return Ok(UpdateCheckResult::UpToDate {
            latest_tag: tag_name,
        });
    }

    let version = tag_name.trim_start_matches(['v', 'V']).to_string();
    let name = val
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&tag_name)
        .to_string();
    let notes = val
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let html_url = val
        .get("html_url")
        .and_then(Value::as_str)
        .unwrap_or(RELEASES_PAGE_URL)
        .to_string();

    let mut download_url = None;
    let mut asset_size = 0u64;
    let mut sha256_digest = None;
    let mut sha256_asset_url = None;

    if let Some(assets) = val.get("assets").and_then(Value::as_array) {
        let chosen = assets
            .iter()
            .find(|a| {
                a.get("name")
                    .and_then(Value::as_str)
                    .map(|n| n.eq_ignore_ascii_case("TrixWinTweaker.exe"))
                    .unwrap_or(false)
            })
            .or_else(|| {
                assets.iter().find(|a| {
                    a.get("name")
                        .and_then(Value::as_str)
                        .map(|n| n.to_ascii_lowercase().ends_with(".exe"))
                        .unwrap_or(false)
                })
            });
        if let Some(asset) = chosen {
            download_url = asset
                .get("browser_download_url")
                .and_then(Value::as_str)
                .map(str::to_string);
            asset_size = asset.get("size").and_then(Value::as_u64).unwrap_or(0);
            sha256_digest = asset
                .get("digest")
                .and_then(Value::as_str)
                .and_then(|d| d.strip_prefix("sha256:"))
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| is_valid_sha256_hex(h));
        }

        sha256_asset_url = assets
            .iter()
            .find(|a| {
                a.get("name")
                    .and_then(Value::as_str)
                    .map(|n| {
                        let low = n.to_ascii_lowercase();
                        low == "sha256sums.txt"
                            || low == "trixwintweaker.exe.sha256"
                            || low.ends_with(".sha256")
                    })
                    .unwrap_or(false)
            })
            .and_then(|a| a.get("browser_download_url").and_then(Value::as_str))
            .map(str::to_string);
    }

    Ok(UpdateCheckResult::UpdateAvailable(ReleaseInfo {
        tag_name,
        version,
        name,
        body: notes,
        html_url,
        download_url,
        asset_size,
        sha256_digest,
        sha256_asset_url,
    }))
}

pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn parse_sha256_from_checksum_text(text: &str, target_filename: &str) -> Option<String> {
    let target_low = target_filename.to_ascii_lowercase();
    let mut single_line_hash: Option<String> = None;
    let mut non_empty_lines = 0usize;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        non_empty_lines += 1;
        let mut tokens = trimmed.split_whitespace();
        let Some(first) = tokens.next() else {
            continue;
        };
        if !is_valid_sha256_hex(first) {
            continue;
        }
        let hash = first.to_ascii_lowercase();
        let rest = tokens.next().map(|f| f.trim_start_matches('*').to_ascii_lowercase());
        match rest {
            Some(ref fname) if fname == &target_low || fname.ends_with(&format!("/{target_low}")) || fname.ends_with(&format!("\\{target_low}")) => {
                return Some(hash);
            }
            None if non_empty_lines == 1 => {
                single_line_hash = Some(hash);
            }
            _ => {}
        }
    }
    if non_empty_lines == 1 {
        single_line_hash
    } else {
        None
    }
}

/// Validates PE executable headers (DOS MZ + `e_lfanew` + `PE\0\0` + COFF machine/characteristics +
/// OptionalHeader magic) by streaming only the header bytes without loading the full binary into RAM.
pub fn validate_pe_file(path: &Path) -> Result<(), String> {
    let mut file = File::open(path)
        .map_err(|e| format!("Не удалось открыть файл обновления для проверки PE: {e}"))?;
    let file_len = file
        .metadata()
        .map_err(|e| format!("Не удалось прочитать метаданные файла обновления: {e}"))?
        .len();
    if file_len < 128 {
        return Err("Файл слишком мал для корректного PE-исполняемого файла".to_string());
    }

    let mut dos = [0u8; 64];
    file.read_exact(&mut dos)
        .map_err(|e| format!("Не удалось прочитать DOS-заголовок: {e}"))?;
    if &dos[0..2] != b"MZ" {
        return Err("Отсутствует сигнатура MZ — файл не является PE-исполняемым".to_string());
    }

    let e_lfanew = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]) as u64;
    if e_lfanew < 64 {
        return Err("Некорректное смещение PE-заголовка (e_lfanew < 64)".to_string());
    }
    let header_end = e_lfanew
        .checked_add(26)
        .ok_or_else(|| "Переполнение смещения PE-заголовка".to_string())?;
    if header_end > file_len {
        return Err("Смещение PE-заголовка выходит за пределы файла".to_string());
    }

    file.seek(SeekFrom::Start(e_lfanew))
        .map_err(|e| format!("Не удалось перейти к PE-заголовку: {e}"))?;
    let mut pe = [0u8; 26];
    file.read_exact(&mut pe)
        .map_err(|e| format!("Не удалось прочитать PE-заголовок: {e}"))?;
    if &pe[0..4] != b"PE\0\0" {
        return Err("Отсутствует сигнатура PE\\0\\0 — повреждённый исполняемый файл".to_string());
    }

    let machine = u16::from_le_bytes([pe[4], pe[5]]);
    let num_sections = u16::from_le_bytes([pe[6], pe[7]]);
    let size_opt = u16::from_le_bytes([pe[20], pe[21]]);
    let characteristics = u16::from_le_bytes([pe[22], pe[23]]);
    let opt_magic = u16::from_le_bytes([pe[24], pe[25]]);

    let (expected_machine, expected_magic) = if cfg!(target_arch = "x86_64") {
        (0x8664u16, 0x020Bu16)
    } else if cfg!(target_arch = "x86") {
        (0x014Cu16, 0x010Bu16)
    } else if cfg!(target_arch = "aarch64") {
        (0xAA64u16, 0x020Bu16)
    } else {
        (machine, opt_magic)
    };

    if machine != expected_machine {
        return Err(format!(
            "Несовместимая архитектура PE (0x{machine:04X}, ожидалась 0x{expected_machine:04X})"
        ));
    }
    if num_sections == 0 {
        return Err("PE-файл не содержит ни одной секции".to_string());
    }
    if size_opt < 96 {
        return Err("Некорректный размер OptionalHeader в PE-файле".to_string());
    }
    const IMAGE_FILE_EXECUTABLE_IMAGE: u16 = 0x0002;
    const IMAGE_FILE_DLL: u16 = 0x2000;
    if (characteristics & IMAGE_FILE_EXECUTABLE_IMAGE) == 0 {
        return Err("PE-файл не помечен как исполняемый образ".to_string());
    }
    if (characteristics & IMAGE_FILE_DLL) != 0 {
        return Err("Загруженный PE-файл является DLL вместо EXE".to_string());
    }
    if opt_magic != expected_magic {
        return Err(format!(
            "Некорректный формат OptionalHeader (0x{opt_magic:04X})"
        ));
    }
    let opt_end = e_lfanew
        .checked_add(24)
        .and_then(|v| v.checked_add(size_opt as u64))
        .ok_or_else(|| "Переполнение размера PE-заголовков".to_string())?;
    if opt_end > file_len {
        return Err("PE-заголовки обрезаны (файл повреждён)".to_string());
    }
    Ok(())
}

/// Verifies exact file size, PE structure, mandatory SHA-256 digest, and Authenticode integrity.
pub fn verify_downloaded_artifact(
    path: &Path,
    expected_size: u64,
    expected_sha256: Option<&str>,
    min_size: u64,
) -> Result<(), String> {
    let actual_size = fs::metadata(path)
        .map_err(|e| format!("Не удалось проверить размер загруженного файла: {e}"))?
        .len();
    if actual_size < min_size {
        return Err(format!(
            "Загруженный файл слишком мал ({actual_size} байт, минимум {min_size}) — обновление отменено"
        ));
    }
    if expected_size > 0 && actual_size != expected_size {
        return Err(format!(
            "Размер загруженного файла ({actual_size} байт) не совпал с метаданными релиза ({expected_size} байт) — обновление отменено"
        ));
    }

    validate_pe_file(path)?;

    let expected_hex = expected_sha256
        .map(str::trim)
        .filter(|h| is_valid_sha256_hex(h))
        .ok_or_else(|| {
            "В метаданных релиза отсутствует контрольная сумма SHA-256 — установка отменена ради безопасности"
                .to_string()
        })?;

    let cancel = AtomicBool::new(false);
    let actual_hex = crate::disk_analyzer::lookup::compute_file_sha256(path, &cancel)?;
    if !actual_hex.eq_ignore_ascii_case(expected_hex) {
        return Err(format!(
            "Контрольная сумма SHA-256 не совпала (ожидалась {expected_hex}, получена {actual_hex}) — обновление отменено"
        ));
    }

    #[cfg(target_os = "windows")]
    {
        use crate::disk_analyzer::lookup::{verify_authenticode_signature, SignatureStatus};
        if let SignatureStatus::InvalidOrUntrusted { code, .. } =
            verify_authenticode_signature(path)
        {
            return Err(format!(
                "Цифровая подпись обновления повреждена или недоверена ({code}) — установка отменена"
            ));
        }
    }

    Ok(())
}

#[cfg(target_os = "windows")]
fn wide_nul(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(target_os = "windows")]
mod winhttp {
    use core::ffi::c_void;
    use std::fs::File;
    use std::io::Write;
    use std::path::Path;

    use super::{parse_https_url, wide_nul, UpdateDownloadProgress, CURRENT_VERSION};

    #[link(name = "winhttp")]
    extern "system" {
        fn WinHttpOpen(
            psz_agent_w: *const u16,
            dw_access_type: u32,
            psz_proxy_w: *const u16,
            psz_proxy_bypass_w: *const u16,
            dw_flags: u32,
        ) -> *mut c_void;
        fn WinHttpSetTimeouts(
            h_internet: *mut c_void,
            n_resolve_timeout: i32,
            n_connect_timeout: i32,
            n_send_timeout: i32,
            n_receive_timeout: i32,
        ) -> i32;
        fn WinHttpConnect(
            h_session: *mut c_void,
            pswz_server_name: *const u16,
            n_server_port: u16,
            dw_reserved: u32,
        ) -> *mut c_void;
        fn WinHttpOpenRequest(
            h_connect: *mut c_void,
            pwsz_verb: *const u16,
            pwsz_object_name: *const u16,
            pwsz_version: *const u16,
            pwsz_referrer: *const u16,
            ppwsz_accept_types: *const *const u16,
            dw_flags: u32,
        ) -> *mut c_void;
        fn WinHttpSetOption(
            h_internet: *mut c_void,
            dw_option: u32,
            lp_buffer: *const c_void,
            dw_buffer_length: u32,
        ) -> i32;
        fn WinHttpSendRequest(
            h_request: *mut c_void,
            lpsz_headers: *const u16,
            dw_headers_length: u32,
            lp_optional: *mut c_void,
            dw_optional_length: u32,
            dw_total_length: u32,
            dw_context: usize,
        ) -> i32;
        fn WinHttpReceiveResponse(h_request: *mut c_void, lp_reserved: *mut c_void) -> i32;
        fn WinHttpQueryHeaders(
            h_request: *mut c_void,
            dw_info_level: u32,
            pwsz_name: *const u16,
            lp_buffer: *mut c_void,
            lpdw_buffer_length: *mut u32,
            lpdw_index: *mut u32,
        ) -> i32;
        fn WinHttpQueryDataAvailable(
            h_request: *mut c_void,
            lpdw_number_of_bytes_available: *mut u32,
        ) -> i32;
        fn WinHttpReadData(
            h_request: *mut c_void,
            lp_buffer: *mut c_void,
            dw_number_of_bytes_to_read: u32,
            lpdw_number_of_bytes_read: *mut u32,
        ) -> i32;
        fn WinHttpCloseHandle(h_internet: *mut c_void) -> i32;
    }

    struct HttpHandle(*mut c_void);
    impl Drop for HttpHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    const WINHTTP_ACCESS_TYPE_DEFAULT_PROXY: u32 = 0;
    const WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY: u32 = 4;
    const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
    const WINHTTP_OPTION_REDIRECT_POLICY: u32 = 88;
    const WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS: u32 = 2;
    const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
    const WINHTTP_QUERY_CONTENT_LENGTH: u32 = 5;
    const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

    fn open_session(recv_timeout_ms: i32) -> Result<HttpHandle, String> {
        let agent = wide_nul(&format!("TrixWinTweaker/{CURRENT_VERSION} (Windows)"));
        let mut sess = unsafe {
            WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                core::ptr::null(),
                core::ptr::null(),
                0,
            )
        };
        if sess.is_null() {
            sess = unsafe {
                WinHttpOpen(
                    agent.as_ptr(),
                    WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                    core::ptr::null(),
                    core::ptr::null(),
                    0,
                )
            };
        }
        if sess.is_null() {
            return Err("Не удалось инициализировать WinHTTP".to_string());
        }
        unsafe {
            let _ = WinHttpSetTimeouts(sess, 6000, 8000, 8000, recv_timeout_ms);
        }
        Ok(HttpHandle(sess))
    }

    fn send_get(
        sess: &HttpHandle,
        url: &str,
        extra_headers: &str,
    ) -> Result<(HttpHandle, HttpHandle, u32), String> {
        let (host, port, path_and_query) = parse_https_url(url)?;
        let host_w = wide_nul(&host);
        let conn = unsafe { WinHttpConnect(sess.0, host_w.as_ptr(), port, 0) };
        if conn.is_null() {
            return Err(format!("Не удалось подключиться к {host}"));
        }
        let conn_h = HttpHandle(conn);

        let verb = wide_nul("GET");
        let obj = wide_nul(&path_and_query);
        let req = unsafe {
            WinHttpOpenRequest(
                conn_h.0,
                verb.as_ptr(),
                obj.as_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                core::ptr::null(),
                WINHTTP_FLAG_SECURE,
            )
        };
        if req.is_null() {
            return Err("Не удалось создать HTTPS-запрос".to_string());
        }
        let req_h = HttpHandle(req);

        let policy: u32 = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
        unsafe {
            let _ = WinHttpSetOption(
                req_h.0,
                WINHTTP_OPTION_REDIRECT_POLICY,
                (&policy as *const u32).cast::<c_void>(),
                core::mem::size_of::<u32>() as u32,
            );
        }

        let hdrs_w = wide_nul(extra_headers);
        let sent = unsafe {
            WinHttpSendRequest(
                req_h.0,
                if extra_headers.is_empty() {
                    core::ptr::null()
                } else {
                    hdrs_w.as_ptr()
                },
                if extra_headers.is_empty() { 0 } else { u32::MAX },
                core::ptr::null_mut(),
                0,
                0,
                0,
            )
        };
        if sent == 0 {
            return Err("Ошибка отправки HTTPS-запроса (проверьте интернет)".to_string());
        }
        if unsafe { WinHttpReceiveResponse(req_h.0, core::ptr::null_mut()) } == 0 {
            return Err("Не удалось получить ответ от GitHub".to_string());
        }

        let mut status: u32 = 0;
        let mut status_len = core::mem::size_of::<u32>() as u32;
        unsafe {
            let _ = WinHttpQueryHeaders(
                req_h.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                core::ptr::null(),
                (&mut status as *mut u32).cast::<c_void>(),
                &mut status_len,
                core::ptr::null_mut(),
            );
        }
        Ok((conn_h, req_h, status))
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> u32;
        fn CreateEventW(
            lp_event_attributes: *mut c_void,
            b_manual_reset: i32,
            b_initial_state: i32,
            lp_name: *const u16,
        ) -> *mut c_void;
        fn OpenEventW(dw_desired_access: u32, b_inherit_handle: i32, lp_name: *const u16) -> *mut c_void;
        fn SetEvent(h_event: *mut c_void) -> i32;
        fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    pub struct KernelEvent(*mut c_void);
    impl Drop for KernelEvent {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    pub fn create_ready_event(name: &str) -> Result<KernelEvent, String> {
        let w = wide_nul(name);
        let h = unsafe { CreateEventW(core::ptr::null_mut(), 1, 0, w.as_ptr()) };
        if h.is_null() {
            let code = unsafe { GetLastError() };
            return Err(format!("Не удалось создать событие подтверждения обновления (код {code})"));
        }
        Ok(KernelEvent(h))
    }

    pub fn wait_event_ms(ev: &KernelEvent, ms: u32) -> bool {
        const WAIT_OBJECT_0: u32 = 0;
        unsafe { WaitForSingleObject(ev.0, ms) == WAIT_OBJECT_0 }
    }

    pub fn signal_ready_event(name: &str) {
        const EVENT_MODIFY_STATE: u32 = 0x0002;
        let w = wide_nul(name);
        let h = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, w.as_ptr()) };
        if !h.is_null() {
            unsafe {
                let _ = SetEvent(h);
                let _ = CloseHandle(h);
            }
        }
    }

    fn query_content_length_u64(req: *mut c_void) -> Option<u64> {
        let mut buf = [0u16; 64];
        let mut byte_len = (buf.len() * core::mem::size_of::<u16>()) as u32;
        let ok = unsafe {
            WinHttpQueryHeaders(
                req,
                WINHTTP_QUERY_CONTENT_LENGTH,
                core::ptr::null(),
                buf.as_mut_ptr().cast::<c_void>(),
                &mut byte_len,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 || byte_len == 0 {
            return None;
        }
        let u16_count = (byte_len as usize / 2).min(buf.len());
        let s = String::from_utf16_lossy(&buf[..u16_count]);
        s.trim().trim_end_matches('\0').parse::<u64>().ok()
    }

    pub fn get_bytes(url: &str, headers: &str, max_bytes: usize) -> Result<(u32, Vec<u8>), String> {
        let sess = open_session(25_000)?;
        let (_conn, req, status) = send_get(&sess, url, headers)?;
        let mut out = Vec::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            let mut avail: u32 = 0;
            if unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) } == 0 {
                let code = unsafe { GetLastError() };
                return Err(format!(
                    "Сбой сети при получении данных от сервера (WinHTTP код {code})"
                ));
            }
            if avail == 0 {
                break;
            }
            let want = (avail as usize).min(buf.len()) as u32;
            let mut read: u32 = 0;
            if unsafe { WinHttpReadData(req.0, buf.as_mut_ptr().cast::<c_void>(), want, &mut read) }
                == 0
            {
                let code = unsafe { GetLastError() };
                return Err(format!(
                    "Обрыв передачи данных при загрузке (WinHTTP код {code})"
                ));
            }
            if read == 0 {
                return Err("Соединение оборвалось до окончания ответа сервера".to_string());
            }
            let next_len = out.len().saturating_add(read as usize);
            if next_len > max_bytes {
                return Err(format!(
                    "Ответ сервера превышает допустимый лимит ({} МБ)",
                    max_bytes / (1024 * 1024)
                ));
            }
            out.extend_from_slice(&buf[..read as usize]);
        }
        Ok((status, out))
    }

    pub fn get_text(url: &str, headers: &str) -> Result<(u32, String), String> {
        let sess = open_session(12_000)?;
        let (_conn, req, status) = send_get(&sess, url, headers)?;
        const MAX_BODY: usize = 512 * 1024;
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let mut avail: u32 = 0;
            if unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) } == 0 {
                let code = unsafe { GetLastError() };
                return Err(format!(
                    "Сбой сети при получении ответа от сервера (WinHTTP код {code})"
                ));
            }
            if avail == 0 {
                break;
            }
            let want = (avail as usize).min(buf.len()) as u32;
            let mut read: u32 = 0;
            if unsafe { WinHttpReadData(req.0, buf.as_mut_ptr().cast::<c_void>(), want, &mut read) }
                == 0
            {
                let code = unsafe { GetLastError() };
                return Err(format!(
                    "Обрыв передачи данных при чтении ответа (WinHTTP код {code})"
                ));
            }
            if read == 0 {
                return Err("Соединение оборвалось до окончания ответа сервера".to_string());
            }
            let take = (read as usize).min(MAX_BODY.saturating_sub(out.len()));
            out.extend_from_slice(&buf[..take]);
            if out.len() >= MAX_BODY {
                break;
            }
        }
        Ok((status, String::from_utf8_lossy(&out).into_owned()))
    }

    pub fn download_to_file(
        url: &str,
        dest: &Path,
        expected_total: u64,
        on_progress: &dyn Fn(UpdateDownloadProgress),
    ) -> Result<u64, String> {
        let sess = open_session(45_000)?;
        let (_conn, req, status) = send_get(&sess, url, "Accept: application/octet-stream\r\n")?;
        if status != 200 {
            return Err(format!("Сервер вернул HTTP {status} при загрузке обновления"));
        }

        let http_content_len = query_content_length_u64(req.0);
        let total = http_content_len
            .filter(|&n| n > 0)
            .unwrap_or(expected_total);

        let mut file = File::create(dest)
            .map_err(|e| format!("Не удалось создать временный файл обновления: {e}"))?;
        let mut downloaded = 0u64;
        let mut buf = vec![0u8; 64 * 1024];
        let transfer_res: Result<(), String> = (|| {
            loop {
                let mut avail: u32 = 0;
                if unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) } == 0 {
                    let code = unsafe { GetLastError() };
                    return Err(format!(
                        "Сбой сети во время загрузки обновления (WinHTTP код {code})"
                    ));
                }
                if avail == 0 {
                    break;
                }
                let want = (avail as usize).min(buf.len()) as u32;
                let mut read: u32 = 0;
                if unsafe {
                    WinHttpReadData(req.0, buf.as_mut_ptr().cast::<c_void>(), want, &mut read)
                } == 0
                {
                    let code = unsafe { GetLastError() };
                    return Err(format!(
                        "Обрыв загрузки обновления (WinHTTP код {code})"
                    ));
                }
                if read == 0 {
                    return Err(
                        "Неожиданный обрыв соединения до завершения загрузки обновления"
                            .to_string(),
                    );
                }
                file.write_all(&buf[..read as usize])
                    .map_err(|e| format!("Ошибка записи обновления: {e}"))?;
                downloaded = downloaded.saturating_add(read as u64);
                on_progress(UpdateDownloadProgress { downloaded, total });
            }
            file.flush()
                .map_err(|e| format!("Ошибка сброса буфера обновления (flush): {e}"))?;
            file.sync_all()
                .map_err(|e| format!("Ошибка синхронизации обновления на диск (sync_all): {e}"))?;
            Ok(())
        })();
        drop(file);

        if let Err(err) = transfer_res {
            let _ = std::fs::remove_file(dest);
            return Err(err);
        }

        if let Some(cl) = http_content_len.filter(|&n| n > 0) {
            if downloaded != cl {
                let _ = std::fs::remove_file(dest);
                return Err(format!(
                    "Загрузка прервалась: получено {downloaded} из {cl} байт (Content-Length)"
                ));
            }
        }
        if expected_total > 0 && downloaded != expected_total {
            let _ = std::fs::remove_file(dest);
            return Err(format!(
                "Получено {downloaded} байт, но в метаданных релиза указано {expected_total} байт"
            ));
        }

        Ok(downloaded)
    }

    pub fn schedule_delete_on_reboot(path: &Path) {
        #[link(name = "kernel32")]
        extern "system" {
            fn MoveFileExW(
                lp_existing_file_name: *const u16,
                lp_new_file_name: *const u16,
                dw_flags: u32,
            ) -> i32;
        }
        const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 0x0000_0004;
        let wide = wide_nul(&path.to_string_lossy());
        unsafe {
            let _ = MoveFileExW(wide.as_ptr(), core::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT);
        }
    }
}

/// Downloads a small/medium HTTPS resource (e.g. Winapp2.ini / Winsys2.ini) into memory
/// via native Windows WinHTTP (TLS 1.2/1.3, automatic proxy, strict HTTP 200 check).
pub fn https_get_bytes(url: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    #[cfg(target_os = "windows")]
    {
        let (status, bytes) = winhttp::get_bytes(url, "", max_bytes)?;
        if status != 200 {
            return Err(format!("Сервер вернул HTTP {status}"));
        }
        if bytes.is_empty() {
            return Err("Сервер вернул пустой ответ".to_string());
        }
        Ok(bytes)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (url, max_bytes);
        Err("HTTPS-загрузка поддерживается только в Windows".to_string())
    }
}

pub fn check_latest_release() -> Result<UpdateCheckResult, String> {
    #[cfg(target_os = "windows")]
    {
        let api_url = format!("https://api.github.com/repos/{GITHUB_REPO}/releases/latest");
        let headers = "Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28\r\n";
        let (status, body) = winhttp::get_text(&api_url, headers)?;
        if status != 200 {
            return Err(format!("GitHub API вернул код HTTP {status}"));
        }
        parse_github_release_json(CURRENT_VERSION, &body)
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("Проверка обновлений доступна только на Windows".to_string())
    }
}

fn sibling_exe_path(suffix: &str) -> Result<(PathBuf, PathBuf), String> {
    let current =
        std::env::current_exe().map_err(|e| format!("Не удалось определить путь к .exe: {e}"))?;
    let mut name = current
        .file_name()
        .map(|n| n.to_os_string())
        .ok_or_else(|| "Некорректное имя исполняемого файла".to_string())?;
    name.push(suffix);
    let sibling = current.with_file_name(name);
    Ok((current, sibling))
}

/// Records `--post-update-verify=<parent_pid>` at process start without deleting `.old` prematurely.
/// Cleanup happens ONLY after `confirm_update_healthy()` runs once the GUI is fully initialized.
pub fn init_post_update_hook() {
    let _ = POST_UPDATE_EVENT_NAME.get_or_init(|| {
        for arg in std::env::args().skip(1) {
            if let Some(pid) = arg.strip_prefix(POST_UPDATE_VERIFY_PREFIX) {
                if !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()) {
                    return Some(format!("Local\\TrixWinTweaker_UpdateReady_{pid}"));
                }
            }
        }
        None
    });
}

/// Called once after `TrixApp` completes full initialization and renders its first healthy frame.
/// Signals the previous process (if launched by self-update) and only then cleans up `.old` / temp files.
pub fn confirm_update_healthy() {
    #[cfg(target_os = "windows")]
    {
        if let Some(Some(event_name)) = POST_UPDATE_EVENT_NAME.get() {
            winhttp::signal_ready_event(event_name);
        }
        thread::spawn(|| {
            cleanup_old_exe_after_update_confirmed();
        });
    }
}

#[cfg(target_os = "windows")]
fn cleanup_old_exe_after_update_confirmed() {
    for suffix in [".old", ".new", ".failed"] {
        let Ok((_, target)) = sibling_exe_path(suffix) else {
            continue;
        };
        if !target.exists() {
            continue;
        }
        let mut removed = false;
        for _ in 0..35 {
            if fs::remove_file(&target).is_ok() {
                removed = true;
                break;
            }
            thread::sleep(Duration::from_millis(150));
        }
        if !removed && target.exists() {
            winhttp::schedule_delete_on_reboot(&target);
        }
    }
}

#[cfg(target_os = "windows")]
fn rollback_exe_swap(current_exe: &Path, old_exe: &Path) -> Result<(), String> {
    if !old_exe.exists() {
        return Err("Файл предыдущей версии .old отсутствует для отката".to_string());
    }
    let (_, failed_exe) = sibling_exe_path(".failed")?;
    let _ = fs::remove_file(&failed_exe);

    if current_exe.exists() {
        let mut moved_broken = false;
        for _ in 0..20 {
            if fs::rename(current_exe, &failed_exe).is_ok() {
                moved_broken = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        if !moved_broken {
            return Err("Не удалось освободить путь нового .exe при откате".to_string());
        }
    }

    if let Err(e) = fs::rename(old_exe, current_exe) {
        return Err(format!("Не удалось вернуть предыдущую версию .exe: {e}"));
    }

    if failed_exe.exists() && fs::remove_file(&failed_exe).is_err() {
        winhttp::schedule_delete_on_reboot(&failed_exe);
    }
    Ok(())
}

pub fn download_and_install_update(
    release: &ReleaseInfo,
    on_progress: &dyn Fn(UpdateDownloadProgress),
) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let Some(ref url) = release.download_url else {
            return Err("В релизе на GitHub не найден файл TrixWinTweaker.exe".to_string());
        };
        let (current_exe, new_exe) = sibling_exe_path(".new")?;
        let (_, old_exe) = sibling_exe_path(".old")?;

        // Resolve mandatory SHA-256 digest (prefer GitHub asset digest; fallback to SHA256SUMS asset)
        let mut expected_sha256 = release.sha256_digest.clone();
        if expected_sha256.is_none() {
            if let Some(ref sum_url) = release.sha256_asset_url {
                if let Ok((200, body)) = winhttp::get_text(sum_url, "Accept: text/plain\r\n") {
                    expected_sha256 =
                        parse_sha256_from_checksum_text(&body, "TrixWinTweaker.exe");
                }
            }
        }
        if expected_sha256
            .as_deref()
            .filter(|h| is_valid_sha256_hex(h))
            .is_none()
        {
            return Err(
                "В релизе отсутствует контрольная сумма SHA-256 — обновление отменено ради безопасности"
                    .to_string(),
            );
        }

        let _ = fs::remove_file(&new_exe);
        let downloaded = winhttp::download_to_file(url, &new_exe, release.asset_size, on_progress)?;

        // Verify exact size, PE headers (streaming), mandatory SHA-256, and Authenticode integrity
        if let Err(err) = verify_downloaded_artifact(
            &new_exe,
            if release.asset_size > 0 {
                release.asset_size
            } else {
                downloaded
            },
            expected_sha256.as_deref(),
            MIN_RELEASE_EXE_BYTES,
        ) {
            let _ = fs::remove_file(&new_exe);
            return Err(err);
        }

        // Migrate embedded NTFS ADS state into the new executable; abort update if migration fails!
        if crate::storage::storage_backend() == crate::storage::StorageBackend::EmbeddedExeStream
            || crate::storage::current_exe_supports_ntfs_streams()
        {
            if let Err(e) = crate::storage::copy_embedded_state_to_exe(&new_exe) {
                let _ = fs::remove_file(&new_exe);
                return Err(format!(
                    "Не удалось перенести настройки и резервные копии в новую версию — обновление отменено: {e}"
                ));
            }
        }

        // Prepare kernel handshake event BEFORE swapping so the new process can confirm healthy startup
        let parent_pid = std::process::id();
        let event_name = format!("Local\\TrixWinTweaker_UpdateReady_{parent_pid}");
        let ready_event = match winhttp::create_ready_event(&event_name) {
            Ok(ev) => ev,
            Err(e) => {
                let _ = fs::remove_file(&new_exe);
                return Err(e);
            }
        };

        // Swap: current -> .old, .new -> current (keeping .old intact until new version confirms healthy!)
        if old_exe.exists() {
            if let Err(e) = fs::remove_file(&old_exe) {
                let _ = fs::remove_file(&new_exe);
                return Err(format!(
                    "Не удалось удалить устаревший файл .old перед заменой: {e}"
                ));
            }
        }
        if let Err(e) = fs::rename(&current_exe, &old_exe) {
            let _ = fs::remove_file(&new_exe);
            return Err(format!("Не удалось заменить текущий .exe: {e}"));
        }
        if let Err(e) = fs::rename(&new_exe, &current_exe) {
            let _ = fs::rename(&old_exe, &current_exe);
            let _ = fs::remove_file(&new_exe);
            return Err(format!("Не удалось активировать новую версию: {e}"));
        }

        // Launch the new version and wait for it to confirm full initialization before exiting
        let mut child = match Command::new(&current_exe)
            .arg(format!("{POST_UPDATE_VERIFY_PREFIX}{parent_pid}"))
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                let rb = rollback_exe_swap(&current_exe, &old_exe);
                return Err(match rb {
                    Ok(()) => format!(
                        "Не удалось запустить новую версию ({e}) — выполнен автоматический откат на предыдущую версию"
                    ),
                    Err(re) => format!(
                        "Не удалось запустить новую версию ({e}); ошибка отката: {re}"
                    ),
                });
            }
        };

        let mut confirmed = false;
        let mut early_exit: Option<String> = None;
        for _ in 0..150 {
            if winhttp::wait_event_ms(&ready_event, 100) {
                confirmed = true;
                break;
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    early_exit = Some(format!("{status}"));
                    break;
                }
                Ok(None) => {}
                Err(e) => {
                    early_exit = Some(format!("ошибка ожидания: {e}"));
                    break;
                }
            }
        }

        if !confirmed {
            if early_exit.is_none() {
                let _ = child.kill();
                let _ = child.wait();
            }
            let rb = rollback_exe_swap(&current_exe, &old_exe);
            let reason = early_exit
                .map(|s| format!("новая версия завершилась до инициализации ({s})"))
                .unwrap_or_else(|| {
                    "новая версия не подтвердила инициализацию за 15 секунд".to_string()
                });
            return Err(match rb {
                Ok(()) => format!(
                    "Обновление отменено: {reason}. Выполнен автоматический откат на предыдущую версию."
                ),
                Err(re) => format!("Сбой запуска новой версии ({reason}); ошибка отката: {re}"),
            });
        }

        let _ = std::io::stdout().flush();
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (release, on_progress);
        Err("Самообновление доступно только на Windows".to_string())
    }
}

pub fn open_releases_page(url: &str) {
    let target = if url.starts_with("https://github.com/") {
        url
    } else {
        RELEASES_PAGE_URL
    };
    let _ = Command::new("explorer.exe").arg(target).spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_stable_comparisons() {
        assert_eq!(parse_semver("v0.16.0"), Some((0, 16, 0)));
        assert_eq!(parse_semver("0.15.1"), Some((0, 15, 1)));
        assert_eq!(parse_semver("V1.2.3"), Some((1, 2, 3)));
        assert!(is_newer_version("0.15.1", "v0.16.0"));
        assert!(is_newer_version("0.16.0", "0.16.1"));
        assert!(is_newer_version("0.16.9", "v1.0.0"));
        assert_eq!(compare_semver("0.15.1", "0.16.0"), Some(Ordering::Less));
        assert_eq!(compare_semver("1.0.0", "0.16.9"), Some(Ordering::Greater));
    }

    #[test]
    fn semver_prerelease_beta_and_rc_ordering() {
        // SemVer 2.0.0 strict precedence: alpha < beta.1 < beta.2 < beta.10 < rc.1 < rc.2 < stable < next-beta
        assert_eq!(
            compare_semver("0.16.0-alpha.1", "0.16.0-beta.1"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_semver("0.16.0-beta.1", "0.16.0-beta.2"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_semver("0.16.0-beta.2", "0.16.0-beta.10"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_semver("0.16.0-beta.10", "0.16.0-rc.1"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_semver("0.16.0-rc.1", "0.16.0-rc.2"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_semver("0.16.0-rc.2", "0.16.0"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_semver("0.16.0", "0.17.0-beta.1"),
            Some(Ordering::Less)
        );

        // Pre-release installations DO upgrade to newer beta / rc / stable
        assert!(is_newer_version("0.16.0-beta.1", "v0.16.0-beta.2"));
        assert!(is_newer_version("0.16.0-beta.2", "v0.16.0-beta.10"));
        assert!(is_newer_version("0.16.0-beta.10", "v0.16.0-rc.1"));
        assert!(is_newer_version("0.16.0-rc.1", "v0.16.0"));
        assert!(is_newer_version("0.16.0-rc.1", "v0.17.0-beta.1"));
        assert!(!is_newer_version("0.16.0-rc.1", "v0.16.0-beta.9"));
    }

    #[test]
    fn semver_stable_does_not_auto_upgrade_to_prerelease() {
        assert!(!is_newer_version("0.16.0", "v0.17.0-beta.1"));
        assert!(!is_newer_version("0.16.0", "v0.17.0-rc.1"));
        assert!(!is_newer_version("0.16.0", "v0.16.1-alpha.1"));
    }

    #[test]
    fn semver_equal_and_older_versions() {
        assert!(!is_newer_version("0.16.0", "v0.16.0"));
        assert!(!is_newer_version("0.16.0-rc.1", "v0.16.0-rc.1"));
        assert_eq!(
            compare_semver("0.16.0+build.1", "v0.16.0+build.2"),
            Some(Ordering::Equal)
        );
        assert!(!is_newer_version("0.16.0+build.1", "0.16.0+build.2"));

        assert!(!is_newer_version("0.16.0", "v0.15.9"));
        assert!(!is_newer_version("1.0.0", "0.99.99"));
        assert!(!is_newer_version("0.16.0", "0.16.0-rc.1"));
        assert!(!is_newer_version("0.16.0-beta.10", "0.16.0-beta.2"));
    }

    #[test]
    fn semver_invalid_formats_rejected() {
        for bad in [
            "",
            "v",
            "abc",
            "1",
            "1.2",
            "1.2.3.4",
            "1..2",
            "0.16.0-",
            "0.16.0-beta..1",
            "0.16.0+",
            "-1.0.0",
            "1.2.x",
            "vv0.16.0",
        ] {
            assert_eq!(parse_semver_full(bad), None, "expected None for {bad:?}");
            assert!(!is_newer_version("0.16.0", bad));
            assert!(!is_newer_version(bad, "0.17.0"));
        }
    }

    #[test]
    fn parses_github_release_json_with_exe_asset_and_digest() {
        let json = r#"{
            "tag_name": "v0.16.0",
            "name": "TrixWinTweaker v0.16.0",
            "body": "Новые темы и автообновление",
            "html_url": "https://github.com/trx7111/TrixWinTweaker/releases/tag/v0.16.0",
            "assets": [
                {
                    "name": "TrixWinTweaker.exe",
                    "size": 9500000,
                    "digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "browser_download_url": "https://github.com/trx7111/TrixWinTweaker/releases/download/v0.16.0/TrixWinTweaker.exe"
                },
                {
                    "name": "SHA256SUMS.txt",
                    "size": 100,
                    "browser_download_url": "https://github.com/trx7111/TrixWinTweaker/releases/download/v0.16.0/SHA256SUMS.txt"
                }
            ]
        }"#;
        let res = parse_github_release_json("0.15.1", json).expect("parse ok");
        match res {
            UpdateCheckResult::UpdateAvailable(info) => {
                assert_eq!(info.tag_name, "v0.16.0");
                assert_eq!(info.version, "0.16.0");
                assert_eq!(info.asset_size, 9_500_000);
                assert!(info.download_url.is_some());
                assert_eq!(
                    info.sha256_digest.as_deref(),
                    Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
                );
                assert!(info.sha256_asset_url.is_some());
            }
            other => panic!("expected UpdateAvailable, got {other:?}"),
        }

        let same = parse_github_release_json("0.16.0", json).expect("parse same");
        assert!(matches!(same, UpdateCheckResult::UpToDate { .. }));
    }

    #[test]
    fn parses_checksum_file_lines() {
        let hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let multi = format!(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  other.bin\n\
             {hash}  TrixWinTweaker.exe\n"
        );
        assert_eq!(
            parse_sha256_from_checksum_text(&multi, "TrixWinTweaker.exe").as_deref(),
            Some(hash)
        );
        assert_eq!(
            parse_sha256_from_checksum_text(hash, "TrixWinTweaker.exe").as_deref(),
            Some(hash)
        );
        assert_eq!(parse_sha256_from_checksum_text("not-a-hash", "TrixWinTweaker.exe"), None);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn validates_pe_headers_and_artifact_integrity() {
        // 1. Current running test binary is a valid PE executable
        let cur = std::env::current_exe().expect("current_exe");
        validate_pe_file(&cur).expect("current test exe must pass PE validation");

        let cur_len = fs::metadata(&cur).expect("meta").len();
        let cancel = AtomicBool::new(false);
        let cur_sha = crate::disk_analyzer::lookup::compute_file_sha256(&cur, &cancel).expect("sha256");

        // Mandatory SHA-256: None must be rejected
        assert!(verify_downloaded_artifact(&cur, cur_len, None, 128).is_err());
        // Mismatched SHA-256 must be rejected
        let wrong_sha = "0".repeat(64);
        assert!(verify_downloaded_artifact(&cur, cur_len, Some(&wrong_sha), 128).is_err());
        // Mismatched expected size must be rejected
        assert!(verify_downloaded_artifact(&cur, cur_len + 1, Some(&cur_sha), 128).is_err());
        // Exact size + valid PE + matching SHA-256 passes
        verify_downloaded_artifact(&cur, cur_len, Some(&cur_sha), 128).expect("valid artifact");

        // 2. Corrupt synthetic files must fail PE validation
        struct TempFileGuard(PathBuf);
        impl Drop for TempFileGuard {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        let base = std::env::temp_dir().join(format!("trix_pe_test_{}", std::process::id()));

        // Too small
        let p_small = base.with_extension("small");
        fs::write(&p_small, b"MZshort").unwrap();
        let _g1 = TempFileGuard(p_small.clone());
        assert!(validate_pe_file(&p_small).is_err());

        // MZ header with garbage PE signature
        let p_bad_sig = base.with_extension("badsig");
        let mut buf = vec![0u8; 512];
        buf[0..2].copy_from_slice(b"MZ");
        buf[60..64].copy_from_slice(&128u32.to_le_bytes());
        buf[128..132].copy_from_slice(b"NOPE");
        fs::write(&p_bad_sig, &buf).unwrap();
        let _g2 = TempFileGuard(p_bad_sig.clone());
        assert!(validate_pe_file(&p_bad_sig).is_err());

        // MZ header with out-of-bounds e_lfanew
        let p_oob = base.with_extension("oob");
        buf[60..64].copy_from_slice(&99999u32.to_le_bytes());
        fs::write(&p_oob, &buf).unwrap();
        let _g3 = TempFileGuard(p_oob.clone());
        assert!(validate_pe_file(&p_oob).is_err());

        // Valid PE signature marked as DLL must be rejected
        let p_dll = base.with_extension("dll");
        let mut dll_buf = vec![0u8; 512];
        dll_buf[0..2].copy_from_slice(b"MZ");
        dll_buf[60..64].copy_from_slice(&128u32.to_le_bytes());
        dll_buf[128..132].copy_from_slice(b"PE\0\0");
        dll_buf[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
        dll_buf[134..136].copy_from_slice(&1u16.to_le_bytes());
        dll_buf[148..150].copy_from_slice(&240u16.to_le_bytes());
        dll_buf[150..152].copy_from_slice(&(0x0002u16 | 0x2000u16).to_le_bytes()); // DLL flag
        dll_buf[152..154].copy_from_slice(&0x020Bu16.to_le_bytes());
        fs::write(&p_dll, &dll_buf).unwrap();
        let _g4 = TempFileGuard(p_dll.clone());
        assert!(validate_pe_file(&p_dll).is_err());
    }

    #[test]
    fn parses_https_url_components() {
        let (h, p, pq) =
            parse_https_url("https://api.github.com/repos/trx7111/TrixWinTweaker/releases/latest")
                .expect("url ok");
        assert_eq!(h, "api.github.com");
        assert_eq!(p, 443);
        assert_eq!(pq, "/repos/trx7111/TrixWinTweaker/releases/latest");
        assert!(parse_https_url("http://example.com/file.exe").is_err());
    }
}
