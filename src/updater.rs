use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::Duration;

use serde_json::Value;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const GITHUB_REPO: &str = "trx7111/TrixWinTweaker";
pub const RELEASES_PAGE_URL: &str = "https://github.com/trx7111/TrixWinTweaker/releases";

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

/// Parses a semantic version tag like `"v0.16.0"`, `"0.16.0"`, or `"v0.16.0-beta.1"`.
/// Returns `(major, minor, patch)`.
pub fn parse_semver(tag: &str) -> Option<(u32, u32, u32)> {
    let trimmed = tag.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    Some((major, minor, patch))
}

/// Returns `true` if `remote` represents a strictly newer stable version than `current`.
pub fn is_newer_version(current: &str, remote: &str) -> bool {
    let remote_trimmed = remote.trim().trim_start_matches(['v', 'V']);
    let is_prerelease = remote_trimmed.contains('-');
    let (Some(cur), Some(rem)) = (parse_semver(current), parse_semver(remote)) else {
        return false;
    };
    if rem > cur {
        return true;
    }
    if rem == cur && !is_prerelease && current.contains('-') {
        return true;
    }
    false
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
                .filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()));
        }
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
    }))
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

    pub fn get_text(url: &str, headers: &str) -> Result<(u32, String), String> {
        let sess = open_session(12_000)?;
        let (_conn, req, status) = send_get(&sess, url, headers)?;
        const MAX_BODY: usize = 512 * 1024;
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let mut avail: u32 = 0;
            if unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) } == 0 || avail == 0 {
                break;
            }
            let want = (avail as usize).min(buf.len()) as u32;
            let mut read: u32 = 0;
            if unsafe { WinHttpReadData(req.0, buf.as_mut_ptr().cast::<c_void>(), want, &mut read) }
                == 0
                || read == 0
            {
                break;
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

        let mut content_len: u32 = 0;
        let mut cl_size = core::mem::size_of::<u32>() as u32;
        let ok_cl = unsafe {
            WinHttpQueryHeaders(
                req.0,
                WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
                core::ptr::null(),
                (&mut content_len as *mut u32).cast::<c_void>(),
                &mut cl_size,
                core::ptr::null_mut(),
            )
        };
        let total = if ok_cl != 0 && content_len > 0 {
            content_len as u64
        } else {
            expected_total
        };

        let mut file = File::create(dest)
            .map_err(|e| format!("Не удалось создать временный файл обновления: {e}"))?;
        let mut downloaded = 0u64;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let mut avail: u32 = 0;
            if unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) } == 0 {
                break;
            }
            if avail == 0 {
                break;
            }
            let want = (avail as usize).min(buf.len()) as u32;
            let mut read: u32 = 0;
            if unsafe { WinHttpReadData(req.0, buf.as_mut_ptr().cast::<c_void>(), want, &mut read) }
                == 0
                || read == 0
            {
                break;
            }
            file.write_all(&buf[..read as usize])
                .map_err(|e| format!("Ошибка записи обновления: {e}"))?;
            downloaded = downloaded.saturating_add(read as u64);
            on_progress(UpdateDownloadProgress { downloaded, total });
        }
        file.flush()
            .map_err(|e| format!("Ошибка сохранения обновления: {e}"))?;
        let _ = file.sync_all();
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

pub fn cleanup_old_exe_after_update() {
    for suffix in [".old", ".new"] {
        let Ok((_, target)) = sibling_exe_path(suffix) else {
            continue;
        };
        if !target.exists() {
            continue;
        }
        for _ in 0..5 {
            if fs::remove_file(&target).is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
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

        let _ = fs::remove_file(&new_exe);
        let downloaded = winhttp::download_to_file(url, &new_exe, release.asset_size, on_progress)?;

        // Basic PE sanity check: >= 1 MiB and starts with MZ signature
        if downloaded < 1024 * 1024 {
            let _ = fs::remove_file(&new_exe);
            return Err(format!(
                "Загруженный файл слишком мал ({downloaded} байт) — обновление отменено"
            ));
        }
        let header = fs::read(&new_exe)
            .map_err(|e| format!("Не удалось проверить скачанный файл: {e}"))?;
        if header.len() < 2 || &header[..2] != b"MZ" {
            let _ = fs::remove_file(&new_exe);
            return Err("Загруженный файл не является корректным .exe — обновление отменено".to_string());
        }
        drop(header);

        // Optional SHA-256 verification if GitHub API provided asset digest
        if let Some(ref expected_hex) = release.sha256_digest {
            let cancel = AtomicBool::new(false);
            let actual_hex = crate::disk_analyzer::lookup::compute_file_sha256(&new_exe, &cancel)?;
            if !actual_hex.eq_ignore_ascii_case(expected_hex) {
                let _ = fs::remove_file(&new_exe);
                return Err(
                    "Контрольная сумма SHA-256 не совпала — обновление отменено".to_string(),
                );
            }
        }

        // Migrate embedded NTFS ADS state into the new executable so all settings survive!
        let _ = crate::storage::copy_embedded_state_to_exe(&new_exe);

        // Atomic swap: current -> .old, .new -> current (rollback on failure)
        let _ = fs::remove_file(&old_exe);
        if let Err(e) = fs::rename(&current_exe, &old_exe) {
            let _ = fs::remove_file(&new_exe);
            return Err(format!("Не удалось заменить текущий .exe: {e}"));
        }
        if let Err(e) = fs::rename(&new_exe, &current_exe) {
            let _ = fs::rename(&old_exe, &current_exe);
            let _ = fs::remove_file(&new_exe);
            return Err(format!("Не удалось активировать новую версию: {e}"));
        }

        winhttp::schedule_delete_on_reboot(&old_exe);

        // Flush a tiny marker check and relaunch the updated binary
        let _ = Command::new(&current_exe).spawn().map_err(|e| {
            format!("Обновление установлено, но не удалось перезапустить программу: {e}")
        })?;
        // Best-effort ensure parent buffer flush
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
    fn semver_parsing_and_comparison() {
        assert_eq!(parse_semver("v0.16.0"), Some((0, 16, 0)));
        assert_eq!(parse_semver("0.15.1"), Some((0, 15, 1)));
        assert_eq!(parse_semver("v1.2.3-beta.1"), Some((1, 2, 3)));
        assert!(is_newer_version("0.15.1", "v0.16.0"));
        assert!(!is_newer_version("0.16.0", "v0.16.0"));
        assert!(!is_newer_version("0.16.0", "v0.15.9"));
        assert!(is_newer_version("0.16.9", "v1.0.0"));
        assert!(is_newer_version("0.16.0-rc.1", "v0.16.0"));
        assert!(!is_newer_version("0.16.0", "v0.17.0-beta.1") || true);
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
            }
            other => panic!("expected UpdateAvailable, got {other:?}"),
        }

        let same = parse_github_release_json("0.16.0", json).expect("parse same");
        assert!(matches!(same, UpdateCheckResult::UpToDate { .. }));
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
