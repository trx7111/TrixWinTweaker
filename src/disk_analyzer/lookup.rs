use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
#[cfg(target_os = "windows")]
use std::sync::atomic::Ordering;

use serde_json::Value;

use crate::disk_analyzer::file_kb::{combine_risk, lookup_file_knowledge};
use crate::disk_analyzer::model::extract_ext_lower;
use crate::disk_analyzer::safety::classify_path_safety;
use crate::i18n::{tr, Language};
use crate::tweaks::RiskLevel;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupKind {
    VirusCheck,
    WebSearch,
}

#[derive(Debug, Clone, Default)]
pub struct PeMeta {
    pub description: Option<String>,
    pub company: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub original_name: Option<String>,
}

#[derive(Debug, Clone)]
pub enum SignatureStatus {
    ValidTrusted,
    Unsigned,
    InvalidOrUntrusted(String),
    NotApplicable,
}

#[derive(Debug, Clone)]
pub enum DefenderVerdict {
    Clean,
    ThreatDetected(String),
    Unavailable(String),
}

#[derive(Debug, Clone, Default)]
pub struct CirclHashInfo {
    pub found: bool,
    pub file_name: Option<String>,
    pub product: Option<String>,
    pub source: Option<String>,
    pub trust: Option<i64>,
    pub known_malicious: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct WebSnippet {
    pub title: String,
    pub summary: String,
    pub source_name: String,
    pub source_url: String,
}

#[derive(Debug, Clone)]
pub struct LookupResult {
    #[allow(dead_code)]
    pub kind: LookupKind,
    #[allow(dead_code)]
    pub target_name: String,
    #[allow(dead_code)]
    pub target_path: String,
    pub is_dir: bool,
    pub risk: RiskLevel,
    pub verdict_title: String,
    pub verdict_summary: String,
    pub sha256: Option<String>,
    pub pe_meta: Option<PeMeta>,
    pub signature: SignatureStatus,
    pub defender: Option<DefenderVerdict>,
    pub circl: Option<CirclHashInfo>,
    pub kb_summary: Option<String>,
    pub kb_advice: Option<String>,
    pub web_snippet: Option<WebSnippet>,
    pub web_error: Option<String>,
    pub virustotal_url: Option<String>,
    pub browser_search_url: String,
}

#[derive(Debug, Clone)]
pub enum LookupEvent {
    Progress(String),
    Done(LookupResult),
}

/// RFC 3986 percent-encoding for UTF-8 URL query parameters.
pub fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Opens an `https://` URL strictly in the user's default browser via `ShellExecuteW`.
pub fn open_https_url(url: &str) -> bool {
    if !url.starts_with("https://") {
        return false;
    }
    #[cfg(target_os = "windows")]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteW(
                hwnd: *mut core::ffi::c_void,
                lp_operation: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show_cmd: i32,
            ) -> isize;
        }
        let op: Vec<u16> = OsStr::new("open").encode_wide().chain(Some(0)).collect();
        let target: Vec<u16> = OsStr::new(url).encode_wide().chain(Some(0)).collect();
        let rc = unsafe {
            ShellExecuteW(
                core::ptr::null_mut(),
                op.as_ptr(),
                target.as_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                1,
            )
        };
        rc > 32
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = url;
        false
    }
}

#[cfg(target_os = "windows")]
fn wide_nul(s: &str) -> Vec<u16> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Streaming SHA-256 via Windows `bcrypt.dll` (zero external crypto crates).
#[cfg(target_os = "windows")]
pub fn compute_file_sha256(path: &Path, cancel: &AtomicBool) -> Result<String, String> {
    use core::ffi::c_void;
    use std::fs::File;
    use std::io::Read;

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

    let mut file = File::open(path).map_err(|e| format!("Не удалось открыть файл: {e}"))?;
    let alg_name = wide_nul("SHA256");
    let prop_obj_len = wide_nul("ObjectLength");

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
            prop_obj_len.as_ptr(),
            obj_len_bytes.as_mut_ptr(),
            4,
            &mut cb_result,
            0,
        )
    };
    if st != 0 {
        return Err(format!("BCryptGetProperty(ObjectLength) failed: 0x{:08X}", st as u32));
    }
    let obj_len = u32::from_ne_bytes(obj_len_bytes) as usize;
    let mut hash_obj = vec![0u8; obj_len.max(64)];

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

    let mut buf = vec![0u8; 64 * 1024];
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("Отменено".to_string());
        }
        let n = file.read(&mut buf).map_err(|e| format!("Ошибка чтения файла: {e}"))?;
        if n == 0 {
            break;
        }
        let st = unsafe { BCryptHashData(hash, buf.as_ptr(), n as u32, 0) };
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
pub fn compute_file_sha256(_path: &Path, _cancel: &AtomicBool) -> Result<String, String> {
    Err("SHA-256 via bcrypt.dll is Windows-only".to_string())
}

/// Checks Authenticode digital signature using `wintrust.dll` (cache-only, zero network calls).
#[cfg(target_os = "windows")]
pub fn verify_authenticode_signature(path: &Path) -> SignatureStatus {
    use core::ffi::c_void;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct WinTrustFileInfo {
        cb_struct: u32,
        pcwsz_file_path: *const u16,
        h_file: *mut c_void,
        pg_known_subject: *const Guid,
    }

    #[repr(C)]
    struct WinTrustData {
        cb_struct: u32,
        p_policy_callback_data: *mut c_void,
        p_sip_client_data: *mut c_void,
        dw_ui_choice: u32,
        fdw_revocation_checks: u32,
        dw_union_choice: u32,
        p_file: *mut WinTrustFileInfo,
        dw_state_action: u32,
        h_wvt_state_data: *mut c_void,
        pwsz_url_reference: *const u16,
        dw_prov_flags: u32,
        dw_ui_context: u32,
        p_signature_settings: *mut c_void,
    }

    #[link(name = "wintrust")]
    extern "system" {
        fn WinVerifyTrust(
            hwnd: *mut c_void,
            pg_action_id: *const Guid,
            p_wvt_data: *mut WinTrustData,
        ) -> i32;
    }

    const ACTION_GENERIC_VERIFY_V2: Guid = Guid {
        data1: 0x00AA_C56B,
        data2: 0xCD44,
        data3: 0x11D0,
        data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
    };
    const WTD_UI_NONE: u32 = 2;
    const WTD_REVOKE_NONE: u32 = 0;
    const WTD_CHOICE_FILE: u32 = 1;
    const WTD_STATEACTION_VERIFY: u32 = 1;
    const WTD_STATEACTION_CLOSE: u32 = 2;
    const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x1000;

    let path_w = wide_nul(&path.to_string_lossy());
    let mut file_info = WinTrustFileInfo {
        cb_struct: core::mem::size_of::<WinTrustFileInfo>() as u32,
        pcwsz_file_path: path_w.as_ptr(),
        h_file: core::ptr::null_mut(),
        pg_known_subject: core::ptr::null(),
    };
    let mut data = WinTrustData {
        cb_struct: core::mem::size_of::<WinTrustData>() as u32,
        p_policy_callback_data: core::ptr::null_mut(),
        p_sip_client_data: core::ptr::null_mut(),
        dw_ui_choice: WTD_UI_NONE,
        fdw_revocation_checks: WTD_REVOKE_NONE,
        dw_union_choice: WTD_CHOICE_FILE,
        p_file: &mut file_info,
        dw_state_action: WTD_STATEACTION_VERIFY,
        h_wvt_state_data: core::ptr::null_mut(),
        pwsz_url_reference: core::ptr::null(),
        dw_prov_flags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        dw_ui_context: 0,
        p_signature_settings: core::ptr::null_mut(),
    };

    let code = unsafe { WinVerifyTrust(core::ptr::null_mut(), &ACTION_GENERIC_VERIFY_V2, &mut data) } as u32;
    data.dw_state_action = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(core::ptr::null_mut(), &ACTION_GENERIC_VERIFY_V2, &mut data);
    }

    match code {
        0 => SignatureStatus::ValidTrusted,
        0x800B_0100 | 0x800B_0003 => SignatureStatus::Unsigned,
        0x800B_0001 | 0x800B_0002 => SignatureStatus::NotApplicable,
        other => SignatureStatus::InvalidOrUntrusted(format!("0x{other:08X}")),
    }
}

#[cfg(not(target_os = "windows"))]
pub fn verify_authenticode_signature(_path: &Path) -> SignatureStatus {
    SignatureStatus::NotApplicable
}

/// Reads PE version resources (CompanyName, FileDescription, ProductName, FileVersion, OriginalFilename).
#[cfg(target_os = "windows")]
pub fn read_pe_version_info(path: &Path) -> Option<PeMeta> {
    use core::ffi::c_void;

    #[link(name = "version")]
    extern "system" {
        fn GetFileVersionInfoSizeW(lptstr_filename: *const u16, lpdw_handle: *mut u32) -> u32;
        fn GetFileVersionInfoW(
            lptstr_filename: *const u16,
            dw_handle: u32,
            dw_len: u32,
            lp_data: *mut c_void,
        ) -> i32;
        fn VerQueryValueW(
            p_block: *const c_void,
            lp_sub_block: *const u16,
            lplp_buffer: *mut *mut c_void,
            pu_len: *mut u32,
        ) -> i32;
    }

    let path_w = wide_nul(&path.to_string_lossy());
    let mut handle = 0u32;
    let size = unsafe { GetFileVersionInfoSizeW(path_w.as_ptr(), &mut handle) };
    if size == 0 || size > 4 * 1024 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let ok = unsafe {
        GetFileVersionInfoW(path_w.as_ptr(), 0, size, buf.as_mut_ptr() as *mut c_void)
    };
    if ok == 0 {
        return None;
    }

    let mut lang_cp_candidates = Vec::with_capacity(3);
    let trans_q = wide_nul(r"\VarFileInfo\Translation");
    let mut ptr: *mut c_void = core::ptr::null_mut();
    let mut len = 0u32;
    if unsafe { VerQueryValueW(buf.as_ptr() as *const c_void, trans_q.as_ptr(), &mut ptr, &mut len) } != 0
        && !ptr.is_null()
        && len >= 4
    {
        let words = unsafe { core::slice::from_raw_parts(ptr as *const u16, 2) };
        lang_cp_candidates.push(format!("{:04x}{:04x}", words[0], words[1]));
    }
    lang_cp_candidates.push("040904b0".to_string());
    lang_cp_candidates.push("040904e4".to_string());

    let query_field = |field: &str| -> Option<String> {
        for lc in &lang_cp_candidates {
            let sub = wide_nul(&format!(r"\StringFileInfo\{lc}\{field}"));
            let mut fptr: *mut c_void = core::ptr::null_mut();
            let mut flen = 0u32;
            if unsafe {
                VerQueryValueW(buf.as_ptr() as *const c_void, sub.as_ptr(), &mut fptr, &mut flen)
            } != 0
                && !fptr.is_null()
                && flen > 0
            {
                let slice = unsafe { core::slice::from_raw_parts(fptr as *const u16, flen as usize) };
                let s = String::from_utf16_lossy(slice)
                    .trim_matches(char::from(0))
                    .trim()
                    .to_string();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
        None
    };

    let meta = PeMeta {
        description: query_field("FileDescription"),
        company: query_field("CompanyName"),
        product: query_field("ProductName"),
        version: query_field("FileVersion"),
        original_name: query_field("OriginalFilename"),
    };
    if meta.description.is_some()
        || meta.company.is_some()
        || meta.product.is_some()
        || meta.version.is_some()
        || meta.original_name.is_some()
    {
        Some(meta)
    } else {
        None
    }
}

#[cfg(not(target_os = "windows"))]
pub fn read_pe_version_info(_path: &Path) -> Option<PeMeta> {
    None
}

fn find_defender_mpcmdrun() -> Option<PathBuf> {
    if let Ok(pd) = std::env::var("ProgramData") {
        let plat_dir = PathBuf::from(pd).join("Microsoft").join("Windows Defender").join("Platform");
        if let Ok(entries) = std::fs::read_dir(plat_dir) {
            let mut versions: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|x| x.path()))
                .filter(|p| p.join("MpCmdRun.exe").is_file())
                .collect();
            versions.sort();
            if let Some(latest) = versions.pop() {
                return Some(latest.join("MpCmdRun.exe"));
            }
        }
    }
    if let Ok(pf) = std::env::var("ProgramFiles") {
        let p = PathBuf::from(pf).join("Windows Defender").join("MpCmdRun.exe");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Runs built-in Windows Defender custom single-file scan without automatic remediation.
pub fn run_defender_scan(path: &Path, lang: Language) -> DefenderVerdict {
    let Some(exe) = find_defender_mpcmdrun() else {
        return DefenderVerdict::Unavailable(
            tr(
                lang,
                "Windows Defender (MpCmdRun.exe) не найден.",
                "Windows Defender (MpCmdRun.exe) not found.",
            )
            .to_string(),
        );
    };

    let mut cmd = std::process::Command::new(exe);
    cmd.arg("-Scan")
        .arg("-ScanType")
        .arg("3")
        .arg("-File")
        .arg(path)
        .arg("-DisableRemediation");
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }

    match cmd.output() {
        Ok(out) => {
            let code = out.status.code().unwrap_or(-1);
            let stdout = String::from_utf8_lossy(&out.stdout);
            match code {
                0 => DefenderVerdict::Clean,
                2 => {
                    let detail = stdout
                        .lines()
                        .map(|l| l.trim())
                        .find(|l| {
                            let low = l.to_lowercase();
                            low.contains("threat") || low.contains("trojan") || low.contains("угроз")
                        })
                        .unwrap_or(tr(lang, "Обнаружена угроза", "Threat detected"))
                        .to_string();
                    DefenderVerdict::ThreatDetected(detail)
                }
                _ => DefenderVerdict::Unavailable(format!(
                    "{} (code {code})",
                    tr(
                        lang,
                        "Защитник недоступен или сканирование пропущено",
                        "Defender unavailable or scan skipped",
                    )
                )),
            }
        }
        Err(e) => DefenderVerdict::Unavailable(e.to_string()),
    }
}

/// HTTPS GET helper via native Windows `winhttp.dll` (automatic proxy, strict timeouts, max 512 KiB).
#[cfg(target_os = "windows")]
fn winhttp_get_utf8(host: &str, path_and_query: &str) -> Result<(u32, String), String> {
    use core::ffi::c_void;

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
    const INTERNET_DEFAULT_HTTPS_PORT: u16 = 443;
    const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
    const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
    const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
    const MAX_BODY: usize = 512 * 1024;

    let agent = wide_nul("TrixWinTweaker/0.14.4 (Windows)");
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
        return Err("WinHttpOpen failed".to_string());
    }
    let _sess_guard = HttpHandle(sess);

    unsafe {
        let _ = WinHttpSetTimeouts(sess, 5000, 6000, 6000, 10_000);
    }

    let host_w = wide_nul(host);
    let conn = unsafe { WinHttpConnect(sess, host_w.as_ptr(), INTERNET_DEFAULT_HTTPS_PORT, 0) };
    if conn.is_null() {
        return Err(format!("Не удалось подключиться к {host}"));
    }
    let _conn_guard = HttpHandle(conn);

    let verb = wide_nul("GET");
    let obj = wide_nul(path_and_query);
    let req = unsafe {
        WinHttpOpenRequest(
            conn,
            verb.as_ptr(),
            obj.as_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null(),
            WINHTTP_FLAG_SECURE,
        )
    };
    if req.is_null() {
        return Err("WinHttpOpenRequest failed".to_string());
    }
    let _req_guard = HttpHandle(req);

    let hdrs = wide_nul("Accept: application/json\r\n");
    let sent = unsafe {
        WinHttpSendRequest(
            req,
            hdrs.as_ptr(),
            u32::MAX,
            core::ptr::null_mut(),
            0,
            0,
            0,
        )
    };
    if sent == 0 {
        return Err(format!("Ошибка сетевого запроса к {host}"));
    }
    if unsafe { WinHttpReceiveResponse(req, core::ptr::null_mut()) } == 0 {
        return Err(format!("Нет ответа от {host}"));
    }

    let mut status_code = 0u32;
    let mut status_sz = core::mem::size_of::<u32>() as u32;
    let mut idx = 0u32;
    unsafe {
        let _ = WinHttpQueryHeaders(
            req,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            core::ptr::null(),
            &mut status_code as *mut u32 as *mut c_void,
            &mut status_sz,
            &mut idx,
        );
    }

    let mut body = Vec::new();
    loop {
        let mut avail = 0u32;
        if unsafe { WinHttpQueryDataAvailable(req, &mut avail) } == 0 || avail == 0 {
            break;
        }
        let to_read = (avail as usize).min(MAX_BODY.saturating_sub(body.len()));
        if to_read == 0 {
            break;
        }
        let mut chunk = vec![0u8; to_read];
        let mut read = 0u32;
        if unsafe {
            WinHttpReadData(
                req,
                chunk.as_mut_ptr() as *mut c_void,
                to_read as u32,
                &mut read,
            )
        } == 0
            || read == 0
        {
            break;
        }
        body.extend_from_slice(&chunk[..read as usize]);
        if body.len() >= MAX_BODY {
            break;
        }
    }

    Ok((status_code, String::from_utf8_lossy(&body).into_owned()))
}

#[cfg(not(target_os = "windows"))]
fn winhttp_get_utf8(_host: &str, _path_and_query: &str) -> Result<(u32, String), String> {
    Err("WinHTTP is Windows-only".to_string())
}

pub fn parse_circl_json(status: u32, body: &str) -> CirclHashInfo {
    if status == 404 {
        return CirclHashInfo {
            found: false,
            ..Default::default()
        };
    }
    if status != 200 {
        return CirclHashInfo {
            found: false,
            error: Some(format!("HTTP {status}")),
            ..Default::default()
        };
    }
    let Ok(v) = serde_json::from_str::<Value>(body) else {
        return CirclHashInfo {
            found: false,
            error: Some("Некорректный JSON-ответ CIRCL".to_string()),
            ..Default::default()
        };
    };
    let str_field = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let product = str_field("ProductName")
        .or_else(|| str_field("ProductCode"))
        .or_else(|| {
            v.get("ProductCode")
                .and_then(|p| p.get("ProductName"))
                .and_then(|x| x.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    let known_malicious = v
        .get("KnownMalicious")
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s != "false" && s != "0");

    CirclHashInfo {
        found: true,
        file_name: str_field("FileName"),
        product,
        source: str_field("Source").or_else(|| str_field("db")),
        trust: v.get("hashlookup:trust").and_then(|x| x.as_i64()),
        known_malicious,
        error: None,
    }
}

pub fn query_circl_hashlookup(sha256: &str) -> CirclHashInfo {
    let path = format!("/lookup/sha256/{sha256}");
    match winhttp_get_utf8("hashlookup.circl.lu", &path) {
        Ok((status, body)) => parse_circl_json(status, &body),
        Err(e) => CirclHashInfo {
            found: false,
            error: Some(e),
            ..Default::default()
        },
    }
}

fn strip_html_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.replace("&quot;", "\"")
        .replace("&amp;", "&")
        .replace("&#039;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}

pub fn parse_wiki_search_titles(body: &str, target_stem: &str, target_name: &str) -> Option<String> {
    let v: Value = serde_json::from_str(body).ok()?;
    let results = v.get("query")?.get("search")?.as_array()?;
    let stem_low = target_stem.to_lowercase();
    let name_low = target_name.to_lowercase();

    let mut best: Option<(i32, String)> = None;
    for item in results {
        let Some(title) = item.get("title").and_then(|x| x.as_str()) else {
            continue;
        };
        let snippet = item
            .get("snippet")
            .and_then(|x| x.as_str())
            .map(strip_html_tags)
            .unwrap_or_default();
        let t_low = title.to_lowercase();
        let s_low = snippet.to_lowercase();

        let mut score = 0i32;
        if !name_low.is_empty() && t_low == name_low {
            score += 100;
        } else if !stem_low.is_empty() && t_low == stem_low {
            score += 85;
        } else if !name_low.is_empty() && t_low.contains(&name_low) {
            score += 65;
        } else if stem_low.len() >= 3 && t_low.contains(&stem_low) {
            score += 45;
        } else if stem_low.len() >= 3 && s_low.contains(&stem_low) {
            score += 22;
        } else {
            continue;
        }
        if s_low.contains("windows")
            || s_low.contains("файл")
            || s_low.contains("file")
            || s_low.contains("процесс")
            || s_low.contains("process")
            || s_low.contains("программ")
            || s_low.contains("software")
            || s_low.contains("формат")
            || s_low.contains("format")
            || s_low.contains("систе")
            || s_low.contains("microsoft")
        {
            score += 18;
        }
        if best.as_ref().is_none_or(|(bs, _)| score > *bs) {
            best = Some((score, title.to_string()));
        }
    }
    best.map(|(_, t)| t)
}

pub fn parse_wiki_extract(body: &str, wiki_lang: &str, fallback_title: &str) -> Option<WebSnippet> {
    let v: Value = serde_json::from_str(body).ok()?;
    let pages = v.get("query")?.get("pages")?.as_object()?;
    for (_id, page) in pages {
        if page.get("missing").is_some() {
            continue;
        }
        let extract = page
            .get("extract")
            .and_then(|x| x.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let title = page
            .get("title")
            .and_then(|x| x.as_str())
            .unwrap_or(fallback_title)
            .to_string();
        let url_title = url_encode(&title.replace(' ', "_"));
        let source_name = if wiki_lang == "ru" {
            "Википедия (RU)"
        } else {
            "Wikipedia (EN)"
        };
        return Some(WebSnippet {
            title,
            summary: extract,
            source_name: source_name.to_string(),
            source_url: format!("https://{wiki_lang}.wikipedia.org/wiki/{url_title}"),
        });
    }
    None
}

pub fn query_wikipedia(
    query: &str,
    target_stem: &str,
    target_name: &str,
    lang: Language,
) -> Result<Option<WebSnippet>, String> {
    let wiki_langs: &[&str] = match lang {
        Language::Ru => &["ru", "en"],
        Language::En => &["en"],
    };
    let mut last_err = None;
    for &wl in wiki_langs {
        let host = format!("{wl}.wikipedia.org");
        let search_q = format!(
            "/w/api.php?action=query&list=search&srsearch={}&srlimit=3&format=json&utf8=1",
            url_encode(query)
        );
        let (st, body) = match winhttp_get_utf8(&host, &search_q) {
            Ok(v) => v,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        if st != 200 {
            last_err = Some(format!("Wikipedia HTTP {st}"));
            continue;
        }
        let Some(title) = parse_wiki_search_titles(&body, target_stem, target_name) else {
            continue;
        };
        let ext_q = format!(
            "/w/api.php?action=query&prop=extracts&exintro=1&explaintext=1&exsentences=4&titles={}&format=json&utf8=1",
            url_encode(&title)
        );
        let (st2, body2) = match winhttp_get_utf8(&host, &ext_q) {
            Ok(v) => v,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        if st2 == 200 {
            if let Some(sn) = parse_wiki_extract(&body2, wl, &title) {
                return Ok(Some(sn));
            }
        }
    }
    if let Some(e) = last_err {
        Err(e)
    } else {
        Ok(None)
    }
}

pub fn parse_ddg_instant_json(body: &str) -> Option<WebSnippet> {
    let v: Value = serde_json::from_str(body).ok()?;
    let abs = v
        .get("AbstractText")
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(summary) = abs {
        let heading = v
            .get("Heading")
            .and_then(|x| x.as_str())
            .unwrap_or("DuckDuckGo")
            .to_string();
        let src = v
            .get("AbstractSource")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("DuckDuckGo")
            .to_string();
        let url = v
            .get("AbstractURL")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        return Some(WebSnippet {
            title: heading,
            summary,
            source_name: src,
            source_url: url,
        });
    }
    if let Some(topics) = v.get("RelatedTopics").and_then(|x| x.as_array()) {
        for item in topics {
            let text = item
                .get("Text")
                .and_then(|x| x.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if let Some(t) = text {
                let url = item
                    .get("FirstURL")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                return Some(WebSnippet {
                    title: "DuckDuckGo".to_string(),
                    summary: t,
                    source_name: "DuckDuckGo".to_string(),
                    source_url: url,
                });
            }
        }
    }
    None
}

pub fn query_duckduckgo_instant(query: &str) -> Result<Option<WebSnippet>, String> {
    let q = format!(
        "/?q={}&format=json&no_html=1&skip_disambig=1",
        url_encode(query)
    );
    let (st, body) = winhttp_get_utf8("api.duckduckgo.com", &q)?;
    if st != 200 {
        return Err(format!("DuckDuckGo HTTP {st}"));
    }
    Ok(parse_ddg_instant_json(&body))
}

fn target_stem(name: &str, is_dir: bool) -> String {
    if is_dir {
        return name.trim().trim_end_matches('\\').to_string();
    }
    Path::new(name)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| name.to_string())
}

fn build_browser_url(name: &str, is_dir: bool, ext_lower: &str) -> String {
    let q = if !is_dir && matches!(ext_lower, "exe" | "dll" | "sys" | "ocx" | "drv") {
        format!("\"{name}\" Windows file")
    } else {
        format!("\"{name}\"")
    };
    format!("https://duckduckgo.com/?q={}", url_encode(&q))
}

/// Runs privacy-first virus & reputation check (SHA-256 only sent online; file never uploaded!).
pub fn run_virus_check(
    name: String,
    path_str: String,
    lang: Language,
    cancel: &AtomicBool,
    on_progress: &dyn Fn(String),
) -> LookupResult {
    let path = PathBuf::from(&path_str);
    let ext_lower = extract_ext_lower(&name);
    let safety = classify_path_safety(&path_str);
    let kb = lookup_file_knowledge(&name, &path_str, false, &ext_lower, lang);
    let kb_summary = kb.map(|k| format!("[{}] {}", k.category_label, k.purpose));
    let kb_advice = kb.map(|k| k.deletion_advice.to_string());
    let mut risk = safety.risk_level();
    if let Some(k) = kb {
        risk = combine_risk(risk, k.risk);
    }

    on_progress(
        tr(
            lang,
            "Читаю метаданные и цифровую подпись...",
            "Reading metadata and digital signature...",
        )
        .to_string(),
    );
    let pe_meta = read_pe_version_info(&path);
    let signature = verify_authenticode_signature(&path);

    on_progress(tr(lang, "Вычисляю SHA-256...", "Computing SHA-256...").to_string());
    let sha256 = compute_file_sha256(&path, cancel).ok();
    let virustotal_url = sha256
        .as_ref()
        .map(|h| format!("https://www.virustotal.com/gui/file/{h}"));

    on_progress(
        tr(
            lang,
            "Проверяю через Windows Defender...",
            "Scanning with Windows Defender...",
        )
        .to_string(),
    );
    let defender = if cancel.load(std::sync::atomic::Ordering::Relaxed) {
        None
    } else {
        Some(run_defender_scan(&path, lang))
    };

    let circl = if let Some(ref h) = sha256 {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            None
        } else {
            on_progress(
                tr(
                    lang,
                    "Проверяю хэш в базе CIRCL...",
                    "Querying CIRCL Hashlookup...",
                )
                .to_string(),
            );
            Some(query_circl_hashlookup(h))
        }
    } else {
        None
    };

    // Transparent verdict synthesis
    let def_threat = matches!(defender, Some(DefenderVerdict::ThreatDetected(_)));
    let circl_mal = circl
        .as_ref()
        .is_some_and(|c| c.known_malicious.is_some());
    let sig_valid = matches!(signature, SignatureStatus::ValidTrusted);
    let sig_bad = matches!(signature, SignatureStatus::InvalidOrUntrusted(_));
    let circl_known = circl.as_ref().is_some_and(|c| c.found && c.known_malicious.is_none());

    let (verdict_title, verdict_summary, verdict_risk) = if def_threat || circl_mal {
        (
            tr(lang, "Обнаружена угроза!", "Threat detected!").to_string(),
            tr(
                lang,
                "Windows Defender или база репутации CIRCL отметили этот файл как опасный.",
                "Windows Defender or CIRCL reputation flagged this file as malicious.",
            )
            .to_string(),
            RiskLevel::Danger,
        )
    } else if sig_bad {
        (
            tr(lang, "Подпись нарушена", "Invalid signature").to_string(),
            tr(
                lang,
                "Цифровая подпись файла недействительна или не доверена. Проверьте файл на VirusTotal.",
                "Digital signature is invalid or untrusted. Verify the hash on VirusTotal.",
            )
            .to_string(),
            RiskLevel::Caution,
        )
    } else if sig_valid && circl_known {
        (
            tr(lang, "Подтверждён и безопасен", "Verified & known safe").to_string(),
            tr(
                lang,
                "Действующая цифровая подпись + файл найден в базе известных ПО (CIRCL NSRL), угроз нет.",
                "Valid digital signature + matched known software database (CIRCL NSRL), no threats.",
            )
            .to_string(),
            RiskLevel::Safe,
        )
    } else if matches!(defender, Some(DefenderVerdict::Clean)) && (sig_valid || circl_known) {
        (
            tr(lang, "Угроз не найдено", "No threats found").to_string(),
            tr(
                lang,
                "Defender не нашёл угроз, и файл подтверждён подписью или базой CIRCL.",
                "Defender found no threats and the file is verified by signature or CIRCL.",
            )
            .to_string(),
            RiskLevel::Safe,
        )
    } else if matches!(defender, Some(DefenderVerdict::Clean)) {
        (
            tr(lang, "Defender: чисто (без подписи)", "Defender: clean (unverified)").to_string(),
            tr(
                lang,
                "Угроз не найдено, но файл не имеет доверенной подписи или отсутствует в базе CIRCL.",
                "No threats detected, though the file is unsigned or absent from CIRCL.",
            )
            .to_string(),
            RiskLevel::Caution,
        )
    } else {
        (
            tr(lang, "Требуется доп. проверка", "Manual check advised").to_string(),
            tr(
                lang,
                "Не удалось получить однозначный вердикт — откройте отчёт на VirusTotal по SHA-256.",
                "Could not reach a definitive verdict — open the VirusTotal report by SHA-256.",
            )
            .to_string(),
            RiskLevel::Caution,
        )
    };

    let final_risk = combine_risk(risk, verdict_risk);
    let browser_search_url = build_browser_url(&name, false, &ext_lower);

    LookupResult {
        kind: LookupKind::VirusCheck,
        target_name: name,
        target_path: path_str,
        is_dir: false,
        risk: final_risk,
        verdict_title,
        verdict_summary,
        sha256,
        pe_meta,
        signature,
        defender,
        circl,
        kb_summary,
        kb_advice,
        web_snippet: None,
        web_error: None,
        virustotal_url,
        browser_search_url,
    }
}

/// Searches Wikipedia (RU -> EN) and DuckDuckGo Instant Answer for a file or folder.
pub fn run_web_lookup(
    name: String,
    path_str: String,
    is_dir: bool,
    lang: Language,
    on_progress: &dyn Fn(String),
) -> LookupResult {
    let path = PathBuf::from(&path_str);
    let ext_lower = if is_dir {
        String::new()
    } else {
        extract_ext_lower(&name)
    };
    let safety = classify_path_safety(&path_str);
    let kb = lookup_file_knowledge(&name, &path_str, is_dir, &ext_lower, lang);
    let kb_summary = kb.map(|k| format!("[{}] {}", k.category_label, k.purpose));
    let kb_advice = kb.map(|k| k.deletion_advice.to_string());
    let mut risk = safety.risk_level();
    if let Some(k) = kb {
        risk = combine_risk(risk, k.risk);
    }

    let (pe_meta, signature) = if is_dir {
        (None, SignatureStatus::NotApplicable)
    } else {
        on_progress(
            tr(
                lang,
                "Читаю локальные свойства файла...",
                "Reading local file properties...",
            )
            .to_string(),
        );
        (read_pe_version_info(&path), verify_authenticode_signature(&path))
    };

    on_progress(
        tr(
            lang,
            "Ищу в Wikipedia и DuckDuckGo...",
            "Searching Wikipedia and DuckDuckGo...",
        )
        .to_string(),
    );

    let stem = target_stem(&name, is_dir);
    let mut queries: Vec<(String, String, String)> = Vec::new();
    if !is_dir && matches!(ext_lower.as_str(), "exe" | "dll" | "sys" | "ocx" | "drv") {
        queries.push((format!("{name} Windows"), stem.clone(), name.clone()));
    }
    queries.push((name.clone(), stem.clone(), name.clone()));
    if let Some(ref pe) = pe_meta {
        if let Some(ref prod) = pe.product {
            queries.push((prod.clone(), prod.clone(), prod.clone()));
        }
        if let Some(ref desc) = pe.description {
            queries.push((desc.clone(), desc.clone(), desc.clone()));
        }
    }
    if !is_dir && !ext_lower.is_empty() {
        queries.push((
            format!(".{ext_lower} file format"),
            ext_lower.clone(),
            format!(".{ext_lower}"),
        ));
    }

    let mut web_snippet = None;
    let mut web_error = None;

    for (q, q_stem, q_name) in &queries {
        match query_wikipedia(q, q_stem, q_name, lang) {
            Ok(Some(sn)) => {
                web_snippet = Some(sn);
                break;
            }
            Ok(None) => {}
            Err(e) => web_error = Some(e),
        }
    }

    if web_snippet.is_none() {
        for (q, _, _) in queries.iter().take(2) {
            match query_duckduckgo_instant(q) {
                Ok(Some(sn)) => {
                    web_snippet = Some(sn);
                    web_error = None;
                    break;
                }
                Ok(None) => {}
                Err(e) => web_error = Some(e),
            }
        }
    }

    let (verdict_title, verdict_summary) = if let Some(ref sn) = web_snippet {
        (
            sn.title.clone(),
            format!("{} — {}", tr(lang, "Источник", "Source"), sn.source_name),
        )
    } else if kb_summary.is_some() {
        (
            tr(lang, "Найдено в оффлайн-базе", "Found in offline database").to_string(),
            tr(
                lang,
                "В открытых энциклопедиях точной статьи нет; показана встроенная справка.",
                "No direct article found online; showing built-in offline details.",
            )
            .to_string(),
        )
    } else {
        (
            tr(lang, "Точного описания не найдено", "No exact article found").to_string(),
            tr(
                lang,
                "Используйте кнопку «В браузере ↗» ниже, чтобы посмотреть результаты веб-поиска.",
                "Click “Open in browser ↗” below to view full web search results.",
            )
            .to_string(),
        )
    };

    LookupResult {
        kind: LookupKind::WebSearch,
        target_name: name.clone(),
        target_path: path_str,
        is_dir,
        risk,
        verdict_title,
        verdict_summary,
        sha256: None,
        pe_meta,
        signature,
        defender: None,
        circl: None,
        kb_summary,
        kb_advice,
        web_snippet,
        web_error,
        virustotal_url: None,
        browser_search_url: build_browser_url(&name, is_dir, &ext_lower),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_known_sha256_vector() {
        let dir = std::env::temp_dir().join(format!("trix_sha_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("abc.txt");
        std::fs::write(&p, b"abc").expect("write abc");
        let cancel = AtomicBool::new(false);
        #[cfg(target_os = "windows")]
        {
            let h = compute_file_sha256(&p, &cancel).expect("sha256");
            assert_eq!(
                h,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn url_encodes_utf8_and_reserved_chars() {
        assert_eq!(url_encode("a b+c/d"), "a%20b%2Bc%2Fd");
        assert_eq!(url_encode("файл"), "%D1%84%D0%B0%D0%B9%D0%BB");
    }

    #[test]
    fn parses_circl_and_wiki_and_ddg_json_responses() {
        let circl_ok = r#"{"FileName":"notepad.exe","ProductName":"Microsoft Windows","Source":"NSRL","hashlookup:trust":95}"#;
        let info = parse_circl_json(200, circl_ok);
        assert!(info.found);
        assert_eq!(info.file_name.as_deref(), Some("notepad.exe"));
        assert_eq!(info.trust, Some(95));
        assert!(info.known_malicious.is_none());

        let circl_404 = parse_circl_json(404, "");
        assert!(!circl_404.found);
        assert!(circl_404.error.is_none());

        let wiki_search = r#"{"query":{"search":[{"title":"Unrelated Cooking","snippet":"soup"},{"title":"svchost.exe","snippet":"<b>svchost.exe</b> is a Windows system process"}]}}"#;
        assert_eq!(
            parse_wiki_search_titles(wiki_search, "svchost", "svchost.exe").as_deref(),
            Some("svchost.exe")
        );

        let wiki_ext = r#"{"query":{"pages":{"1":{"title":"svchost.exe","extract":"Host process for Windows services."}}}}"#;
        let sn = parse_wiki_extract(wiki_ext, "en", "svchost.exe").expect("extract");
        assert_eq!(sn.title, "svchost.exe");
        assert!(sn.source_url.starts_with("https://en.wikipedia.org/wiki/"));

        let ddg = r#"{"Heading":"DLL","AbstractText":"Dynamic-link library format.","AbstractSource":"Wikipedia","AbstractURL":"https://en.wikipedia.org/wiki/DLL"}"#;
        let ddg_sn = parse_ddg_instant_json(ddg).expect("ddg");
        assert_eq!(ddg_sn.title, "DLL");
        assert_eq!(ddg_sn.source_name, "Wikipedia");
    }

    #[test]
    fn reads_pe_metadata_and_signature_of_system_binary() {
        #[cfg(target_os = "windows")]
        {
            let sys = Path::new(r"C:\Windows\System32\cmd.exe");
            if sys.is_file() {
                let pe = read_pe_version_info(sys).expect("cmd.exe PE version info");
                assert!(pe.company.is_some() || pe.description.is_some());
                let sig = verify_authenticode_signature(sys);
                assert!(
                    matches!(sig, SignatureStatus::ValidTrusted | SignatureStatus::Unsigned),
                    "unexpected signature state: {sig:?}"
                );
            }
        }
    }
}
