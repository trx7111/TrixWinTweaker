//! Native Windows Disk Cleanup (`cleanmgr`) COM client using the documented
//! `IEmptyVolumeCache` / `IEmptyVolumeCache2` interfaces (`EmptyVC.h`).
//!
//! This allows TrixWinTweaker to query and clean system-managed Windows caches
//! (`Update Cleanup`, `Windows Defender`, `Delivery Optimization Files`,
//! `Thumbnail Cache`, `Internet Cache Files`, `Previous Installations`, etc.)
//! through Microsoft's own official service handlers — no external scripts,
//! no spawned `cleanmgr.exe` windows, and no unsafe permission hacks.

#[cfg(target_os = "windows")]
mod win {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use std::sync::Arc;

    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;

    const VOLUME_CACHES_PATH: &str =
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches";

    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const CLSCTX_INPROC_AND_LOCAL: u32 = 0x1 | 0x4;

    const S_OK: i32 = 0;
    const S_FALSE: i32 = 1;
    const E_NOINTERFACE: i32 = 0x8000_4002_u32 as i32;

    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const IID_IUNKNOWN: Guid = Guid {
        data1: 0x0000_0000,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };

    const IID_IEMPTYVOLUMECACHECALLBACK: Guid = Guid {
        data1: 0x6E79_3361,
        data2: 0x73C6,
        data3: 0x11D0,
        data4: [0x84, 0x69, 0x00, 0xAA, 0x00, 0x44, 0x29, 0x01],
    };

    const IID_IEMPTYVOLUMECACHE: Guid = Guid {
        data1: 0x8FCE_5227,
        data2: 0x04DA,
        data3: 0x11D1,
        data4: [0xA0, 0x04, 0x00, 0x80, 0x5F, 0x8A, 0xBE, 0x06],
    };

    const IID_IEMPTYVOLUMECACHE2: Guid = Guid {
        data1: 0x02B7_E3BA,
        data2: 0x4DB3,
        data3: 0x11D2,
        data4: [0xB2, 0xD9, 0x00, 0xC0, 0x4F, 0x8E, 0xEC, 0x8C],
    };

    #[repr(C)]
    struct IUnknownVtbl {
        query_interface: unsafe extern "system" fn(
            this: *mut c_void,
            riid: *const Guid,
            ppv: *mut *mut c_void,
        ) -> i32,
        add_ref: unsafe extern "system" fn(this: *mut c_void) -> u32,
        release: unsafe extern "system" fn(this: *mut c_void) -> u32,
    }

    #[repr(C)]
    struct IEmptyVolumeCacheCallBackVtbl {
        base: IUnknownVtbl,
        scan_progress: unsafe extern "system" fn(
            this: *mut c_void,
            dwl_space_used: u64,
            dw_flags: u32,
            pcwsz_status: *const u16,
        ) -> i32,
        purge_progress: unsafe extern "system" fn(
            this: *mut c_void,
            dwl_space_freed: u64,
            dwl_space_to_free: u64,
            dw_flags: u32,
            pcwsz_status: *const u16,
        ) -> i32,
    }

    #[repr(C)]
    struct IEmptyVolumeCacheVtbl {
        base: IUnknownVtbl,
        initialize: unsafe extern "system" fn(
            this: *mut c_void,
            hk_reg_key: isize,
            pcwsz_volume: *const u16,
            ppwsz_display_name: *mut *mut u16,
            ppwsz_description: *mut *mut u16,
            pdw_flags: *mut u32,
        ) -> i32,
        get_space_used: unsafe extern "system" fn(
            this: *mut c_void,
            pdwl_space_used: *mut u64,
            picb: *mut c_void,
        ) -> i32,
        purge: unsafe extern "system" fn(
            this: *mut c_void,
            dwl_space_to_free: u64,
            picb: *mut c_void,
        ) -> i32,
        show_properties: unsafe extern "system" fn(this: *mut c_void, hwnd: *mut c_void) -> i32,
        deactivate: unsafe extern "system" fn(this: *mut c_void, pdw_flags: *mut u32) -> i32,
    }

    #[repr(C)]
    struct IEmptyVolumeCache2Vtbl {
        base: IEmptyVolumeCacheVtbl,
        initialize_ex: unsafe extern "system" fn(
            this: *mut c_void,
            hk_reg_key: isize,
            pcwsz_volume: *const u16,
            pcwsz_key_name: *const u16,
            ppwsz_display_name: *mut *mut u16,
            ppwsz_description: *mut *mut u16,
            ppwsz_btn_text: *mut *mut u16,
            pdw_flags: *mut u32,
        ) -> i32,
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *const c_void, dw_co_init: u32) -> i32;
        fn CoUninitialize();
        fn CLSIDFromString(lpsz: *const u16, pclsid: *mut Guid) -> i32;
        fn CoCreateInstance(
            rclsid: *const Guid,
            p_unk_outer: *mut c_void,
            dw_cls_context: u32,
            riid: *const Guid,
            ppv: *mut *mut c_void,
        ) -> i32;
        fn CoTaskMemFree(pv: *mut c_void);
    }

    #[repr(C)]
    struct EvcCallback {
        vtbl: *const IEmptyVolumeCacheCallBackVtbl,
        ref_count: AtomicU32,
        last_freed: Arc<AtomicU64>,
    }

    unsafe extern "system" fn cb_query_interface(
        this: *mut c_void,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> i32 {
        if ppv.is_null() {
            return 0x8000_4003_u32 as i32; // E_POINTER
        }
        if !riid.is_null() {
            let iid = *riid;
            if iid == IID_IUNKNOWN || iid == IID_IEMPTYVOLUMECACHECALLBACK {
                cb_add_ref(this);
                *ppv = this;
                return S_OK;
            }
        }
        *ppv = ptr::null_mut();
        E_NOINTERFACE
    }

    unsafe extern "system" fn cb_add_ref(this: *mut c_void) -> u32 {
        let obj = &*(this as *const EvcCallback);
        obj.ref_count.fetch_add(1, Ordering::Relaxed) + 1
    }

    unsafe extern "system" fn cb_release(this: *mut c_void) -> u32 {
        let obj = &*(this as *const EvcCallback);
        let prev = obj.ref_count.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            drop(Box::from_raw(this as *mut EvcCallback));
        }
        prev.saturating_sub(1)
    }

    unsafe extern "system" fn cb_scan_progress(
        _this: *mut c_void,
        _dwl_space_used: u64,
        _dw_flags: u32,
        _pcwsz_status: *const u16,
    ) -> i32 {
        S_OK
    }

    unsafe extern "system" fn cb_purge_progress(
        this: *mut c_void,
        dwl_space_freed: u64,
        _dwl_space_to_free: u64,
        _dw_flags: u32,
        _pcwsz_status: *const u16,
    ) -> i32 {
        if !this.is_null() {
            let obj = &*(this as *const EvcCallback);
            obj.last_freed.store(dwl_space_freed, Ordering::Relaxed);
        }
        S_OK
    }

    static CALLBACK_VTBL: IEmptyVolumeCacheCallBackVtbl = IEmptyVolumeCacheCallBackVtbl {
        base: IUnknownVtbl {
            query_interface: cb_query_interface,
            add_ref: cb_add_ref,
            release: cb_release,
        },
        scan_progress: cb_scan_progress,
        purge_progress: cb_purge_progress,
    };

    struct CallbackGuard {
        ptr: *mut c_void,
        last_freed: Arc<AtomicU64>,
    }

    impl CallbackGuard {
        fn new() -> Self {
            let last_freed = Arc::new(AtomicU64::new(0));
            let raw = Box::into_raw(Box::new(EvcCallback {
                vtbl: &CALLBACK_VTBL,
                ref_count: AtomicU32::new(1),
                last_freed: Arc::clone(&last_freed),
            }));
            Self {
                ptr: raw as *mut c_void,
                last_freed,
            }
        }

        fn as_ptr(&self) -> *mut c_void {
            self.ptr
        }

        fn reported_freed(&self) -> u64 {
            self.last_freed.load(Ordering::Relaxed)
        }
    }

    impl Drop for CallbackGuard {
        fn drop(&mut self) {
            unsafe {
                cb_release(self.ptr);
            }
        }
    }

    struct ComGuard {
        should_uninit: bool,
    }

    impl ComGuard {
        fn init_sta() -> Self {
            let hr = unsafe { CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED) };
            Self {
                should_uninit: hr == S_OK || hr == S_FALSE,
            }
        }
    }

    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                unsafe { CoUninitialize() };
            }
        }
    }

    /// Holds an initialized `IEmptyVolumeCache` (or `IEmptyVolumeCache2`) COM object.
    /// Drop order guarantees `Deactivate` + `Release` run before closing the registry
    /// key and before `CoUninitialize`.
    struct EvcSession {
        iface: *mut *const IEmptyVolumeCacheVtbl,
        active: bool,
        _reg_key: RegKey,
        _com: ComGuard,
    }

    impl Drop for EvcSession {
        fn drop(&mut self) {
            if !self.iface.is_null() {
                unsafe {
                    let vtbl = &**self.iface;
                    if self.active {
                        let mut flags = 0u32;
                        let _ = (vtbl.deactivate)(self.iface as *mut c_void, &mut flags);
                    }
                    let _ = (vtbl.base.release)(self.iface as *mut c_void);
                }
            }
        }
    }

    enum OpenOutcome {
        Active(EvcSession),
        NothingToClean,
        Unavailable,
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn system_volume_root() -> String {
        let drive = std::env::var("SystemDrive")
            .ok()
            .filter(|s| s.len() >= 2 && s.ends_with(':'))
            .unwrap_or_else(|| "C:".to_string());
        format!("{drive}\\")
    }

    fn open_handler(handler_key: &str) -> Result<OpenOutcome, String> {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let full_path = format!("{VOLUME_CACHES_PATH}\\{handler_key}");
        let Ok(reg_key) = hklm.open_subkey_with_flags(&full_path, KEY_READ) else {
            return Ok(OpenOutcome::Unavailable);
        };

        let clsid_str: String = match reg_key.get_value("") {
            Ok(s) => s,
            Err(_) => return Ok(OpenOutcome::Unavailable),
        };
        let clsid_trimmed = clsid_str.trim();
        if clsid_trimmed.is_empty() {
            return Ok(OpenOutcome::Unavailable);
        }

        let com = ComGuard::init_sta();
        let wide_clsid = to_wide_nul(clsid_trimmed);
        let mut clsid = Guid {
            data1: 0,
            data2: 0,
            data3: 0,
            data4: [0; 8],
        };
        let hr_clsid = unsafe { CLSIDFromString(wide_clsid.as_ptr(), &mut clsid) };
        if hr_clsid != S_OK {
            return Ok(OpenOutcome::Unavailable);
        }

        let volume = system_volume_root();
        let wide_vol = to_wide_nul(&volume);
        let wide_key = to_wide_nul(handler_key);
        let raw_hkey = reg_key.raw_handle() as isize;

        let mut pv: *mut c_void = ptr::null_mut();
        let hr_v2 = unsafe {
            CoCreateInstance(
                &clsid,
                ptr::null_mut(),
                CLSCTX_INPROC_AND_LOCAL,
                &IID_IEMPTYVOLUMECACHE2,
                &mut pv,
            )
        };

        if hr_v2 == S_OK && !pv.is_null() {
            let mut session = EvcSession {
                iface: pv as *mut *const IEmptyVolumeCacheVtbl,
                active: false,
                _reg_key: reg_key,
                _com: com,
            };
            let mut disp: *mut u16 = ptr::null_mut();
            let mut desc: *mut u16 = ptr::null_mut();
            let mut btn: *mut u16 = ptr::null_mut();
            let mut flags = 0u32;

            let hr_init = unsafe {
                let vtbl2 = &*(pv as *mut *const IEmptyVolumeCache2Vtbl);
                ((**vtbl2).initialize_ex)(
                    pv,
                    raw_hkey,
                    wide_vol.as_ptr(),
                    wide_key.as_ptr(),
                    &mut disp,
                    &mut desc,
                    &mut btn,
                    &mut flags,
                )
            };
            unsafe {
                if !disp.is_null() {
                    CoTaskMemFree(disp as *mut c_void);
                }
                if !desc.is_null() {
                    CoTaskMemFree(desc as *mut c_void);
                }
                if !btn.is_null() {
                    CoTaskMemFree(btn as *mut c_void);
                }
            }
            if hr_init == S_OK {
                session.active = true;
                return Ok(OpenOutcome::Active(session));
            }
            if hr_init == S_FALSE {
                return Ok(OpenOutcome::NothingToClean);
            }
            return Err(format!(
                "Обработчик «{handler_key}» не инициализировался (HRESULT {hr_init:#010X})"
            ));
        }

        // Fallback to IEmptyVolumeCache (v1)
        let hr_v1 = unsafe {
            CoCreateInstance(
                &clsid,
                ptr::null_mut(),
                CLSCTX_INPROC_AND_LOCAL,
                &IID_IEMPTYVOLUMECACHE,
                &mut pv,
            )
        };
        if hr_v1 != S_OK || pv.is_null() {
            return Ok(OpenOutcome::Unavailable);
        }

        let mut session = EvcSession {
            iface: pv as *mut *const IEmptyVolumeCacheVtbl,
            active: false,
            _reg_key: reg_key,
            _com: com,
        };
        let mut disp: *mut u16 = ptr::null_mut();
        let mut desc: *mut u16 = ptr::null_mut();
        let mut flags = 0u32;
        let hr_init = unsafe {
            let vtbl = &**session.iface;
            (vtbl.initialize)(
                pv,
                raw_hkey,
                wide_vol.as_ptr(),
                &mut disp,
                &mut desc,
                &mut flags,
            )
        };
        unsafe {
            if !disp.is_null() {
                CoTaskMemFree(disp as *mut c_void);
            }
            if !desc.is_null() {
                CoTaskMemFree(desc as *mut c_void);
            }
        }
        if hr_init == S_OK {
            session.active = true;
            Ok(OpenOutcome::Active(session))
        } else if hr_init == S_FALSE {
            Ok(OpenOutcome::NothingToClean)
        } else {
            Err(format!(
                "Обработчик «{handler_key}» не инициализировался (HRESULT {hr_init:#010X})"
            ))
        }
    }

    impl EvcSession {
        fn space_used(&self) -> Result<u64, String> {
            let cb = CallbackGuard::new();
            let mut bytes = 0u64;
            let hr = unsafe {
                let vtbl = &**self.iface;
                (vtbl.get_space_used)(self.iface as *mut c_void, &mut bytes, cb.as_ptr())
            };
            if hr >= 0 {
                Ok(bytes)
            } else {
                Err(format!("GetSpaceUsed ошибка (HRESULT {hr:#010X})"))
            }
        }

        fn purge(&self, space_to_free: u64) -> Result<u64, String> {
            let cb = CallbackGuard::new();
            let hr = unsafe {
                let vtbl = &**self.iface;
                (vtbl.purge)(self.iface as *mut c_void, space_to_free, cb.as_ptr())
            };
            if hr >= 0 {
                Ok(cb.reported_freed())
            } else {
                Err(format!("Purge ошибка (HRESULT {hr:#010X})"))
            }
        }
    }

    pub fn get_space_used(handler_key: &str) -> Option<u64> {
        match open_handler(handler_key) {
            Ok(OpenOutcome::Active(session)) => session.space_used().ok(),
            Ok(OpenOutcome::NothingToClean) => Some(0),
            Ok(OpenOutcome::Unavailable) | Err(_) => None,
        }
    }

    pub fn purge_handler(handler_key: &str) -> Result<u64, String> {
        let (space_before, cb_freed) = match open_handler(handler_key)? {
            OpenOutcome::Active(session) => {
                let before = session.space_used().unwrap_or(0);
                if before == 0 {
                    return Ok(0);
                }
                let reported = session.purge(before)?;
                (before, reported)
            }
            OpenOutcome::NothingToClean | OpenOutcome::Unavailable => return Ok(0),
        };

        // Re-check actual space remaining after Deactivate + Release for an honest delta
        let space_after = get_space_used(handler_key).unwrap_or(0);
        let delta = space_before.saturating_sub(space_after);
        if delta > 0 {
            Ok(delta)
        } else {
            Ok(cb_freed.min(space_before))
        }
    }
}

/// Queries the cleanable byte count reported by a Windows Disk Cleanup (`VolumeCaches`) COM handler.
/// Returns `None` if the handler is not registered or unavailable on this Windows build.
pub fn get_space_used(handler_key: &str) -> Option<u64> {
    #[cfg(target_os = "windows")]
    {
        win::get_space_used(handler_key)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = handler_key;
        None
    }
}

/// Queries total cleanable bytes across multiple `VolumeCaches` COM handlers.
/// Returns `(total_bytes, any_handler_available)`.
pub fn get_space_used_many(handler_keys: &[&str]) -> (u64, bool) {
    let mut total = 0u64;
    let mut any_avail = false;
    for &key in handler_keys {
        if let Some(bytes) = get_space_used(key) {
            any_avail = true;
            total = total.saturating_add(bytes);
        }
    }
    (total, any_avail)
}

/// Runs the official Windows Disk Cleanup (`IEmptyVolumeCache::Purge`) for a single handler.
/// Returns bytes actually freed.
pub fn purge_handler(handler_key: &str) -> Result<u64, String> {
    #[cfg(target_os = "windows")]
    {
        win::purge_handler(handler_key)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = handler_key;
        Err("Доступно только в Windows".to_string())
    }
}

/// Runs `purge_handler` across multiple `VolumeCaches` handlers and aggregates freed bytes.
pub fn purge_handlers(handler_keys: &[&str]) -> Result<u64, String> {
    let mut total_freed = 0u64;
    let mut first_err: Option<String> = None;
    let mut any_ok = false;

    for &key in handler_keys {
        match purge_handler(key) {
            Ok(freed) => {
                any_ok = true;
                total_freed = total_freed.saturating_add(freed);
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }

    if any_ok || first_err.is_none() {
        Ok(total_freed)
    } else {
        Err(first_err.unwrap_or_else(|| "Ошибка очистки Windows".to_string()))
    }
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::*;

    #[test]
    fn queries_standard_cleanmgr_handlers_read_only() {
        // Read-only probe: verifies our COM vtable, GUIDs, InitializeEx/Initialize,
        // GetSpaceUsed, Deactivate and Release work cleanly with zero crashes.
        assert!(
            get_space_used("Thumbnail Cache").is_some(),
            "Thumbnail Cache VolumeCaches COM handler should be queryable on Windows"
        );
        assert!(
            get_space_used("Delivery Optimization Files").is_some(),
            "Delivery Optimization Files COM handler should be queryable on Windows"
        );
        assert!(
            get_space_used("Temporary Files").is_some(),
            "Temporary Files COM handler should be queryable on Windows"
        );
        // Non-existent handler key returns None safely
        assert_eq!(get_space_used("__TrixNonExistentHandler__"), None);
    }
}
