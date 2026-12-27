use std::path::PathBuf;

#[cfg(target_os = "windows")]
mod win {
    use std::ffi::{c_void, OsStr};
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::ptr;

    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const CLSCTX_INPROC_SERVER: u32 = 0x1;
    const FOS_PICKFOLDERS: u32 = 0x0000_0020;
    const FOS_FORCEFILESYSTEM: u32 = 0x0000_0040;
    const FOS_ALLOWMULTISELECT: u32 = 0x0000_0200;
    const SIGDN_FILESYSPATH: u32 = 0x8005_8000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const CLSID_FILE_OPEN_DIALOG: Guid = Guid {
        data1: 0xDC1C_5A9C,
        data2: 0xE88A,
        data3: 0x4DDE,
        data4: [0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7],
    };

    const IID_I_FILE_OPEN_DIALOG: Guid = Guid {
        data1: 0xD57C_7288,
        data2: 0xD4AD,
        data3: 0x4768,
        data4: [0xBE, 0x02, 0x9D, 0x96, 0x95, 0x32, 0xD9, 0x60],
    };

    #[repr(C)]
    struct OpenFileNameW {
        l_struct_size: u32,
        hwnd_owner: *mut c_void,
        h_instance: *mut c_void,
        lpstr_filter: *const u16,
        lpstr_custom_filter: *mut u16,
        n_max_cust_filter: u32,
        n_filter_index: u32,
        lpstr_file: *mut u16,
        n_max_file: u32,
        lpstr_file_title: *mut u16,
        n_max_file_title: u32,
        lpstr_initial_dir: *const u16,
        lpstr_title: *const u16,
        flags: u32,
        n_file_offset: u16,
        n_file_extension: u16,
        lpstr_def_ext: *const u16,
        l_cust_data: isize,
        lpfn_hook: *const c_void,
        lp_template_name: *const u16,
        pv_reserved: *mut c_void,
        dw_reserved: u32,
        flags_ex: u32,
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *const c_void, dw_co_init: u32) -> i32;
        fn CoUninitialize();
        fn CoCreateInstance(
            rclsid: *const Guid,
            p_unk_outer: *mut c_void,
            dw_cls_context: u32,
            riid: *const Guid,
            ppv: *mut *mut c_void,
        ) -> i32;
        fn CoTaskMemFree(pv: *mut c_void);
    }

    #[link(name = "comdlg32")]
    extern "system" {
        fn GetOpenFileNameW(lpofn: *mut OpenFileNameW) -> i32;
        fn GetSaveFileNameW(lpofn: *mut OpenFileNameW) -> i32;
    }

    unsafe fn vtable_entry(obj: *mut c_void, index: usize) -> *const c_void {
        let vtbl = *(obj as *const *const *const c_void);
        *vtbl.add(index)
    }

    unsafe fn com_release(obj: *mut c_void) {
        if !obj.is_null() {
            let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute(vtable_entry(obj, 2));
            let _ = release(obj);
        }
    }

    unsafe fn shell_item_path(item: *mut c_void) -> Option<PathBuf> {
        if item.is_null() {
            return None;
        }
        let get_display_name: unsafe extern "system" fn(*mut c_void, u32, *mut *mut u16) -> i32 =
            std::mem::transmute(vtable_entry(item, 5));
        let mut ptr_str: *mut u16 = ptr::null_mut();
        let hr = get_display_name(item, SIGDN_FILESYSPATH, &mut ptr_str);
        if hr < 0 || ptr_str.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *ptr_str.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr_str, len);
        let path = PathBuf::from(String::from_utf16_lossy(slice));
        CoTaskMemFree(ptr_str as *mut c_void);
        Some(path)
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub(super) fn pick_folders(title: &str, multi: bool) -> Vec<PathBuf> {
        let mut result = Vec::new();
        unsafe {
            let hr_init = CoInitializeEx(ptr::null_mut(), COINIT_APARTMENTTHREADED);
            let need_uninit = hr_init >= 0;

            let mut dialog: *mut c_void = ptr::null_mut();
            let hr_create = CoCreateInstance(
                &CLSID_FILE_OPEN_DIALOG,
                ptr::null_mut(),
                CLSCTX_INPROC_SERVER,
                &IID_I_FILE_OPEN_DIALOG,
                &mut dialog,
            );
            if hr_create >= 0 && !dialog.is_null() {
                let get_opts: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
                    std::mem::transmute(vtable_entry(dialog, 10));
                let set_opts: unsafe extern "system" fn(*mut c_void, u32) -> i32 =
                    std::mem::transmute(vtable_entry(dialog, 9));
                let set_title: unsafe extern "system" fn(*mut c_void, *const u16) -> i32 =
                    std::mem::transmute(vtable_entry(dialog, 17));
                let show: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32 =
                    std::mem::transmute(vtable_entry(dialog, 3));

                let mut opts: u32 = 0;
                let _ = get_opts(dialog, &mut opts);
                opts |= FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM;
                if multi {
                    opts |= FOS_ALLOWMULTISELECT;
                }
                let _ = set_opts(dialog, opts);

                let wide_title = to_wide_nul(title);
                let _ = set_title(dialog, wide_title.as_ptr());

                if show(dialog, ptr::null_mut()) >= 0 {
                    if multi {
                        let get_results: unsafe extern "system" fn(
                            *mut c_void,
                            *mut *mut c_void,
                        ) -> i32 = std::mem::transmute(vtable_entry(dialog, 27));
                        let mut arr: *mut c_void = ptr::null_mut();
                        if get_results(dialog, &mut arr) >= 0 && !arr.is_null() {
                            let get_count: unsafe extern "system" fn(
                                *mut c_void,
                                *mut u32,
                            ) -> i32 = std::mem::transmute(vtable_entry(arr, 7));
                            let get_item: unsafe extern "system" fn(
                                *mut c_void,
                                u32,
                                *mut *mut c_void,
                            ) -> i32 = std::mem::transmute(vtable_entry(arr, 8));
                            let mut count = 0u32;
                            if get_count(arr, &mut count) >= 0 {
                                for i in 0..count {
                                    let mut item: *mut c_void = ptr::null_mut();
                                    if get_item(arr, i, &mut item) >= 0 && !item.is_null() {
                                        if let Some(p) = shell_item_path(item) {
                                            result.push(p);
                                        }
                                        com_release(item);
                                    }
                                }
                            }
                            com_release(arr);
                        }
                    } else {
                        let get_result: unsafe extern "system" fn(
                            *mut c_void,
                            *mut *mut c_void,
                        ) -> i32 = std::mem::transmute(vtable_entry(dialog, 20));
                        let mut item: *mut c_void = ptr::null_mut();
                        if get_result(dialog, &mut item) >= 0 && !item.is_null() {
                            if let Some(p) = shell_item_path(item) {
                                result.push(p);
                            }
                            com_release(item);
                        }
                    }
                }
                com_release(dialog);
            }

            if need_uninit {
                CoUninitialize();
            }
        }
        result
    }

    pub(super) fn pick_file(title: &str, filter_pairs: &[(&str, &str)]) -> Option<PathBuf> {
        const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
        const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
        const OFN_NOCHANGEDIR: u32 = 0x0000_0008;

        let mut filter_wide: Vec<u16> = Vec::new();
        for &(label, pat) in filter_pairs {
            filter_wide.extend(OsStr::new(label).encode_wide());
            filter_wide.push(0);
            filter_wide.extend(OsStr::new(pat).encode_wide());
            filter_wide.push(0);
        }
        filter_wide.push(0);

        let title_wide = to_wide_nul(title);
        let mut file_buf = vec![0u16; 4096];

        let mut ofn = OpenFileNameW {
            l_struct_size: size_of::<OpenFileNameW>() as u32,
            hwnd_owner: ptr::null_mut(),
            h_instance: ptr::null_mut(),
            lpstr_filter: filter_wide.as_ptr(),
            lpstr_custom_filter: ptr::null_mut(),
            n_max_cust_filter: 0,
            n_filter_index: 1,
            lpstr_file: file_buf.as_mut_ptr(),
            n_max_file: file_buf.len() as u32,
            lpstr_file_title: ptr::null_mut(),
            n_max_file_title: 0,
            lpstr_initial_dir: ptr::null(),
            lpstr_title: title_wide.as_ptr(),
            flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
            n_file_offset: 0,
            n_file_extension: 0,
            lpstr_def_ext: ptr::null(),
            l_cust_data: 0,
            lpfn_hook: ptr::null(),
            lp_template_name: ptr::null(),
            pv_reserved: ptr::null_mut(),
            dw_reserved: 0,
            flags_ex: 0,
        };

        let ok = unsafe { GetOpenFileNameW(&mut ofn) != 0 };
        if !ok {
            return None;
        }
        let end = file_buf.iter().position(|&c| c == 0).unwrap_or(0);
        if end == 0 {
            return None;
        }
        Some(PathBuf::from(String::from_utf16_lossy(&file_buf[..end])))
    }

    pub(super) fn pick_save_file(
        title: &str,
        default_name: &str,
        def_ext: &str,
        filter_pairs: &[(&str, &str)],
    ) -> Option<PathBuf> {
        const OFN_OVERWRITEPROMPT: u32 = 0x0000_0002;
        const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
        const OFN_NOCHANGEDIR: u32 = 0x0000_0008;

        let mut filter_wide: Vec<u16> = Vec::new();
        for &(label, pat) in filter_pairs {
            filter_wide.extend(OsStr::new(label).encode_wide());
            filter_wide.push(0);
            filter_wide.extend(OsStr::new(pat).encode_wide());
            filter_wide.push(0);
        }
        filter_wide.push(0);

        let title_wide = to_wide_nul(title);
        let def_ext_wide = to_wide_nul(def_ext);
        let mut file_buf = vec![0u16; 4096];
        let def_w: Vec<u16> = OsStr::new(default_name).encode_wide().collect();
        let copy_len = def_w.len().min(file_buf.len() - 1);
        file_buf[..copy_len].copy_from_slice(&def_w[..copy_len]);

        let mut ofn = OpenFileNameW {
            l_struct_size: size_of::<OpenFileNameW>() as u32,
            hwnd_owner: ptr::null_mut(),
            h_instance: ptr::null_mut(),
            lpstr_filter: filter_wide.as_ptr(),
            lpstr_custom_filter: ptr::null_mut(),
            n_max_cust_filter: 0,
            n_filter_index: 1,
            lpstr_file: file_buf.as_mut_ptr(),
            n_max_file: file_buf.len() as u32,
            lpstr_file_title: ptr::null_mut(),
            n_max_file_title: 0,
            lpstr_initial_dir: ptr::null(),
            lpstr_title: title_wide.as_ptr(),
            flags: OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
            n_file_offset: 0,
            n_file_extension: 0,
            lpstr_def_ext: def_ext_wide.as_ptr(),
            l_cust_data: 0,
            lpfn_hook: ptr::null(),
            lp_template_name: ptr::null(),
            pv_reserved: ptr::null_mut(),
            dw_reserved: 0,
            flags_ex: 0,
        };

        let ok = unsafe { GetSaveFileNameW(&mut ofn) != 0 };
        if !ok {
            return None;
        }
        let end = file_buf.iter().position(|&c| c == 0).unwrap_or(0);
        if end == 0 {
            return None;
        }
        Some(PathBuf::from(String::from_utf16_lossy(&file_buf[..end])))
    }
}

pub fn pick_single_folder(title: &str) -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        win::pick_folders(title, false).into_iter().next()
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = title;
        None
    }
}

pub fn pick_multiple_folders(title: &str) -> Vec<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        win::pick_folders(title, true)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = title;
        Vec::new()
    }
}

pub fn pick_file(title: &str, filter_pairs: &[(&str, &str)]) -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        win::pick_file(title, filter_pairs)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (title, filter_pairs);
        None
    }
}

pub fn pick_save_file(
    title: &str,
    default_name: &str,
    def_ext: &str,
    filter_pairs: &[(&str, &str)],
) -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        win::pick_save_file(title, default_name, def_ext, filter_pairs)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (title, default_name, def_ext, filter_pairs);
        None
    }
}
