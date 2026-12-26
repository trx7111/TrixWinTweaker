use std::fs;
use std::path::{Path, PathBuf};

use crate::uninstaller::inventory::{expand_env_simple, extract_exe_path, InstalledApp};

/// Parses a Windows `DisplayIcon` string such as `"C:\App\app.exe,-101"`,
/// `"C:\App\app.ico"`, or `"C:\App\app.exe,0"` into `(path, icon_index)`.
pub fn parse_icon_location(raw: &str) -> Option<(PathBuf, i32)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let expanded = expand_env_simple(trimmed);
    let s = expanded.trim();

    let (path_part, idx_part) = if let Some(after_q) = s.strip_prefix('"') {
        if let Some(end_q) = after_q.find('"') {
            let p = after_q[..end_q].trim();
            let rest = after_q[end_q + 1..].trim();
            let idx = rest.strip_prefix(',').map(|x| x.trim());
            (p, idx)
        } else {
            (after_q.trim(), None)
        }
    } else if let Some(comma) = s.rfind(',') {
        let maybe_idx = s[comma + 1..].trim();
        if !maybe_idx.is_empty()
            && maybe_idx
                .chars()
                .all(|c| c.is_ascii_digit() || c == '-')
        {
            (s[..comma].trim(), Some(maybe_idx))
        } else {
            (s, None)
        }
    } else {
        (s, None)
    };

    let bytes = path_part.as_bytes();
    if bytes.len() < 4 || bytes[1] != b':' || (bytes[2] != b'\\' && bytes[2] != b'/') {
        return None;
    }
    let index = idx_part.and_then(|v| v.parse::<i32>().ok()).unwrap_or(0);
    Some((PathBuf::from(path_part), index))
}

fn find_best_exe_in_dir(dir: &Path, app_name: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    let app_low = app_name.to_lowercase();
    let mut best_match: Option<(bool, u64, PathBuf)> = None;

    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let ext_ok = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("exe"))
            .unwrap_or(false);
        if !ext_ok {
            continue;
        }
        let stem = p
            .file_stem()
            .map(|s| s.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        if stem.contains("unins") || stem.contains("crash") || stem.contains("update") {
            continue;
        }
        let name_hit = stem.len() >= 3 && app_low.contains(&stem);
        let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
        let replace = match &best_match {
            None => true,
            Some((prev_hit, prev_len, _)) => {
                (name_hit && !prev_hit) || (name_hit == *prev_hit && len > *prev_len)
            }
        };
        if replace {
            best_match = Some((name_hit, len, p));
        }
    }

    best_match.map(|(_, _, p)| p)
}

pub fn resolve_icon_source(app: &InstalledApp) -> Option<(PathBuf, i32)> {
    if let Some(ref raw_icon) = app.display_icon {
        if let Some((path, idx)) = parse_icon_location(raw_icon) {
            if path.is_file() {
                return Some((path, idx));
            }
        }
    }

    if let Some(ref uninst) = app.uninstall_string {
        let low = uninst.to_ascii_lowercase();
        if !low.contains("msiexec") && !low.contains("rundll32") {
            if let Some(exe) = extract_exe_path(uninst) {
                if exe.is_file() {
                    return Some((exe, 0));
                }
            }
        }
    }

    if let Some(ref loc) = app.install_location {
        if let Some(exe) = find_best_exe_in_dir(loc, &app.name) {
            return Some((exe, 0));
        }
    }

    None
}

#[cfg(target_os = "windows")]
mod win32_icon {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;

    const SHGFI_ICON: u32 = 0x0000_0100;
    const SHGFI_LARGEICON: u32 = 0x0000_0000;
    const DI_NORMAL: u32 = 0x0003;
    const BI_RGB: u32 = 0;
    const DIB_RGB_COLORS: u32 = 0;

    #[repr(C)]
    struct ShFileInfoW {
        h_icon: *mut c_void,
        i_icon: i32,
        dw_attributes: u32,
        sz_display_name: [u16; 260],
        sz_type_name: [u16; 80],
    }

    #[repr(C)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }

    #[repr(C)]
    struct BitmapInfo {
        bmi_header: BitmapInfoHeader,
        bmi_colors: [u32; 1],
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ExtractIconExW(
            lpsz_file: *const u16,
            n_icon_index: i32,
            phicon_large: *mut *mut c_void,
            phicon_small: *mut *mut c_void,
            n_icons: u32,
        ) -> u32;
        fn SHGetFileInfoW(
            psz_path: *const u16,
            dw_file_attributes: u32,
            psfi: *mut ShFileInfoW,
            cb_file_info: u32,
            u_flags: u32,
        ) -> usize;
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetDC(hwnd: *mut c_void) -> *mut c_void;
        fn ReleaseDC(hwnd: *mut c_void, hdc: *mut c_void) -> i32;
        fn DrawIconEx(
            hdc: *mut c_void,
            x_left: i32,
            y_top: i32,
            h_icon: *mut c_void,
            cx_width: i32,
            cy_width: i32,
            istep_if_ani_cur: u32,
            hbr_flicker_free_draw: *mut c_void,
            di_flags: u32,
        ) -> i32;
        fn DestroyIcon(h_icon: *mut c_void) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: *mut c_void) -> *mut c_void;
        fn DeleteDC(hdc: *mut c_void) -> i32;
        fn SelectObject(hdc: *mut c_void, h: *mut c_void) -> *mut c_void;
        fn DeleteObject(ho: *mut c_void) -> i32;
        fn CreateDIBSection(
            hdc: *mut c_void,
            lpbmi: *const BitmapInfo,
            usage: u32,
            ppv_bits: *mut *mut c_void,
            h_section: *mut c_void,
            offset: u32,
        ) -> *mut c_void;
    }

    unsafe fn render_hicon_on_bg(hicon: *mut c_void, size: i32, bg_byte: u8) -> Option<Vec<u8>> {
        let screen_dc = GetDC(ptr::null_mut());
        if screen_dc.is_null() {
            return None;
        }
        let mem_dc = CreateCompatibleDC(screen_dc);
        if mem_dc.is_null() {
            ReleaseDC(ptr::null_mut(), screen_dc);
            return None;
        }

        let bmi = BitmapInfo {
            bmi_header: BitmapInfoHeader {
                bi_size: size_of::<BitmapInfoHeader>() as u32,
                bi_width: size,
                bi_height: -size, // top-down DIB
                bi_planes: 1,
                bi_bit_count: 32,
                bi_compression: BI_RGB,
                bi_size_image: 0,
                bi_x_pels_per_meter: 0,
                bi_y_pels_per_meter: 0,
                bi_clr_used: 0,
                bi_clr_important: 0,
            },
            bmi_colors: [0],
        };

        let mut bits: *mut c_void = ptr::null_mut();
        let hbm = CreateDIBSection(
            screen_dc,
            &bmi,
            DIB_RGB_COLORS,
            &mut bits,
            ptr::null_mut(),
            0,
        );
        if hbm.is_null() || bits.is_null() {
            DeleteDC(mem_dc);
            ReleaseDC(ptr::null_mut(), screen_dc);
            return None;
        }

        let byte_len = (size * size * 4) as usize;
        ptr::write_bytes(bits as *mut u8, bg_byte, byte_len);

        let old_obj = SelectObject(mem_dc, hbm);
        let ok = DrawIconEx(
            mem_dc,
            0,
            0,
            hicon,
            size,
            size,
            0,
            ptr::null_mut(),
            DI_NORMAL,
        );

        let pixels = if ok != 0 {
            let slice = std::slice::from_raw_parts(bits as *const u8, byte_len);
            Some(slice.to_vec())
        } else {
            None
        };

        SelectObject(mem_dc, old_obj);
        DeleteObject(hbm);
        DeleteDC(mem_dc);
        ReleaseDC(ptr::null_mut(), screen_dc);
        pixels
    }

    pub fn extract_icon_rgba_from_path(path: &Path, index: i32) -> Option<(u32, u32, Vec<u8>)> {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        unsafe {
            let mut hicon: *mut c_void = ptr::null_mut();
            let extracted = ExtractIconExW(wide.as_ptr(), index, &mut hicon, ptr::null_mut(), 1);
            if extracted == 0 || hicon.is_null() {
                let mut shfi = ShFileInfoW {
                    h_icon: ptr::null_mut(),
                    i_icon: 0,
                    dw_attributes: 0,
                    sz_display_name: [0; 260],
                    sz_type_name: [0; 80],
                };
                let ok = SHGetFileInfoW(
                    wide.as_ptr(),
                    0,
                    &mut shfi,
                    size_of::<ShFileInfoW>() as u32,
                    SHGFI_ICON | SHGFI_LARGEICON,
                );
                if ok != 0 {
                    hicon = shfi.h_icon;
                }
            }
            if hicon.is_null() {
                return None;
            }

            let size = 32i32;
            let black_opt = render_hicon_on_bg(hicon, size, 0x00);
            let mut out_opt = None;

            if let Some(black) = black_opt {
                let has_alpha = black.chunks_exact(4).any(|px| px[3] != 0);
                let has_color = black
                    .chunks_exact(4)
                    .any(|px| px[0] != 0 || px[1] != 0 || px[2] != 0);

                if has_alpha {
                    let mut rgba = Vec::with_capacity(black.len());
                    for px in black.chunks_exact(4) {
                        rgba.push(px[2]); // R
                        rgba.push(px[1]); // G
                        rgba.push(px[0]); // B
                        rgba.push(px[3]); // A
                    }
                    out_opt = Some((size as u32, size as u32, rgba));
                } else if has_color {
                    // Legacy non-alpha icon: recover crisp alpha from black vs white dual render
                    if let Some(white) = render_hicon_on_bg(hicon, size, 0xFF) {
                        let mut rgba = Vec::with_capacity(black.len());
                        for (pb, pw) in black.chunks_exact(4).zip(white.chunks_exact(4)) {
                            let db = (pw[0] as i32 - pb[0] as i32).clamp(0, 255);
                            let dg = (pw[1] as i32 - pb[1] as i32).clamp(0, 255);
                            let dr = (pw[2] as i32 - pb[2] as i32).clamp(0, 255);
                            let diff = (db + dg + dr) / 3;
                            let a = (255 - diff).clamp(0, 255) as u8;
                            rgba.push(pb[2]);
                            rgba.push(pb[1]);
                            rgba.push(pb[0]);
                            rgba.push(a);
                        }
                        out_opt = Some((size as u32, size as u32, rgba));
                    }
                }
            }

            DestroyIcon(hicon);
            out_opt
        }
    }
}

pub fn extract_app_icon_rgba(app: &InstalledApp) -> Option<(u32, u32, Vec<u8>)> {
    #[cfg(target_os = "windows")]
    {
        let (path, idx) = resolve_icon_source(app)?;
        win32_icon::extract_icon_rgba_from_path(&path, idx)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = app;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_icon_locations_correctly() {
        assert_eq!(
            parse_icon_location(r#""C:\Apps\Demo\demo.exe",-101"#),
            Some((PathBuf::from(r"C:\Apps\Demo\demo.exe"), -101))
        );
        assert_eq!(
            parse_icon_location(r"C:\Apps\Demo\demo.exe,0"),
            Some((PathBuf::from(r"C:\Apps\Demo\demo.exe"), 0))
        );
        assert_eq!(
            parse_icon_location(r"C:\Apps\Demo\app.ico"),
            Some((PathBuf::from(r"C:\Apps\Demo\app.ico"), 0))
        );
        assert_eq!(parse_icon_location(""), None);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn extracts_system_exe_icon_rgba() {
        let p = Path::new(r"C:\Windows\explorer.exe");
        let res = win32_icon::extract_icon_rgba_from_path(p, 0);
        let (w, h, rgba) = res.expect("explorer.exe should provide an icon");
        assert_eq!((w, h), (32, 32));
        assert_eq!(rgba.len(), 32 * 32 * 4);
        assert!(
            rgba.chunks_exact(4).any(|px| px[3] > 0),
            "extracted icon must contain non-transparent pixels"
        );
    }
}
