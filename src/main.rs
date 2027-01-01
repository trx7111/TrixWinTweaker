#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod disk_analyzer;
mod i18n;
mod storage;
mod theme;
mod tweaks;
mod ui;
mod uninstaller;
mod updater;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use eframe::egui;

/// Computes responsive initial and minimum logical window sizes that fit any resolution and DPI.
fn compute_initial_window_size(work_w_px: f32, work_h_px: f32, dpi_scale: f32) -> ([f32; 2], [f32; 2]) {
    let scale = dpi_scale.clamp(0.75, 4.0);
    let logical_w = (work_w_px / scale).max(320.0);
    let logical_h = (work_h_px / scale).max(240.0);
    let min_w = 680.0_f32.min((logical_w * 0.90).max(320.0));
    let min_h = 460.0_f32.min((logical_h * 0.88).max(240.0));
    let init_w = 1240.0_f32.min((logical_w * 0.92).max(min_w));
    let init_h = 780.0_f32.min((logical_h * 0.92).max(min_h));
    ([init_w.round(), init_h.round()], [min_w.round(), min_h.round()])
}

#[cfg(target_os = "windows")]
fn query_primary_work_area_and_dpi() -> (f32, f32, f32) {
    #[repr(C)]
    #[derive(Default)]
    struct WinRect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }
    #[link(name = "user32")]
    extern "system" {
        fn SystemParametersInfoW(
            ui_action: u32,
            ui_param: u32,
            pv_param: *mut WinRect,
            f_win_ini: u32,
        ) -> i32;
        fn GetDpiForSystem() -> u32;
    }
    const SPI_GETWORKAREA: u32 = 0x0030;
    let mut r = WinRect::default();
    let ok = unsafe { SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut r, 0) };
    let dpi = unsafe { GetDpiForSystem() };
    let scale = if dpi >= 72 { dpi as f32 / 96.0 } else { 1.0 };
    if ok != 0 && r.right > r.left && r.bottom > r.top {
        ((r.right - r.left) as f32, (r.bottom - r.top) as f32, scale)
    } else {
        (1280.0, 800.0, scale)
    }
}

#[cfg(not(target_os = "windows"))]
fn query_primary_work_area_and_dpi() -> (f32, f32, f32) {
    (1280.0, 800.0, 1.0)
}

fn try_load_first_font(
    fonts: &mut egui::FontDefinitions,
    fonts_dir: &Path,
    key: &str,
    candidates: &[&str],
) -> Option<String> {
    for &filename in candidates {
        if let Ok(bytes) = fs::read(fonts_dir.join(filename)) {
            fonts
                .font_data
                .insert(key.to_owned(), Arc::new(egui::FontData::from_owned(bytes)));
            return Some(key.to_owned());
        }
    }
    None
}

/// Builds font families from system Windows fonts while keeping egui's built-in fonts as final fallbacks.
fn build_font_definitions(fonts_dir: &Path) -> egui::FontDefinitions {
    let mut fonts = egui::FontDefinitions::default();
    let default_prop = fonts
        .families
        .get(&egui::FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    let default_mono = fonts
        .families
        .get(&egui::FontFamily::Monospace)
        .cloned()
        .unwrap_or_default();

    let regular_key = try_load_first_font(
        &mut fonts,
        fonts_dir,
        "sys_regular",
        &["segoeui.ttf", "tahoma.ttf", "arial.ttf"],
    );
    let semibold_key = try_load_first_font(
        &mut fonts,
        fonts_dir,
        "sys_semibold",
        &["seguisb.ttf", "segoeuib.ttf", "tahomabd.ttf", "arialbd.ttf"],
    )
    .or_else(|| regular_key.clone());
    let bold_key = try_load_first_font(
        &mut fonts,
        fonts_dir,
        "sys_bold",
        &["segoeuib.ttf", "tahomabd.ttf", "arialbd.ttf"],
    )
    .or_else(|| regular_key.clone());

    let mut sym_fallbacks = Vec::new();
    for (key, file) in [("sys_sym", "seguisym.ttf"), ("sys_emoji", "seguiemj.ttf")] {
        if let Some(loaded) = try_load_first_font(&mut fonts, fonts_dir, key, &[file]) {
            sym_fallbacks.push(loaded);
        }
    }

    let make_prop_chain = |primary: Option<String>| -> Vec<String> {
        let mut chain = Vec::with_capacity(1 + sym_fallbacks.len() + default_prop.len());
        if let Some(p) = primary {
            chain.push(p);
        }
        for s in &sym_fallbacks {
            if !chain.contains(s) {
                chain.push(s.clone());
            }
        }
        for d in &default_prop {
            if !chain.contains(d) {
                chain.push(d.clone());
            }
        }
        chain
    };

    fonts
        .families
        .insert(egui::FontFamily::Proportional, make_prop_chain(regular_key));
    fonts
        .families
        .insert(egui::FontFamily::Name("semibold".into()), make_prop_chain(semibold_key));
    fonts
        .families
        .insert(egui::FontFamily::Name("bold".into()), make_prop_chain(bold_key));

    let mono_key = try_load_first_font(
        &mut fonts,
        fonts_dir,
        "sys_mono",
        &["consola.ttf", "lucon.ttf", "cour.ttf"],
    );
    let mut mono_chain = Vec::with_capacity(1 + default_mono.len());
    if let Some(m) = mono_key {
        mono_chain.push(m);
    }
    for d in &default_mono {
        if !mono_chain.contains(d) {
            mono_chain.push(d.clone());
        }
    }
    fonts
        .families
        .insert(egui::FontFamily::Monospace, mono_chain);

    fonts
}

fn setup_fonts(ctx: &egui::Context) {
    let fonts_dir = std::env::var_os("WINDIR")
        .map(|d| PathBuf::from(d).join("Fonts"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\Fonts"));
    ctx.set_fonts(build_font_definitions(&fonts_dir));
}

fn load_app_icon() -> Arc<egui::IconData> {
    let rgba = include_bytes!("../assets/icon_64.rgba").to_vec();
    Arc::new(egui::IconData {
        rgba,
        width: 64,
        height: 64,
    })
}

fn main() -> eframe::Result {
    updater::init_post_update_hook();
    disk_analyzer::file_kb::init_kb_overlay_from_storage();
    let (work_w, work_h, dpi_scale) = query_primary_work_area_and_dpi();
    let (init_size, min_size) = compute_initial_window_size(work_w, work_h, dpi_scale);
    let options = eframe::NativeOptions {
        vsync: true,
        viewport: egui::ViewportBuilder::default()
            .with_title("TrixWinTweaker")
            .with_icon(load_app_icon())
            .with_inner_size(init_size)
            .with_min_inner_size(min_size),
        ..Default::default()
    };

    eframe::run_native(
        "TrixWinTweaker",
        options,
        Box::new(|cc| {
            setup_fonts(&cc.egui_ctx);
            Ok(Box::new(ui::TrixApp::new(cc)))
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_size_fits_all_resolutions_and_dpi_scales() {
        let resolutions = [
            (1024.0_f32, 768.0_f32),
            (1280.0, 720.0),
            (1366.0, 768.0),
            (1600.0, 900.0),
            (1920.0, 1080.0),
            (2560.0, 1440.0),
            (3840.0, 2160.0),
        ];
        let scales = [1.0_f32, 1.25, 1.5, 1.75, 2.0];
        for (rw, rh) in resolutions {
            for s in scales {
                let logical_w = rw / s;
                let logical_h = rh / s;
                let ([init_w, init_h], [min_w, min_h]) = compute_initial_window_size(rw, rh, s);
                assert!(
                    init_w <= logical_w.ceil() && init_h <= logical_h.ceil(),
                    "{rw}x{rh} @ {s}: init {init_w}x{init_h} exceeds logical {logical_w}x{logical_h}"
                );
                assert!(
                    min_w <= init_w && min_h <= init_h,
                    "{rw}x{rh} @ {s}: min {min_w}x{min_h} exceeds init {init_w}x{init_h}"
                );
            }
        }
    }

    #[test]
    fn font_definitions_always_populate_all_families_even_without_windows_fonts() {
        let defs = build_font_definitions(Path::new(r"Z:\__nonexistent_fonts_dir__"));
        for fam in [
            egui::FontFamily::Proportional,
            egui::FontFamily::Name("semibold".into()),
            egui::FontFamily::Name("bold".into()),
            egui::FontFamily::Monospace,
        ] {
            let list = defs.families.get(&fam).expect("family must exist");
            assert!(!list.is_empty(), "family {fam:?} must have fallback fonts");
            for key in list {
                assert!(
                    defs.font_data.contains_key(key),
                    "font data '{key}' missing for {fam:?}"
                );
            }
        }
    }
}
