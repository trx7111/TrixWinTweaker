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
use std::sync::Arc;

use eframe::egui;

fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();

    let regular_loaded = if let Ok(bytes) = fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
        fonts.font_data.insert(
            "segoe_regular".to_owned(),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        fonts
            .families
            .entry(egui::FontFamily::Proportional)
            .or_default()
            .insert(0, "segoe_regular".to_owned());
        true
    } else {
        false
    };

    let semibold_family = egui::FontFamily::Name("semibold".into());
    if let Ok(bytes) = fs::read(r"C:\Windows\Fonts\seguisb.ttf") {
        fonts.font_data.insert(
            "segoe_semibold".to_owned(),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        fonts
            .families
            .insert(semibold_family.clone(), vec!["segoe_semibold".to_owned()]);
    } else if regular_loaded {
        fonts
            .families
            .insert(semibold_family.clone(), vec!["segoe_regular".to_owned()]);
    }

    let bold_family = egui::FontFamily::Name("bold".into());
    if let Ok(bytes) = fs::read(r"C:\Windows\Fonts\segoeuib.ttf") {
        fonts.font_data.insert(
            "segoe_bold".to_owned(),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        fonts
            .families
            .insert(bold_family.clone(), vec!["segoe_bold".to_owned()]);
    } else if regular_loaded {
        fonts
            .families
            .insert(bold_family.clone(), vec!["segoe_regular".to_owned()]);
    }

    if let Ok(bytes) = fs::read(r"C:\Windows\Fonts\seguisym.ttf") {
        fonts.font_data.insert(
            "segoe_sym".to_owned(),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        for fam in [egui::FontFamily::Proportional, semibold_family, bold_family] {
            fonts
                .families
                .entry(fam)
                .or_default()
                .push("segoe_sym".to_owned());
        }
    }

    ctx.set_fonts(fonts);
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
    updater::cleanup_old_exe_after_update();
    let options = eframe::NativeOptions {
        vsync: true,
        viewport: egui::ViewportBuilder::default()
            .with_title("TrixWinTweaker")
            .with_icon(load_app_icon())
            .with_inner_size([1240.0, 780.0])
            .with_min_inner_size([960.0, 620.0]),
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
