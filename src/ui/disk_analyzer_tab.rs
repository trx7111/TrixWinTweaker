use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use eframe::egui::{self, Color32, CornerRadius, Margin, Rect, RichText, Stroke, StrokeKind};

use crate::config::{MapColorScheme, ScanPerfProfile};
use crate::disk_analyzer::model::extract_ext_lower;
use crate::disk_analyzer::model::map_theme_style;
use crate::disk_analyzer::{
    classify_path_safety, clear_kb_overlay, clipboard_has_files, combine_risk,
    detect_path_masquerading, ext_description, format_node_details_clipboard, format_unix_datetime,
    install_verified_kb_overlay, kb_overlay_info, lookup_file_knowledge, open_cmd_in_dir,
    open_https_url, set_clipboard_files, show_in_explorer, ClipboardFileOp, CyberVerdict,
    DefenderVerdict, DeletionSafety, DiffKind, DiskContextMenuState, ExtSortCol, FsWatchEngine,
    FsWatchStatus, HitArc, LocalFileInspection, LookupKind, MapMode, MapRenderKey, PathSafety,
    ScanSnapshot, ScanTarget, SignatureStatus, SizeMode, SmartRemovalMode, TreeSortCol,
    KB_DATA_VERSION, KB_SCHEMA_VERSION, NO_NODE,
};
use crate::uninstaller::traces::{TraceConfidence, TraceKind};
use crate::i18n::{format_bytes_lang, format_size_unit, tr, Language, SizeUnit};
use crate::theme::{font_bold, font_regular, font_semibold, lerp_color, ThemePalette};
use crate::tweaks::cleanup::open_folder_in_explorer;
use crate::tweaks::RiskLevel;
use crate::ui::{fit_modal_size, icons, layout_single_line_ellipsis, HoverInfo, TrixApp};

const GOLDEN_FOLDER: Color32 = Color32::from_rgb(232, 185, 49);

fn format_count(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(' ');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn format_elapsed(ms: u64, lang: Language) -> String {
    if ms < 1000 {
        match lang {
            Language::Ru => format!("{ms} мс"),
            Language::En => format!("{ms} ms"),
        }
    } else {
        match lang {
            Language::Ru => format!("{:.2} сек", ms as f64 / 1000.0),
            Language::En => format!("{:.2} s", ms as f64 / 1000.0),
        }
    }
}

fn format_signed_size(delta: i64, unit: SizeUnit, lang: Language) -> String {
    let abs = delta.unsigned_abs();
    let body = format_size_unit(abs, unit, lang);
    if delta > 0 {
        format!("+{body}")
    } else if delta < 0 {
        format!("-{body}")
    } else {
        "0".to_string()
    }
}

fn rgb_to_c32(rgb: [u8; 3]) -> Color32 {
    Color32::from_rgb(rgb[0], rgb[1], rgb[2])
}

#[allow(clippy::too_many_arguments)]
fn styled_btn(
    ui: &mut egui::Ui,
    label: &str,
    min_w: f32,
    height: f32,
    fill: Color32,
    stroke_col: Color32,
    text_col: Color32,
    font_size: f32,
    enabled: bool,
) -> egui::Response {
    let rad = if height >= 34.0 { 8 } else { 7 };
    let text = RichText::new(label)
        .font(font_semibold(font_size))
        .color(if enabled {
            text_col
        } else {
            text_col.linear_multiply(0.55)
        });
    let btn = egui::Button::new(text)
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, stroke_col))
        .corner_radius(CornerRadius::same(rad))
        .min_size(egui::vec2(min_w, height));
    ui.add_enabled(enabled, btn)
        .on_hover_cursor(if enabled {
            egui::CursorIcon::PointingHand
        } else {
            egui::CursorIcon::Default
        })
}

fn styled_pill_toggle(
    ui: &mut egui::Ui,
    label: &str,
    active: bool,
    min_w: f32,
    height: f32,
    palette: ThemePalette,
) -> egui::Response {
    let fill = if active {
        Color32::from_rgba_unmultiplied(
            palette.accent.r(),
            palette.accent.g(),
            palette.accent.b(),
            if palette.is_dark { 46 } else { 30 },
        )
    } else {
        palette.bg_elevated
    };
    let stroke_col = if active {
        palette.accent
    } else {
        palette.border_subtle
    };
    let text_col = if active {
        palette.accent_hover
    } else {
        palette.text_secondary
    };
    styled_btn(ui, label, min_w, height, fill, stroke_col, text_col, 11.8, true)
}

pub(crate) fn hover_info_for_node(
    snap: &ScanSnapshot,
    node_id: u32,
    current_root: u32,
    size_mode: SizeMode,
    size_unit: SizeUnit,
    lang: Language,
    local_inspect: Option<&LocalFileInspection>,
) -> HoverInfo {
    let Some(node) = snap.nodes.get(node_id as usize) else {
        return HoverInfo {
            title: String::new(),
            description: String::new(),
            warning: None,
            risk: RiskLevel::Safe,
            deletion_safety: None,
            cyber_verdict: None,
            detail: None,
        };
    };
    let name = snap.node_name(node_id).to_string();
    let name_low = name.trim().trim_end_matches('\\').to_lowercase();
    let path = snap.node_path(node_id);
    let safety = classify_path_safety(&path);
    let ext_lower = if node.is_dir() {
        String::new()
    } else {
        extract_ext_lower(&name)
    };
    let matching_insp = local_inspect.filter(|i| i.path.eq_ignore_ascii_case(&path));
    let kb = lookup_file_knowledge(&name, &path, node.is_dir(), &ext_lower, lang);
    let mut del_safety = DeletionSafety::from_path_safety(&safety);
    if let Some(ref k) = kb {
        del_safety = DeletionSafety::combine(del_safety, k.deletion_safety);
    }
    if let Some(insp) = matching_insp {
        del_safety = DeletionSafety::combine(del_safety, insp.deletion_safety);
    }
    let quick_masq = if node.is_dir() {
        None
    } else {
        detect_path_masquerading(
            &name_low,
            &path,
            matching_insp
                .and_then(|i| i.pe_meta.as_ref())
                .and_then(|p| p.original_name.as_deref()),
            lang,
        )
    };
    if quick_masq.is_some() {
        del_safety = DeletionSafety::combine(del_safety, DeletionSafety::Caution);
    }
    let cyber_verdict = if node.is_dir() {
        None
    } else if let Some(insp) = matching_insp {
        Some(insp.cyber_verdict)
    } else if quick_masq.is_some() {
        Some(CyberVerdict::Suspicious)
    } else {
        Some(CyberVerdict::InsufficientData)
    };
    let combined_risk = match kb.as_ref() {
        Some(k) => combine_risk(safety.risk_level(), k.risk),
        None => safety.risk_level(),
    };
    let combined_risk = combine_risk(combined_risk, del_safety.to_legacy_risk());

    let root_tot = snap.root_size(size_mode).max(1) as f64;
    let parent_tot = if node.parent != NO_NODE {
        snap.node_size(node.parent, size_mode).max(1) as f64
    } else if current_root != node_id {
        snap.node_size(current_root, size_mode).max(1) as f64
    } else {
        root_tot
    };
    let active_sz = node.size(size_mode);
    let pct_disk = (active_sz as f64 / root_tot * 100.0).min(100.0);
    let pct_parent = (active_sz as f64 / parent_tot * 100.0).min(100.0);

    let phys_s = format_size_unit(node.physical_size, size_unit, lang);
    let log_s = format_size_unit(node.logical_size, size_unit, lang);
    let mod_s = format_unix_datetime(node.modified_unix);
    let attrs_s = node.attrs_string();

    let mut tags = Vec::new();
    if node.is_compressed() || node.is_wof_compressed() {
        tags.push(if node.is_wof_compressed() {
            tr(lang, "сжат (WOF)", "compressed (WOF)")
        } else {
            tr(lang, "сжат (LZNT1)", "compressed (LZNT1)")
        });
    }
    if node.is_sparse() {
        tags.push(tr(lang, "разреженный", "sparse"));
    }
    if node.is_resident() {
        tags.push(tr(lang, "resident в $MFT", "resident in $MFT"));
    }
    if node.is_cloud() {
        tags.push(tr(lang, "облачная заглушка (0 Б)", "cloud stub (0 B)"));
    }
    if node.is_hardlink_dup() {
        tags.push(tr(lang, "хардлинк-копия", "hardlink duplicate"));
    }
    if node.is_reparse_link() {
        tags.push(tr(lang, "симлинк / junction", "symlink / junction"));
    }

    let mut desc = String::new();
    if let Some(ref k) = kb {
        desc.push_str(&format!("[{}] {}\n\n", k.category_label, k.purpose));
    }
    if node.is_dir() {
        match lang {
            Language::Ru => desc.push_str(&format!(
                "На диске: {phys_s} • Логический: {log_s}\nОт родителя: {pct_parent:.1}% • От диска: {pct_disk:.1}%\nФайлов: {} • Папок: {}\nИзменено: {mod_s}",
                format_count(node.file_count as u64),
                format_count(node.dir_count as u64)
            )),
            Language::En => desc.push_str(&format!(
                "On disk: {phys_s} • Logical: {log_s}\nOf parent: {pct_parent:.1}% • Of drive: {pct_disk:.1}%\nFiles: {} • Folders: {}\nModified: {mod_s}",
                format_count(node.file_count as u64),
                format_count(node.dir_count as u64)
            )),
        }
    } else {
        match lang {
            Language::Ru => desc.push_str(&format!(
                "На диске: {phys_s} • Логический: {log_s}\nОт родителя: {pct_parent:.1}% • От диска: {pct_disk:.1}%\nИзменено: {mod_s}"
            )),
            Language::En => desc.push_str(&format!(
                "On disk: {phys_s} • Logical: {log_s}\nOf parent: {pct_parent:.1}% • Of drive: {pct_disk:.1}%\nModified: {mod_s}"
            )),
        }
    }
    if !attrs_s.is_empty() {
        desc.push_str(&format!(" • {}", attrs_s));
    }
    if !tags.is_empty() {
        desc.push('\n');
        desc.push_str(&tags.join(" • "));
    }

    let safety_warn = match safety {
        PathSafety::Safe => None,
        PathSafety::Caution {
            reason_ru,
            reason_en,
        }
        | PathSafety::Blocked {
            reason_ru,
            reason_en,
        } => Some(tr(lang, reason_ru, reason_en).to_string()),
    };
    let mut warn_parts: Vec<String> = Vec::new();
    if let Some(m) = quick_masq {
        warn_parts.push(m);
    }
    if let Some(sw) = safety_warn {
        warn_parts.push(sw);
    }
    if let Some(ref k) = kb {
        if !warn_parts.iter().any(|w| w.contains(&k.deletion_advice) || k.deletion_advice.contains(w.as_str())) {
            warn_parts.push(k.deletion_advice.clone());
        }
    }
    let warning = if warn_parts.is_empty() {
        None
    } else {
        Some(warn_parts.join("\n"))
    };

    HoverInfo {
        title: if name.is_empty() { path.clone() } else { name },
        description: desc,
        warning,
        risk: combined_risk,
        deletion_safety: Some(del_safety),
        cyber_verdict,
        detail: Some(path),
    }
}

/// Draws a crisp WizTree-style recessed progress bar with right-aligned percentage label.
fn paint_percent_cell(
    painter: &egui::Painter,
    cell: Rect,
    pct: f64,
    bar_color: Color32,
    palette: ThemePalette,
) {
    let track = Rect::from_min_max(
        egui::pos2(cell.left() + 6.0, cell.top() + 5.0),
        egui::pos2(cell.right() - 6.0, cell.bottom() - 5.0),
    );
    if track.width() > 14.0 && track.height() > 6.0 {
        let track_bg = if palette.is_dark {
            Color32::from_rgba_unmultiplied(255, 255, 255, 12)
        } else {
            Color32::from_rgba_unmultiplied(0, 0, 0, 14)
        };
        painter.rect_filled(track, CornerRadius::same(2), track_bg);
        let frac = (pct as f32 / 100.0).clamp(0.0, 1.0);
        if frac > 0.005 {
            let fill_w = (track.width() * frac).max(2.0);
            let fill = Rect::from_min_size(track.min, egui::vec2(fill_w, track.height()));
            painter.rect_filled(
                fill,
                CornerRadius::same(2),
                Color32::from_rgba_unmultiplied(bar_color.r(), bar_color.g(), bar_color.b(), 145),
            );
        }
        painter.text(
            egui::pos2(track.right() - 4.0, track.center().y),
            egui::Align2::RIGHT_CENTER,
            format!("{pct:.1}%"),
            font_regular(10.6),
            palette.text_primary,
        );
    }
}

/// Renders the compact target picker button right above the "Анализ" button in the left sidebar.
pub fn render_sidebar_target_selector(
    app: &mut TrixApp,
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    palette: ThemePalette,
) {
    let lang = app.config.language;
    let label = app
        .disk
        .selected_target
        .as_ref()
        .map(|t| t.display_label(lang))
        .unwrap_or_else(|| {
            tr(lang, "Выбрать диск или папку...", "Select drive or folder...").to_string()
        });

    let btn_w = ui.available_width();
    let (btn_rect, btn_resp) =
        ui.allocate_exact_size(egui::vec2(btn_w, 34.0), egui::Sense::click());
    let btn_resp = btn_resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    let hov_t = ctx.animate_bool_with_time(
        ui.make_persistent_id("disk_target_btn_hov"),
        btn_resp.hovered() || app.disk.target_menu_open,
        0.10,
    );
    let bg = lerp_color(palette.bg_elevated, palette.bg_row_hover, hov_t);
    let border = if app.disk.target_menu_open {
        palette.accent
    } else {
        lerp_color(palette.border, palette.accent_hover, hov_t * 0.65)
    };
    ui.painter().rect_filled(btn_rect, CornerRadius::same(8), bg);
    ui.painter().rect_stroke(
        btn_rect,
        CornerRadius::same(8),
        Stroke::new(1.0_f32, border),
        StrokeKind::Inside,
    );

    icons::paint_disk_icon(
        ui.painter(),
        egui::pos2(btn_rect.left() + 16.0, btn_rect.center().y),
        14.0,
        if app.disk.target_menu_open {
            palette.accent_hover
        } else {
            palette.accent
        },
    );
    let g = layout_single_line_ellipsis(
        ui.painter(),
        &label,
        font_semibold(12.2),
        palette.text_primary,
        (btn_rect.width() - 52.0).max(40.0),
    );
    ui.painter().galley(
        egui::pos2(btn_rect.left() + 30.0, btn_rect.center().y - g.size().y * 0.5),
        g,
        palette.text_primary,
    );
    icons::paint_chevron(
        ui.painter(),
        egui::pos2(btn_rect.right() - 14.0, btn_rect.center().y),
        app.disk.target_menu_open,
        palette.text_muted,
    );

    if btn_resp.clicked() {
        app.disk.target_menu_open = !app.disk.target_menu_open;
        if app.disk.target_menu_open {
            app.disk.refresh_volumes(lang);
        }
    }

    if app.disk.target_menu_open {
        render_target_popup(app, ctx, btn_rect, palette);
    }
}

fn render_target_popup(
    app: &mut TrixApp,
    ctx: &egui::Context,
    anchor_rect: Rect,
    palette: ThemePalette,
) {
    let lang = app.config.language;
    let auto_scan = app.config.disk_settings.auto_scan_on_select;
    let scheme = app.config.disk_settings.map_color_scheme;

    let mut picked_target: Option<ScanTarget> = None;
    let mut action_pick_folder = false;
    let mut action_pick_multi = false;
    let mut action_pick_mft = false;
    let mut action_pick_csv = false;

    let screen = ctx.screen_rect();
    let popup_w = anchor_rect
        .width()
        .max(232.0)
        .min((screen.width() - 24.0).max(200.0));
    let max_popup_h = (anchor_rect.top() - 24.0).clamp(120.0, 380.0);
    let pos = egui::pos2(
        anchor_rect
            .left()
            .clamp(8.0, (screen.width() - popup_w - 8.0).max(8.0)),
        (anchor_rect.top() - 6.0).max(40.0),
    );

    let area_resp = egui::Area::new(egui::Id::new("disk_target_popup_menu"))
        .order(egui::Order::Foreground)
        .pivot(egui::Align2::LEFT_BOTTOM)
        .fixed_pos(pos)
        .show(ctx, |ui| {
            egui::Frame::new()
                .fill(palette.bg_card)
                .stroke(Stroke::new(1.0_f32, palette.accent))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(6))
                .shadow(egui::Shadow {
                    offset: [0, 6],
                    blur: 18,
                    spread: 0,
                    color: Color32::from_rgba_unmultiplied(
                        0,
                        0,
                        0,
                        if palette.is_dark { 150 } else { 60 },
                    ),
                })
                .show(ui, |ui| {
                    ui.set_width(popup_w - 12.0);
                    egui::ScrollArea::vertical()
                        .id_salt("da_target_popup_scroll")
                        .max_height(max_popup_h)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;

                    for vol in &app.disk.volumes {
                        let is_sel = matches!(
                            app.disk.selected_target,
                            Some(ScanTarget::Volume { letter, .. }) if letter == vol.letter
                        );
                        let row_w = ui.available_width();
                        let (r, resp) = ui.allocate_exact_size(
                            egui::vec2(row_w, 28.0),
                            if vol.is_ready {
                                egui::Sense::click()
                            } else {
                                egui::Sense::hover()
                            },
                        );
                        let resp = if vol.is_ready {
                            resp.on_hover_cursor(egui::CursorIcon::PointingHand)
                        } else {
                            resp
                        };
                        let bg = if is_sel {
                            palette.accent
                        } else if resp.hovered() && vol.is_ready {
                            palette.bg_row_hover
                        } else {
                            Color32::TRANSPARENT
                        };
                        if bg.a() > 0 {
                            ui.painter().rect_filled(r, CornerRadius::same(6), bg);
                        }
                        let row_txt = format!("[{}:] {}", vol.letter, vol.label);
                        let txt_col = if is_sel {
                            Color32::WHITE
                        } else if vol.is_ready {
                            palette.text_primary
                        } else {
                            palette.text_muted
                        };
                        let media_lbl = vol.media_type.short_label();
                        let meta_txt = match (media_lbl.is_empty(), vol.fs.is_empty()) {
                            (false, false) => format!("{media_lbl} · {}", vol.fs),
                            (false, true) => media_lbl.to_string(),
                            (true, false) => vol.fs.clone(),
                            (true, true) => String::new(),
                        };
                        let right_reserve = if meta_txt.is_empty() { 16.0 } else { 96.0 };
                        let g = layout_single_line_ellipsis(
                            ui.painter(),
                            &row_txt,
                            font_semibold(12.0),
                            txt_col,
                            (row_w - right_reserve).max(60.0),
                        );
                        ui.painter().galley(
                            egui::pos2(r.left() + 8.0, r.center().y - g.size().y * 0.5),
                            g,
                            txt_col,
                        );
                        if vol.is_ready && !meta_txt.is_empty() {
                            ui.painter().text(
                                egui::pos2(r.right() - 8.0, r.center().y),
                                egui::Align2::RIGHT_CENTER,
                                &meta_txt,
                                font_regular(10.2),
                                if is_sel {
                                    Color32::from_rgba_unmultiplied(255, 255, 255, 210)
                                } else {
                                    palette.text_muted
                                },
                            );
                        }
                        if vol.is_ready && resp.clicked() {
                            picked_target = Some(ScanTarget::Volume {
                                letter: vol.letter,
                                label: vol.label.clone(),
                                fs: vol.fs.clone(),
                                total_bytes: vol.total_bytes,
                                free_bytes: vol.free_bytes,
                                is_removable: vol.is_removable,
                            });
                        }
                    }

                    ui.add_space(3.0);
                    ui.separator();
                    ui.add_space(3.0);

                    let specials = [
                        (0u8, tr(lang, "<Выбрать папку...>", "<Select folder...>")),
                        (
                            1u8,
                            tr(lang, "<Выбрать несколько...>", "<Select multiple...>"),
                        ),
                        (2u8, tr(lang, "<Файл MFT>", "<MFT File>")),
                        (3u8, tr(lang, "<Файл CSV>", "<CSV File>")),
                    ];
                    for (idx, lbl) in specials {
                        let row_w = ui.available_width();
                        let (r, resp) =
                            ui.allocate_exact_size(egui::vec2(row_w, 27.0), egui::Sense::click());
                        let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                        if resp.hovered() {
                            ui.painter()
                                .rect_filled(r, CornerRadius::same(6), palette.bg_row_hover);
                        }
                        ui.painter().text(
                            egui::pos2(r.left() + 8.0, r.center().y),
                            egui::Align2::LEFT_CENTER,
                            lbl,
                            font_regular(12.0),
                            if resp.hovered() {
                                palette.accent_hover
                            } else {
                                palette.text_secondary
                            },
                        );
                        if resp.clicked() {
                            match idx {
                                0 => action_pick_folder = true,
                                1 => action_pick_multi = true,
                                2 => action_pick_mft = true,
                                _ => action_pick_csv = true,
                            }
                        }
                    }
                        });
                });
        });

    if let Some(target) = picked_target {
        if auto_scan {
            app.disk.start_scan(target, lang, scheme, ctx);
        } else {
            app.disk.selected_target = Some(target);
            app.disk.target_menu_open = false;
        }
        return;
    }
    if action_pick_folder {
        app.disk.request_pick_folder(lang, false, ctx);
        return;
    }
    if action_pick_multi {
        app.disk.open_multi_select_modal(lang);
        return;
    }
    if action_pick_mft {
        app.disk.request_pick_mft_file(lang, ctx);
        return;
    }
    if action_pick_csv {
        app.disk.request_pick_csv_file(lang, ctx);
        return;
    }

    let clicked_outside = ctx.input(|i| {
        i.pointer.any_pressed()
            && i.pointer.interact_pos().is_some_and(|p| {
                !area_resp.response.rect.contains(p) && !anchor_rect.contains(p)
            })
    });
    let esc_pressed = ctx.input(|i| i.key_pressed(egui::Key::Escape));
    if clicked_outside || esc_pressed {
        app.disk.target_menu_open = false;
    }
}

fn render_disk_settings_popup(
    app: &mut TrixApp,
    ctx: &egui::Context,
    anchor_rect: Rect,
    palette: ThemePalette,
) {
    let lang = app.config.language;
    let screen = ctx.screen_rect();
    let popup_w = 340.0_f32.min((screen.width() - 24.0).max(240.0));
    let x = (anchor_rect.right() - popup_w).clamp(12.0, (screen.width() - popup_w - 12.0).max(12.0));
    let y = (anchor_rect.bottom() + 6.0).min((screen.height() - 160.0).max(24.0));
    let max_popup_h = (screen.height() - y - 24.0).clamp(140.0, 580.0);
    let mut changed_cfg = false;
    let mut recolor_to: Option<MapColorScheme> = None;
    let mut open_filter = false;
    let mut open_app_settings = false;

    let area_resp = egui::Area::new(egui::Id::new("disk_settings_popup"))
        .order(egui::Order::Foreground)
        .fixed_pos(egui::pos2(x, y))
        .show(ctx, |ui| {
            egui::Frame::new()
                .fill(palette.bg_card)
                .stroke(Stroke::new(1.0_f32, palette.border))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(10))
                .shadow(egui::Shadow {
                    offset: [0, 8],
                    blur: 22,
                    spread: 0,
                    color: Color32::from_rgba_unmultiplied(
                        0,
                        0,
                        0,
                        if palette.is_dark { 170 } else { 70 },
                    ),
                })
                .show(ui, |ui| {
                    ui.set_width(popup_w - 16.0);
                    egui::ScrollArea::vertical()
                        .id_salt("da_settings_popup_scroll")
                        .max_height(max_popup_h)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;

                    let menu_row = |ui: &mut egui::Ui,
                                    checked: bool,
                                    label: &str,
                                    shortcut: &str,
                                    enabled: bool|
                     -> bool {
                        let rw = ui.available_width();
                        let (r, resp) = ui.allocate_exact_size(
                            egui::vec2(rw, 24.0),
                            if enabled {
                                egui::Sense::click()
                            } else {
                                egui::Sense::hover()
                            },
                        );
                        let resp = if enabled {
                            resp.on_hover_cursor(egui::CursorIcon::PointingHand)
                        } else {
                            resp
                        };
                        if enabled && resp.hovered() {
                            ui.painter().rect_filled(
                                r,
                                CornerRadius::same(5),
                                palette.bg_row_hover,
                            );
                        }
                        if checked {
                            ui.painter().text(
                                egui::pos2(r.left() + 8.0, r.center().y),
                                egui::Align2::LEFT_CENTER,
                                "✓",
                                font_semibold(12.0),
                                palette.accent_hover,
                            );
                        }
                        let sc_w = if shortcut.is_empty() {
                            0.0
                        } else {
                            ui.painter()
                                .layout_no_wrap(
                                    shortcut.to_owned(),
                                    font_regular(10.2),
                                    palette.text_muted,
                                )
                                .size()
                                .x
                                + 14.0
                        };
                        let lbl_max = (rw - 30.0 - sc_w).max(40.0);
                        let lbl_col = if enabled {
                            palette.text_primary
                        } else {
                            palette.text_muted
                        };
                        let lg = layout_single_line_ellipsis(
                            ui.painter(),
                            label,
                            font_regular(11.6),
                            lbl_col,
                            lbl_max,
                        );
                        let truncated = ui
                            .painter()
                            .layout_no_wrap(label.to_owned(), font_regular(11.6), lbl_col)
                            .size()
                            .x
                            > lbl_max;
                        ui.painter().galley(
                            egui::pos2(r.left() + 24.0, r.center().y - lg.size().y * 0.5),
                            lg,
                            lbl_col,
                        );
                        if !shortcut.is_empty() {
                            ui.painter().text(
                                egui::pos2(r.right() - 8.0, r.center().y),
                                egui::Align2::RIGHT_CENTER,
                                shortcut,
                                font_regular(10.2),
                                palette.text_muted,
                            );
                        }
                        let clicked = enabled && resp.clicked();
                        if truncated {
                            resp.on_hover_text(label);
                        }
                        clicked
                    };

                    // 1. Units radio group (matching WizTree Screen 3)
                    for unit in SizeUnit::ALL {
                        let active = app.config.disk_settings.size_unit == unit;
                        if menu_row(ui, active, unit.label(lang), "", true) {
                            app.config.disk_settings.size_unit = unit;
                            app.disk.last_render_key = None;
                            changed_cfg = true;
                        }
                    }

                    ui.add_space(3.0);
                    ui.separator();
                    ui.add_space(3.0);

                    if menu_row(
                        ui,
                        false,
                        tr(
                            lang,
                            "Фильтрация результатов сканирования",
                            "Filter scan results",
                        ),
                        "Ctrl+F",
                        true,
                    ) {
                        open_filter = true;
                    }
                    let _ = menu_row(
                        ui,
                        app.is_admin,
                        tr(
                            lang,
                            "Всегда запускать с правами администратора",
                            "Always run as administrator",
                        ),
                        "UAC",
                        false,
                    );
                    if menu_row(
                        ui,
                        app.config.disk_settings.auto_scan_on_select,
                        tr(
                            lang,
                            "Сканировать автоматически при выборе",
                            "Scan automatically when selected",
                        ),
                        "",
                        true,
                    ) {
                        app.config.disk_settings.auto_scan_on_select =
                            !app.config.disk_settings.auto_scan_on_select;
                        changed_cfg = true;
                    }

                    ui.add_space(3.0);
                    ui.separator();
                    ui.add_space(3.0);

                    if menu_row(
                        ui,
                        app.config.disk_settings.show_file_types,
                        tr(lang, "Показывать типы файлов", "Show file types"),
                        "F8",
                        true,
                    ) {
                        app.config.disk_settings.show_file_types =
                            !app.config.disk_settings.show_file_types;
                        changed_cfg = true;
                    }
                    if menu_row(
                        ui,
                        app.config.disk_settings.show_treemap,
                        tr(lang, "Показывать графическую карту", "Show treemap"),
                        "F9",
                        true,
                    ) {
                        app.config.disk_settings.show_treemap =
                            !app.config.disk_settings.show_treemap;
                        changed_cfg = true;
                    }
                    let show_alloc = app.disk.size_mode == SizeMode::Physical;
                    if menu_row(
                        ui,
                        show_alloc,
                        tr(
                            lang,
                            "Показывать на карте размер на диске",
                            "Show allocated size on map",
                        ),
                        "",
                        true,
                    ) {
                        app.disk.size_mode = if show_alloc {
                            SizeMode::Logical
                        } else {
                            SizeMode::Physical
                        };
                        app.disk.recompute_diff();
                        app.disk.last_render_key = None;
                    }
                    if menu_row(
                        ui,
                        app.config.disk_settings.show_free_space_on_map,
                        tr(
                            lang,
                            "Показывать на карте свободное место",
                            "Show free space on map",
                        ),
                        "",
                        true,
                    ) {
                        app.config.disk_settings.show_free_space_on_map =
                            !app.config.disk_settings.show_free_space_on_map;
                        app.disk.last_render_key = None;
                        changed_cfg = true;
                    }
                    if menu_row(
                        ui,
                        app.config.disk_settings.show_map_labels,
                        tr(
                            lang,
                            "Показывать на карте имена папок и файлов",
                            "Show names on map",
                        ),
                        "Ctrl+Alt+F",
                        true,
                    ) {
                        app.config.disk_settings.show_map_labels =
                            !app.config.disk_settings.show_map_labels;
                        app.disk.last_render_key = None;
                        changed_cfg = true;
                    }

                    ui.add_space(4.0);
                    ui.separator();
                    ui.add_space(4.0);

                    ui.label(
                        RichText::new(tr(
                            lang,
                            "Профиль потоков сканирования:",
                            "Scan thread profile:",
                        ))
                        .font(font_semibold(11.2))
                        .color(palette.text_secondary),
                    );
                    ui.add_space(4.0);
                    let prof_w = ((popup_w - 36.0) * 0.25).max(52.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        for &prof in &ScanPerfProfile::ALL {
                            let active = app.config.disk_settings.scan_perf_profile == prof;
                            let btn = styled_pill_toggle(
                                ui,
                                prof.label(lang),
                                active,
                                prof_w,
                                24.0,
                                palette,
                            )
                            .on_hover_text(tr(
                                lang,
                                "Авто: HDD — 1-2 потока без конкуренции, SSD — параллельно, LAN — мягкий конвейер.",
                                "Auto: HDD uses 1-2 sequential streams, SSD runs in parallel, LAN uses mild pipelining.",
                            ));
                            if btn.clicked() && app.config.disk_settings.scan_perf_profile != prof {
                                app.config.disk_settings.scan_perf_profile = prof;
                                app.disk.scan_perf_profile = prof;
                                changed_cfg = true;
                            }
                        }
                    });

                    ui.add_space(4.0);
                    ui.separator();
                    ui.add_space(4.0);

                    ui.label(
                        RichText::new(tr(lang, "Темы карты (градиенты и рамки):", "Map themes (gradients & gaps):"))
                            .font(font_semibold(11.2))
                            .color(palette.text_secondary),
                    );
                    ui.add_space(5.0);
                    let cell_w = ((popup_w - 28.0) * 0.5).max(120.0);
                    for pair in MapColorScheme::ALL.chunks(2) {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            for &sch in pair {
                                let active = app.config.disk_settings.map_color_scheme == sch;
                                let (tr_rect, t_resp) = ui.allocate_exact_size(
                                    egui::vec2(cell_w, 28.0),
                                    egui::Sense::click(),
                                );
                                let t_resp = t_resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                                let bg = if active {
                                    Color32::from_rgba_unmultiplied(
                                        palette.accent.r(),
                                        palette.accent.g(),
                                        palette.accent.b(),
                                        if palette.is_dark { 52 } else { 32 },
                                    )
                                } else if t_resp.hovered() {
                                    palette.bg_row_hover
                                } else {
                                    palette.bg_elevated
                                };
                                let border = if active {
                                    palette.accent
                                } else {
                                    palette.border_subtle
                                };
                                ui.painter().rect_filled(tr_rect, CornerRadius::same(7), bg);
                                ui.painter().rect_stroke(
                                    tr_rect,
                                    CornerRadius::same(7),
                                    Stroke::new(1.0_f32, border),
                                    StrokeKind::Inside,
                                );
                                let swatches = sch.preview_colors();
                                for (si, rgb) in swatches.iter().enumerate() {
                                    let cx = tr_rect.left() + 11.0 + (si as f32) * 8.5;
                                    ui.painter().circle_filled(
                                        egui::pos2(cx, tr_rect.center().y),
                                        3.4_f32,
                                        rgb_to_c32(*rgb),
                                    );
                                }
                                let sg = layout_single_line_ellipsis(
                                    ui.painter(),
                                    sch.short_label(lang),
                                    font_semibold(11.4),
                                    if active {
                                        palette.accent_hover
                                    } else {
                                        palette.text_primary
                                    },
                                    (cell_w - 40.0).max(40.0),
                                );
                                ui.painter().galley(
                                    egui::pos2(
                                        tr_rect.left() + 36.0,
                                        tr_rect.center().y - sg.size().y * 0.5,
                                    ),
                                    sg,
                                    palette.text_primary,
                                );
                                if t_resp.clicked() {
                                    recolor_to = Some(sch);
                                }
                            }
                        });
                        ui.add_space(4.0);
                    }

                    // Offline File Knowledge Base info & optional verified overlay
                    let overlay = kb_overlay_info();
                    let kb_line = match &overlay {
                        Some(ov) => match lang {
                            Language::Ru => format!(
                                "База файлов: v{KB_DATA_VERSION} + пакет {} ({} хэш., {} имён)",
                                ov.data_version, ov.hash_count, ov.file_count
                            ),
                            Language::En => format!(
                                "File KB: v{KB_DATA_VERSION} + overlay {} ({} hashes, {} names)",
                                ov.data_version, ov.hash_count, ov.file_count
                            ),
                        },
                        None => match lang {
                            Language::Ru => format!(
                                "База файлов: встроенная v{KB_DATA_VERSION} (схема v{KB_SCHEMA_VERSION})"
                            ),
                            Language::En => format!(
                                "File KB: built-in v{KB_DATA_VERSION} (schema v{KB_SCHEMA_VERSION})"
                            ),
                        },
                    };
                    ui.add_space(4.0);
                    let kb_sep = ui.available_width();
                    let (ksr, _) = ui.allocate_exact_size(egui::vec2(kb_sep, 1.0), egui::Sense::hover());
                    ui.painter().line_segment(
                        [ksr.left_center(), ksr.right_center()],
                        Stroke::new(1.0_f32, palette.border_subtle),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(kb_line)
                            .font(font_regular(10.8))
                            .color(palette.text_muted),
                    );
                    if menu_row(
                        ui,
                        false,
                        tr(lang, "Импорт пакета базы знаний (.zst)...", "Import KB overlay bundle (.zst)..."),
                        "",
                        true,
                    ) {
                        app.disk.kb_import_modal_open = true;
                        app.disk.kb_import_error = None;
                        app.disk.disk_settings_menu_open = false;
                        return;
                    }
                    if overlay.is_some()
                        && menu_row(
                            ui,
                            false,
                            tr(lang, "Сбросить пакет базы знаний", "Clear KB overlay"),
                            "",
                            true,
                        )
                    {
                        match clear_kb_overlay() {
                            Ok(_) => {
                                app.disk.local_inspect_cache.clear();
                                app.disk.active_local_inspect = None;
                                app.push_toast(
                                    true,
                                    tr(
                                        lang,
                                        "Пользовательский пакет удалён — используется встроенная база.",
                                        "KB overlay removed — reverted to built-in offline KB.",
                                    )
                                    .to_string(),
                                );
                            }
                            Err(e) => app.push_toast(false, e),
                        }
                    }

                    ui.add_space(3.0);
                    if menu_row(
                        ui,
                        false,
                        tr(lang, "Дополнительные настройки...", "General settings..."),
                        "",
                        true,
                    ) {
                        open_app_settings = true;
                    }
                        });
                });
        });

    if let Some(sch) = recolor_to {
        app.config.disk_settings.map_color_scheme = sch;
        app.disk.recolor_active_snapshot(sch);
        changed_cfg = true;
    }
    if changed_cfg {
        if let Err(err) = app.config.save() {
            app.push_toast(false, err);
        }
    }
    if open_filter {
        app.disk.focus_search_requested = true;
        app.disk.disk_settings_menu_open = false;
        return;
    }
    if open_app_settings {
        app.show_settings = true;
        app.disk.disk_settings_menu_open = false;
        return;
    }

    let clicked_outside = ctx.input(|i| {
        i.pointer.any_pressed()
            && i.pointer.interact_pos().is_some_and(|p| {
                !area_resp.response.rect.contains(p) && !anchor_rect.contains(p)
            })
    });
    let esc_pressed = ctx.input(|i| i.key_pressed(egui::Key::Escape));
    if clicked_outside || esc_pressed {
        app.disk.disk_settings_menu_open = false;
    }
}

struct TreeRow {
    node_id: u32,
    depth: u16,
    is_dir: bool,
    has_children: bool,
    is_expanded: bool,
}

fn compare_nodes(
    snap: &ScanSnapshot,
    a: u32,
    b: u32,
    sort_col: TreeSortCol,
    size_mode: SizeMode,
) -> std::cmp::Ordering {
    let Some(na) = snap.nodes.get(a as usize) else {
        return std::cmp::Ordering::Equal;
    };
    let Some(nb) = snap.nodes.get(b as usize) else {
        return std::cmp::Ordering::Equal;
    };
    match sort_col {
        TreeSortCol::Name => snap
            .node_name(a)
            .to_lowercase()
            .cmp(&snap.node_name(b).to_lowercase()),
        TreeSortCol::Percent => na.size(size_mode).cmp(&nb.size(size_mode)),
        TreeSortCol::LogicalSize => na.logical_size.cmp(&nb.logical_size),
        TreeSortCol::PhysicalSize => na.physical_size.cmp(&nb.physical_size),
        TreeSortCol::Items => na
            .file_count
            .saturating_add(na.dir_count)
            .cmp(&nb.file_count.saturating_add(nb.dir_count)),
        TreeSortCol::Files => na.file_count.cmp(&nb.file_count),
        TreeSortCol::Dirs => na.dir_count.cmp(&nb.dir_count),
        TreeSortCol::Modified => na.modified_unix.cmp(&nb.modified_unix),
        TreeSortCol::Attrs => na.attrs_string().cmp(&nb.attrs_string()),
    }
}

#[allow(clippy::too_many_arguments)]
fn flatten_visible_tree(
    snap: &ScanSnapshot,
    root_id: u32,
    expanded: &HashSet<u32>,
    q_lower: &str,
    filter_ext: Option<u16>,
    sort_col: TreeSortCol,
    sort_asc: bool,
    size_mode: SizeMode,
    out: &mut Vec<TreeRow>,
) {
    const MAX_ROWS: usize = 60_000;
    const MAX_DIRECT_CHILDREN: usize = 500;
    let mut stack: Vec<(u32, u16)> = vec![(root_id, 0)];
    let filter_on = !q_lower.is_empty() || filter_ext.is_some();

    while let Some((nid, depth)) = stack.pop() {
        if out.len() >= MAX_ROWS {
            break;
        }
        let Some(node) = snap.nodes.get(nid as usize) else {
            continue;
        };
        let is_dir = node.is_dir();
        let children = snap.node_children(nid);
        let has_children = is_dir && !children.is_empty();
        let is_expanded = is_dir && (nid == root_id || expanded.contains(&nid));

        if filter_on && nid != root_id && !is_dir {
            let name_ok = q_lower.is_empty()
                || snap.node_name(nid).to_lowercase().contains(q_lower);
            let ext_ok = filter_ext.is_none_or(|eid| node.ext_id == eid);
            if !name_ok || !ext_ok {
                continue;
            }
        }

        out.push(TreeRow {
            node_id: nid,
            depth,
            is_dir,
            has_children,
            is_expanded,
        });

        if is_expanded && has_children && depth < 18 {
            let mut sorted: Vec<u32> = children[..children.len().min(MAX_DIRECT_CHILDREN)].to_vec();
            if sort_col != TreeSortCol::PhysicalSize || sort_asc {
                sorted.sort_unstable_by(|&a, &b| {
                    let ord = compare_nodes(snap, a, b, sort_col, size_mode);
                    if sort_asc {
                        ord
                    } else {
                        ord.reverse()
                    }
                });
            }
            for &cid in sorted.iter().rev() {
                stack.push((cid, depth + 1));
            }
        }
    }
}

/// Interactive header supporting click-to-sort, right-edge drag resize, and horizontal drag reorder.
#[allow(clippy::too_many_arguments)]
fn draw_interactive_headers<C: Copy + PartialEq + Eq>(
    ui: &mut egui::Ui,
    id_prefix: &'static str,
    order: &mut Vec<C>,
    widths: &mut [f32],
    idx_of: impl Fn(C) -> usize,
    label_of: impl Fn(C) -> &'static str,
    right_aligned: impl Fn(C) -> bool,
    active_sort: &mut C,
    sort_asc: &mut bool,
    default_asc: impl Fn(C) -> bool,
    hdr_h: f32,
    palette: ThemePalette,
) {
    let total_w: f32 = order.iter().map(|&c| widths[idx_of(c)]).sum();
    let (hdr_rect, _) = ui.allocate_exact_size(egui::vec2(total_w, hdr_h), egui::Sense::hover());
    ui.painter().rect_filled(
        hdr_rect,
        CornerRadius::ZERO,
        if palette.is_dark {
            Color32::from_rgba_unmultiplied(255, 255, 255, 4)
        } else {
            Color32::from_rgba_unmultiplied(0, 0, 0, 5)
        },
    );
    ui.painter().line_segment(
        [hdr_rect.left_bottom(), hdr_rect.right_bottom()],
        Stroke::new(1.0_f32, palette.border_subtle),
    );

    let drag_state_id = ui.make_persistent_id((id_prefix, "col_drag_src"));
    let mut drag_src: Option<usize> = ui.ctx().data(|d| d.get_temp(drag_state_id)).flatten();
    let mut swap_req: Option<(usize, usize)> = None;
    let mut hover_insert_x: Option<f32> = None;

    let mut x = hdr_rect.left();
    let col_count = order.len();
    for pos in 0..col_count {
        let col = order[pos];
        let wi = idx_of(col);
        let cw = widths[wi].max(42.0);
        let cell = Rect::from_min_size(egui::pos2(x, hdr_rect.top()), egui::vec2(cw, hdr_h));
        let grip_w = 7.0_f32;
        let body_rect = Rect::from_min_max(cell.min, egui::pos2(cell.right() - grip_w * 0.5, cell.bottom()));
        let grip_rect = Rect::from_min_max(
            egui::pos2(cell.right() - grip_w * 0.5, cell.top()),
            egui::pos2(cell.right() + grip_w * 0.5, cell.bottom()),
        );

        let body_resp = ui.interact(
            body_rect,
            ui.make_persistent_id((id_prefix, "hdr_body", wi)),
            egui::Sense::click_and_drag(),
        );
        if body_resp.drag_started() {
            drag_src = Some(pos);
            ui.ctx().data_mut(|d| d.insert_temp(drag_state_id, Some(pos)));
        }
        if body_resp.hovered() && drag_src.is_none() {
            ui.painter().rect_filled(body_rect, CornerRadius::same(3), palette.bg_row_hover);
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if body_resp.clicked() {
            if *active_sort == col {
                *sort_asc = !*sort_asc;
            } else {
                *active_sort = col;
                *sort_asc = default_asc(col);
            }
        }
        if let Some(src_pos) = drag_src {
            if let Some(ptr) = ui.ctx().pointer_interact_pos() {
                if ptr.x >= cell.left() && ptr.x <= cell.right() {
                    if src_pos != pos {
                        hover_insert_x = Some(if ptr.x < cell.center().x {
                            cell.left()
                        } else {
                            cell.right()
                        });
                    }
                    if ui.ctx().input(|i| i.pointer.any_released()) && src_pos != pos {
                        swap_req = Some((src_pos, pos));
                    }
                }
            }
        }

        // Draw subtle divider + text + sort arrow
        ui.painter().line_segment(
            [
                egui::pos2(cell.right(), cell.top() + 4.0),
                egui::pos2(cell.right(), cell.bottom() - 4.0),
            ],
            Stroke::new(1.0_f32, palette.border_subtle),
        );
        let is_active = *active_sort == col;
        let lbl = if is_active {
            format!("{} {}", label_of(col), if *sort_asc { "▲" } else { "▼" })
        } else {
            label_of(col).to_string()
        };
        let txt_col = if is_active {
            palette.accent_hover
        } else {
            palette.text_muted
        };
        let g = layout_single_line_ellipsis(
            ui.painter(),
            &lbl,
            font_semibold(10.9),
            txt_col,
            (cw - 12.0).max(20.0),
        );
        let tx = if right_aligned(col) {
            cell.right() - 7.0 - g.size().x
        } else {
            cell.left() + 7.0
        };
        ui.painter().galley(
            egui::pos2(tx.max(cell.left() + 3.0), cell.center().y - g.size().y * 0.5),
            g,
            txt_col,
        );

        // Right-edge resize handle
        let grip_resp = ui
            .interact(
                grip_rect,
                ui.make_persistent_id((id_prefix, "hdr_grip", wi)),
                egui::Sense::drag(),
            )
            .on_hover_cursor(egui::CursorIcon::ResizeHorizontal);
        if grip_resp.dragged() {
            widths[wi] = (widths[wi] + grip_resp.drag_delta().x).clamp(42.0, 560.0);
        }

        x += cw;
    }

    if let Some(ix) = hover_insert_x {
        ui.painter().line_segment(
            [egui::pos2(ix, hdr_rect.top()), egui::pos2(ix, hdr_rect.bottom())],
            Stroke::new(2.5_f32, palette.accent),
        );
    }
    if let Some((from, to)) = swap_req {
        let item = order.remove(from);
        order.insert(to.min(order.len()), item);
    }
    if ui.ctx().input(|i| i.pointer.any_released()) && drag_src.is_some() {
        ui.ctx().data_mut(|d| d.insert_temp::<Option<usize>>(drag_state_id, None));
    }
}

fn paint_sunburst_hover_wedge(
    painter: &egui::Painter,
    center: egui::Pos2,
    arc: &HitArc,
    scale_x: f32,
    scale_y: f32,
    expand_px: f32,
) {
    let sc = (scale_x + scale_y) * 0.5;
    let r_in = arc.r_in * sc;
    let r_out = arc.r_out * sc + expand_px;
    let span = (arc.a1 - arc.a0).max(0.01);
    let steps = ((span * r_out / 5.0).ceil() as usize).clamp(4, 48);

    let bright = Color32::from_rgb(
        arc.color[0].saturating_add(36),
        arc.color[1].saturating_add(36),
        arc.color[2].saturating_add(36),
    );
    let mut mesh = egui::Mesh::default();
    let mut outer_pts = Vec::with_capacity(steps + 1);
    let mut inner_pts = Vec::with_capacity(steps + 1);
    for i in 0..=steps {
        let a = arc.a0 + span * (i as f32 / steps as f32);
        let (sa, ca) = a.sin_cos();
        let p_in = egui::pos2(center.x + ca * r_in, center.y + sa * r_in);
        let p_out = egui::pos2(center.x + ca * r_out, center.y + sa * r_out);
        inner_pts.push(p_in);
        outer_pts.push(p_out);
        mesh.colored_vertex(p_in, bright);
        mesh.colored_vertex(p_out, bright);
        if i > 0 {
            let base = (i * 2) as u32;
            mesh.add_triangle(base - 2, base - 1, base);
            mesh.add_triangle(base - 1, base + 1, base);
        }
    }
    painter.add(egui::Shape::mesh(mesh));
    let stroke = Stroke::new(1.8_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 230));
    painter.add(egui::Shape::line(outer_pts, stroke));
    painter.add(egui::Shape::line(inner_pts, stroke));
    if let Some(last) = steps.checked_add(0) {
        let (s0, c0) = arc.a0.sin_cos();
        let (s1, c1) = arc.a1.sin_cos();
        let _ = last;
        painter.line_segment(
            [
                egui::pos2(center.x + c0 * r_in, center.y + s0 * r_in),
                egui::pos2(center.x + c0 * r_out, center.y + s0 * r_out),
            ],
            stroke,
        );
        painter.line_segment(
            [
                egui::pos2(center.x + c1 * r_in, center.y + s1 * r_in),
                egui::pos2(center.x + c1 * r_out, center.y + s1 * r_out),
            ],
            stroke,
        );
    }
}

pub fn render(
    app: &mut TrixApp,
    ui: &mut egui::Ui,
    palette: ThemePalette,
    next_hovered: &mut Option<HoverInfo>,
) {
    let lang = app.config.language;
    let ctx = ui.ctx().clone();
    let size_unit = app.config.disk_settings.size_unit;

    if app.disk.volumes.is_empty() {
        app.disk.refresh_volumes(lang);
    }

    // Handle keyboard shortcuts when Disk Analyzer tab is active
    let text_focused = ctx.wants_keyboard_input();
    let ctrl_f = ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::F));
    if ctrl_f {
        app.disk.focus_search_requested = true;
    }
    if ctx.input(|i| i.key_pressed(egui::Key::F8)) {
        app.config.disk_settings.show_file_types = !app.config.disk_settings.show_file_types;
        if let Err(err) = app.config.save() {
            app.push_toast(false, err);
        }
    }
    if ctx.input(|i| i.key_pressed(egui::Key::F9)) {
        app.config.disk_settings.show_treemap = !app.config.disk_settings.show_treemap;
        if let Err(err) = app.config.save() {
            app.push_toast(false, err);
        }
    }
    if ctx.input(|i| i.modifiers.ctrl && i.modifiers.alt && i.key_pressed(egui::Key::F)) {
        app.config.disk_settings.show_map_labels = !app.config.disk_settings.show_map_labels;
        app.disk.last_render_key = None;
        if let Err(err) = app.config.save() {
            app.push_toast(false, err);
        }
    }

    if !text_focused
        && !app.disk.target_menu_open
        && !app.disk.disk_settings_menu_open
        && !app.disk.loupe_menu_open
        && app.disk.context_menu.is_none()
        && app.disk.pending_delete.is_none()
        && app.disk.smart_modal.is_none()
        && !app.disk.multi_select_modal_open
        && !app.disk.snapshots_modal_open
        && !app.disk.duplicates_modal_open
    {
        let enter = ctx.input(|i| i.key_pressed(egui::Key::Enter));
        let esc = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let alt_up = ctx.input(|i| i.modifiers.alt && i.key_pressed(egui::Key::ArrowUp));
        let copy_path = ctx.input(|i| {
            i.modifiers.ctrl && i.modifiers.alt && i.key_pressed(egui::Key::C)
        });
        let ctrl_c = ctx.input(|i| {
            i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.shift && i.key_pressed(egui::Key::C)
        });
        let ctrl_x = ctx.input(|i| {
            i.modifiers.ctrl && !i.modifiers.alt && i.key_pressed(egui::Key::X)
        });
        let ctrl_v = ctx.input(|i| {
            i.modifiers.ctrl && !i.modifiers.alt && i.key_pressed(egui::Key::V)
        });
        let del_key = ctx.input(|i| !i.modifiers.shift && i.key_pressed(egui::Key::Delete));
        let shift_del = ctx.input(|i| i.modifiers.shift && i.key_pressed(egui::Key::Delete));
        if enter {
            if let Some(sel) = app.disk.selected_node {
                app.disk.drill_down(sel, app.config.reduced_motion);
            }
        } else if esc {
            if app.disk.filter_ext.is_some() {
                app.disk.filter_ext = None;
            } else {
                app.disk.navigate_up(app.config.reduced_motion);
            }
        } else if alt_up {
            app.disk.navigate_up(app.config.reduced_motion);
        } else if copy_path {
            if let Some(ref snap) = app.disk.active_snapshot {
                let target_id = app.disk.selected_node.unwrap_or(app.disk.current_root_node);
                let p = snap.node_path(target_id);
                ctx.copy_text(p);
                app.push_toast(
                    true,
                    tr(
                        lang,
                        "Путь скопирован в буфер обмена.",
                        "Path copied to clipboard.",
                    )
                    .to_string(),
                );
            }
        } else if ctrl_c || ctrl_x {
            if let Some(ref snap) = app.disk.active_snapshot {
                if let Some(sel) = app.disk.selected_node {
                    let p = PathBuf::from(snap.node_path(sel));
                    let op = if ctrl_x {
                        ClipboardFileOp::Cut
                    } else {
                        ClipboardFileOp::Copy
                    };
                    match set_clipboard_files(&[p], op) {
                        Ok(()) => app.push_toast(
                            true,
                            if op == ClipboardFileOp::Cut {
                                tr(lang, "Вырезано в буфер обмена.", "Cut to clipboard.")
                            } else {
                                tr(lang, "Скопировано в буфер обмена.", "Copied to clipboard.")
                            }
                            .to_string(),
                        ),
                        Err(e) => app.push_toast(false, e),
                    }
                }
            }
        } else if ctrl_v {
            if let Some(ref snap) = app.disk.active_snapshot {
                let base_id = app.disk.selected_node.unwrap_or(app.disk.current_root_node);
                let p = PathBuf::from(snap.node_path(base_id));
                let dest = if snap.nodes.get(base_id as usize).is_some_and(|n| n.is_dir()) {
                    p
                } else {
                    p.parent().map(PathBuf::from).unwrap_or(p)
                };
                app.disk.start_paste_into_dir(dest, &ctx);
            }
        } else if shift_del {
            if let Some(sel) = app.disk.selected_node {
                if let Some((ok, msg)) = app.disk.request_delete_node(sel, true, lang, &ctx) {
                    app.push_toast(ok, msg);
                }
            }
        } else if del_key {
            if let Some(sel) = app.disk.selected_node {
                if let Some((ok, msg)) = app.disk.request_delete_node(sel, false, lang, &ctx) {
                    app.push_toast(ok, msg);
                }
            }
        }
    }

    // 1. Header Row
    let mut trigger_refresh = false;
    let mut trigger_stop = false;
    let mut trigger_toggle_target = false;
    let mut gear_rect = Rect::NOTHING;

    // 1. Responsive Page Header (title + subtitle + pill buttons wrap cleanly below 780pt)
    let hdr_avail_w = ui.available_width();
    let stack_hdr = hdr_avail_w < 780.0;
    let sub_text = if app.disk.is_scanning {
        let recs = app.disk.scan_progress_records.load(Ordering::Relaxed);
        let ms = app
            .disk
            .scan_started_at
            .map(|t| t.elapsed().as_millis() as u64)
            .unwrap_or(0);
        match lang {
            Language::Ru => format!(
                "Сканирование... обработано: {} • {}",
                format_count(recs),
                format_elapsed(ms, lang)
            ),
            Language::En => format!(
                "Scanning... processed: {} • {}",
                format_count(recs),
                format_elapsed(ms, lang)
            ),
        }
    } else if let Some(ref snap) = app.disk.active_snapshot {
        let sz = format_size_unit(snap.root_size(app.disk.size_mode), size_unit, lang);
        let mut base = match lang {
            Language::Ru => format!(
                "{} • {} • {} файлов • {} • {}",
                snap.target_label,
                snap.scan_engine.label(lang),
                format_count(snap.scanned_files),
                sz,
                format_elapsed(snap.elapsed_ms, lang)
            ),
            Language::En => format!(
                "{} • {} • {} files • {} • {}",
                snap.target_label,
                snap.scan_engine.label(lang),
                format_count(snap.scanned_files),
                sz,
                format_elapsed(snap.elapsed_ms, lang)
            ),
        };
        match &app.disk.watch_status {
            FsWatchStatus::Active {
                engine: FsWatchEngine::UsnJournal,
                ..
            } => base.push_str(" • ● USN"),
            FsWatchStatus::Active {
                engine: FsWatchEngine::DirectoryChanges,
                ..
            } => base.push_str(" • ● Live"),
            FsWatchStatus::Lost { .. } => base.push_str(tr(
                lang,
                " • ⚠ Журнал сброшен — обновите скан",
                " • ⚠ Watch lost — rescan",
            )),
            FsWatchStatus::Unavailable { .. } | FsWatchStatus::Inactive => {}
        }
        base
    } else {
        tr(
            lang,
            "Выберите диск или перетащите папку прямо в окно программы.",
            "Pick a drive or drag and drop a folder into the window.",
        )
        .to_string()
    };
    let sub_color = if matches!(app.disk.watch_status, FsWatchStatus::Lost { .. }) {
        palette.warning
    } else {
        palette.text_muted
    };
    let mut sub_tip_lines = Vec::new();
    if !app.disk.is_scanning {
        if let Some(ref p) = app.disk.last_scan_profile {
            let media = p.media_type.short_label();
            let media_s = if media.is_empty() { "?" } else { media };
            let ram_mb = p.estimated_ram_bytes as f64 / (1024.0 * 1024.0);
            let read_mb = p.bytes_read as f64 / (1024.0 * 1024.0);
            sub_tip_lines.push(match lang {
                Language::Ru => format!(
                    "Носитель: {media_s} • потоков: {} • чанк: {} КБ • $BITMAP: {}\nЗаписей: {} • прочитано: {:.1} МБ • RAM: {:.1} МБ\nЧтение/парс: {} мс • дерево: {} мс • итог: {} мс (всего: {} мс)",
                    p.threads_used,
                    p.chunk_bytes / 1024,
                    if p.bitmap_used { "да" } else { "нет" },
                    format_count(p.records_total),
                    read_mb,
                    ram_mb,
                    p.read_and_parse_ms,
                    p.assemble_tree_ms,
                    p.finalize_ms,
                    p.total_ms,
                ),
                Language::En => format!(
                    "Media: {media_s} • threads: {} • chunk: {} KB • $BITMAP: {}\nRecords: {} • read: {:.1} MB • RAM: {:.1} MB\nRead/parse: {} ms • tree: {} ms • finalize: {} ms (total: {} ms)",
                    p.threads_used,
                    p.chunk_bytes / 1024,
                    if p.bitmap_used { "yes" } else { "no" },
                    format_count(p.records_total),
                    read_mb,
                    ram_mb,
                    p.read_and_parse_ms,
                    p.assemble_tree_ms,
                    p.finalize_ms,
                    p.total_ms,
                ),
            });
        }
        match &app.disk.watch_status {
            FsWatchStatus::Active {
                engine: FsWatchEngine::UsnJournal,
                label,
            } => sub_tip_lines.push(
                tr(
                    lang,
                    "Отслеживание изменений активно: NTFS USN Journal",
                    "Live tracking active: NTFS USN Journal",
                )
                .to_string()
                    + &format!(" ({label})"),
            ),
            FsWatchStatus::Active {
                engine: FsWatchEngine::DirectoryChanges,
                label,
            } => sub_tip_lines.push(
                tr(
                    lang,
                    "Отслеживание изменений активно: ReadDirectoryChangesW",
                    "Live tracking active: ReadDirectoryChangesW",
                )
                .to_string()
                    + &format!(" ({label})"),
            ),
            FsWatchStatus::Lost {
                reason_ru,
                reason_en,
            }
            | FsWatchStatus::Unavailable {
                reason_ru,
                reason_en,
            } => sub_tip_lines.push(match lang {
                Language::Ru => reason_ru.clone(),
                Language::En => reason_en.clone(),
            }),
            FsWatchStatus::Inactive => {}
        }
    }
    let full_sub_tip = if sub_tip_lines.is_empty() {
        sub_text.clone()
    } else {
        format!("{sub_text}\n{}", sub_tip_lines.join("\n"))
    };

    let mut toggle_settings_req = false;
    let mut open_dups_req = false;
    let mut open_snaps_req = false;
    let mut draw_hdr_pills = |ui: &mut egui::Ui, rtl: bool, next_hovered: &mut Option<HoverInfo>| {
        let mut draw_refresh = |ui: &mut egui::Ui| -> bool {
            let (btn_lbl, is_stop) = if app.disk.is_scanning {
                (tr(lang, "Стоп", "Stop"), true)
            } else {
                (tr(lang, "Обновить", "Rescan"), false)
            };
            let btn_w = if is_stop { 82.0 } else { 104.0 };
            let (rr, rresp) =
                ui.allocate_exact_size(egui::vec2(btn_w, 34.0), egui::Sense::click());
            let rresp = rresp.on_hover_cursor(egui::CursorIcon::PointingHand);
            let hov_t = ctx.animate_bool_with_time(
                ui.make_persistent_id("da_refresh_hov"),
                rresp.hovered(),
                0.10,
            );
            ui.painter().rect_filled(
                rr,
                CornerRadius::same(8),
                if is_stop {
                    Color32::from_rgba_unmultiplied(
                        palette.danger.r(),
                        palette.danger.g(),
                        palette.danger.b(),
                        36,
                    )
                } else {
                    lerp_color(palette.bg_elevated, palette.bg_row_hover, hov_t)
                },
            );
            ui.painter().rect_stroke(
                rr,
                CornerRadius::same(8),
                Stroke::new(
                    1.0_f32,
                    if is_stop {
                        palette.danger
                    } else {
                        lerp_color(palette.border, palette.accent_hover, hov_t * 0.65)
                    },
                ),
                StrokeKind::Inside,
            );
            if !is_stop {
                icons::paint_refresh_icon(
                    ui.painter(),
                    egui::pos2(rr.left() + 17.0, rr.center().y),
                    13.5,
                    lerp_color(palette.text_secondary, palette.text_primary, hov_t),
                );
                ui.painter().text(
                    egui::pos2(rr.left() + 33.0, rr.center().y),
                    egui::Align2::LEFT_CENTER,
                    btn_lbl,
                    font_semibold(12.2),
                    palette.text_primary,
                );
            } else {
                ui.painter().text(
                    rr.center(),
                    egui::Align2::CENTER_CENTER,
                    btn_lbl,
                    font_semibold(12.2),
                    palette.danger,
                );
            }
            if rresp.clicked() {
                if is_stop {
                    trigger_stop = true;
                } else {
                    trigger_refresh = true;
                }
            }
            false
        };
        let mut draw_gear = |ui: &mut egui::Ui, next_hovered: &mut Option<HoverInfo>| {
            let (gr, gresp) = ui.allocate_exact_size(egui::vec2(34.0, 34.0), egui::Sense::click());
            let gresp = gresp.on_hover_cursor(egui::CursorIcon::PointingHand);
            gear_rect = gr;
            let g_open = app.disk.disk_settings_menu_open;
            let g_hov = ctx.animate_bool_with_time(
                ui.make_persistent_id("da_gear_hov"),
                gresp.hovered() || g_open,
                0.10,
            );
            ui.painter().rect_filled(
                gr,
                CornerRadius::same(8),
                if g_open {
                    Color32::from_rgba_unmultiplied(
                        palette.accent.r(),
                        palette.accent.g(),
                        palette.accent.b(),
                        if palette.is_dark { 46 } else { 28 },
                    )
                } else {
                    lerp_color(palette.bg_elevated, palette.bg_row_hover, g_hov)
                },
            );
            ui.painter().rect_stroke(
                gr,
                CornerRadius::same(8),
                Stroke::new(
                    1.0_f32,
                    if g_open {
                        palette.accent
                    } else {
                        lerp_color(palette.border, palette.accent_hover, g_hov * 0.65)
                    },
                ),
                StrokeKind::Inside,
            );
            icons::paint_gear_icon(
                ui.painter(),
                gr.center(),
                15.0,
                if g_open {
                    palette.accent_hover
                } else {
                    palette.text_secondary
                },
            );
            if gresp.hovered() {
                *next_hovered = Some(HoverInfo {
                    title: tr(lang, "Настройки анализатора", "Analyzer settings").to_string(),
                    description: tr(
                        lang,
                        "Единицы измерения (Б / КБ / МБ / ГБ / ТБ), авто-скан, показ типов файлов (F8), карты (F9), свободного места, подписей (Ctrl+Alt+F) и цветовых схем.",
                        "Size units (B / KB / MB / GB / TB), auto-scan, show file types (F8), treemap (F9), free space, labels (Ctrl+Alt+F), and color schemes.",
                    )
                    .to_string(),
                    warning: None,
                    risk: RiskLevel::Safe,
                    deletion_safety: None,
                    cyber_verdict: None,
                    detail: None,
                });
            }
            if gresp.clicked() {
                toggle_settings_req = true;
            }
        };
        let mut draw_dups = |ui: &mut egui::Ui, next_hovered: &mut Option<HoverInfo>| {
            let dup_count = app.disk.dup_report.as_ref().map(|r| r.groups.len()).unwrap_or(0);
            let dup_label = if dup_count > 0 {
                format!("{} ({dup_count})", tr(lang, "Дубликаты", "Duplicates"))
            } else {
                tr(lang, "Дубликаты", "Duplicates").to_string()
            };
            let dup_btn = styled_btn(
                ui,
                &dup_label,
                104.0,
                34.0,
                palette.bg_elevated,
                if dup_count > 0 { palette.accent } else { palette.border },
                if dup_count > 0 { palette.accent_hover } else { palette.text_secondary },
                12.2,
                true,
            );
            if dup_btn.hovered() {
                *next_hovered = Some(HoverInfo {
                    title: tr(lang, "Поиск дубликатов (BLAKE3)", "Duplicate Finder (BLAKE3)").to_string(),
                    description: tr(
                        lang,
                        "7-ступенчатый точный поиск: размер → 4 КБ с начала, середины и конца → выборка каждые 100 МБ → полный BLAKE3 → проверка даты и безопасности.",
                        "7-stage exact search: size → 4 KB head/mid/tail → 100 MB sampling → full BLAKE3 → live metadata & safety check.",
                    )
                    .to_string(),
                    warning: None,
                    risk: RiskLevel::Safe,
                    deletion_safety: None,
                    cyber_verdict: None,
                    detail: None,
                });
            }
            if dup_btn.clicked() {
                open_dups_req = true;
            }
        };
        let mut draw_snaps = |ui: &mut egui::Ui, next_hovered: &mut Option<HoverInfo>| {
            let has_base = app.disk.baseline_snapshot.is_some();
            let diff_label = if has_base {
                format!("● {}", tr(lang, "Снимки / Diff", "Snapshots / Diff"))
            } else {
                tr(lang, "Снимки / Diff", "Snapshots / Diff").to_string()
            };
            let diff_btn = styled_btn(
                ui,
                &diff_label,
                118.0,
                34.0,
                palette.bg_elevated,
                if has_base { palette.accent } else { palette.border },
                if has_base { palette.accent_hover } else { palette.text_secondary },
                12.2,
                true,
            );
            if diff_btn.hovered() {
                *next_hovered = Some(HoverInfo {
                    title: tr(lang, "Снимки .zst и сравнение (Diff)", ".zst Snapshots & Diff").to_string(),
                    description: tr(
                        lang,
                        "Зафиксируйте текущее состояние как «До» (в памяти или в файл .zst), затем после чистки/установки посмотрите, что выросло или удалилось.",
                        "Capture the current scan as 'Before' (in RAM or as a .zst file) and compare later to see what grew, shrank, or was deleted.",
                    )
                    .to_string(),
                    warning: None,
                    risk: RiskLevel::Safe,
                    deletion_safety: None,
                    cyber_verdict: None,
                    detail: None,
                });
            }
            if diff_btn.clicked() {
                open_snaps_req = true;
            }
        };
        let mut draw_drv = |ui: &mut egui::Ui, next_hovered: &mut Option<HoverInfo>| {
            let drv_lbl = app
                .disk
                .selected_target
                .as_ref()
                .map(|t| t.display_label(lang))
                .unwrap_or_else(|| tr(lang, "Диск", "Drive").to_string());
            let drv_btn = styled_btn(
                ui,
                &format!("{drv_lbl} ▾"),
                96.0,
                34.0,
                Color32::from_rgba_unmultiplied(
                    palette.accent.r(),
                    palette.accent.g(),
                    palette.accent.b(),
                    if palette.is_dark { 32 } else { 22 },
                ),
                palette.accent,
                palette.accent_hover,
                12.2,
                true,
            );
            if drv_btn.hovered() {
                *next_hovered = Some(HoverInfo {
                    title: tr(lang, "Цель анализа", "Scan target").to_string(),
                    description: tr(
                        lang,
                        "Выберите диск, несколько дисков/папок, дамп $MFT или CSV. Также можно перетащить папку прямо в окно.",
                        "Pick a drive, multiple drives/folders, $MFT dump, or CSV. You can also drag and drop a folder into the window.",
                    )
                    .to_string(),
                    warning: None,
                    risk: RiskLevel::Safe,
                    deletion_safety: None,
                    cyber_verdict: None,
                    detail: app.disk.selected_target.as_ref().map(|t| t.full_tooltip(lang)),
                });
            }
            if drv_btn.clicked() {
                trigger_toggle_target = true;
            }
        };

        if rtl {
            let _ = draw_refresh(ui);
            ui.add_space(6.0);
            draw_gear(ui, next_hovered);
            ui.add_space(6.0);
            draw_dups(ui, next_hovered);
            ui.add_space(6.0);
            draw_snaps(ui, next_hovered);
            ui.add_space(6.0);
            draw_drv(ui, next_hovered);
        } else {
            draw_drv(ui, next_hovered);
            draw_snaps(ui, next_hovered);
            draw_dups(ui, next_hovered);
            draw_gear(ui, next_hovered);
            let _ = draw_refresh(ui);
        }
    };

    if stack_hdr {
        ui.label(
            RichText::new(tr(lang, "Анализ диска", "Disk Analyzer"))
                .font(font_bold(24.0))
                .color(palette.text_primary),
        );
        ui.add_space(2.0);
        let sg = layout_single_line_ellipsis(
            ui.painter(),
            &sub_text,
            font_regular(12.2),
            sub_color,
            hdr_avail_w,
        );
        let (sr, sresp) = ui.allocate_exact_size(
            egui::vec2(hdr_avail_w, sg.size().y.max(16.0)),
            egui::Sense::hover(),
        );
        ui.painter().galley(sr.min, sg, sub_color);
        sresp.on_hover_text(&full_sub_tip);
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            ui.spacing_mut().item_spacing.y = 6.0;
            draw_hdr_pills(ui, false, next_hovered);
        });
    } else {
        ui.horizontal(|ui| {
            let sub_max = (hdr_avail_w - 498.0).max(140.0);
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(tr(lang, "Анализ диска", "Disk Analyzer"))
                        .font(font_bold(24.0))
                        .color(palette.text_primary),
                );
                ui.add_space(2.0);
                let sg = layout_single_line_ellipsis(
                    ui.painter(),
                    &sub_text,
                    font_regular(12.3),
                    sub_color,
                    sub_max,
                );
                let (sr, sresp) = ui.allocate_exact_size(
                    egui::vec2(sg.size().x.min(sub_max), sg.size().y.max(16.0)),
                    egui::Sense::hover(),
                );
                ui.painter().galley(sr.min, sg, sub_color);
                sresp.on_hover_text(&full_sub_tip);
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                draw_hdr_pills(ui, true, next_hovered);
            });
        });
    }
    if toggle_settings_req {
        app.disk.disk_settings_menu_open = !app.disk.disk_settings_menu_open;
        app.disk.target_menu_open = false;
    }
    if open_dups_req {
        app.disk.duplicates_modal_open = true;
        app.disk.disk_settings_menu_open = false;
    }
    if open_snaps_req {
        app.disk.snapshots_modal_open = true;
        app.disk.disk_settings_menu_open = false;
    }

    if app.disk.disk_settings_menu_open && gear_rect != Rect::NOTHING {
        render_disk_settings_popup(app, &ctx, gear_rect, palette);
    }

    if trigger_stop {
        app.disk.cancel_scan();
    }
    if trigger_refresh {
        if let Some(t) = app.disk.selected_target.clone() {
            app.disk
                .start_scan(t, lang, app.config.disk_settings.map_color_scheme, &ctx);
        } else {
            app.disk.target_menu_open = true;
        }
    }
    if trigger_toggle_target {
        app.disk.target_menu_open = !app.disk.target_menu_open;
        app.disk.disk_settings_menu_open = false;
        if app.disk.target_menu_open {
            app.disk.refresh_volumes(lang);
        }
    }

    ui.add_space(10.0);

    // 2. Search / Filter row
    ui.horizontal(|ui| {
        let has_clear = !app.disk.filter_query.is_empty() || app.disk.filter_ext.is_some();
        let edit_w = (ui.available_width() - if has_clear { 30.0 } else { 0.0 }).max(120.0);
        let s_resp = ui.add_sized(
            [edit_w, 32.0],
            egui::TextEdit::singleline(&mut app.disk.filter_query)
                .font(font_regular(12.5))
                .hint_text(tr(
                    lang,
                    "Поиск по имени файла или папки (Ctrl+F)... неподходящие блоки приглушаются на карте",
                    "Filter by file or folder name (Ctrl+F)... non-matching items dim on the map",
                ))
                .margin(Margin::symmetric(12, 7)),
        );
        if app.disk.focus_search_requested {
            s_resp.request_focus();
            app.disk.focus_search_requested = false;
        }
        if has_clear
            && ui
                .add_sized(
                    [26.0, 32.0],
                    egui::Button::new(
                        RichText::new("×")
                            .font(font_semibold(15.0))
                            .color(palette.text_muted),
                    )
                    .frame(false),
                )
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .clicked()
        {
            app.disk.filter_query.clear();
            app.disk.filter_ext = None;
        }
    });

    ui.add_space(10.0);

    // 3. Central Card (Top: Monotone Tree + File Types, Draggable Splitter, Bottom: Live Map)
    let stack_bottom = ui.available_width() < 740.0;
    let bottom_bar_h = if stack_bottom { 82.0 } else { 52.0 };
    let card_h = (ui.available_height() - bottom_bar_h - 10.0).max(150.0);

    let mut drill_req: Option<u32> = None;
    let mut select_req: Option<u32> = None;
    let mut focus_req: Option<u32> = None;
    let mut up_req = false;
    let mut toggle_expand_req: Option<u32> = None;
    let open_folder_req: Option<PathBuf> = None;
    let copy_path_req: Option<String> = None;
    let mut toggle_ext_req: Option<u16> = None;

    let snap_opt = app.disk.active_snapshot.clone();
    let size_mode = app.disk.size_mode;
    let map_mode = app.disk.map_mode;
    let cur_root = app.disk.current_root_node;
    let selected_id = app.disk.selected_node;
    let filter_q_lower = app.disk.filter_query.trim().to_lowercase();
    let filter_ext = app.disk.filter_ext;
    let show_file_types = app.config.disk_settings.show_file_types;
    let show_treemap = app.config.disk_settings.show_treemap;
    let show_free_space = app.config.disk_settings.show_free_space_on_map;
    let show_map_labels = app.config.disk_settings.show_map_labels;
    let color_scheme = app.config.disk_settings.map_color_scheme;

    egui::Frame::new()
        .fill(palette.bg_card)
        .stroke(Stroke::new(1.0_f32, palette.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            let inner_w = ui.available_width();
            let inner_h = (card_h - 20.0).max(220.0);

            let Some(ref snap) = snap_opt else {
                ui.allocate_ui_with_layout(
                    egui::vec2(inner_w, inner_h),
                    egui::Layout::centered_and_justified(egui::Direction::TopDown),
                    |ui| {
                        ui.vertical_centered(|ui| {
                            ui.add_space((inner_h * 0.28).max(16.0));
                            let (ir, _) = ui.allocate_exact_size(
                                egui::vec2(48.0, 48.0),
                                egui::Sense::hover(),
                            );
                            icons::paint_disk_icon(
                                ui.painter(),
                                ir.center(),
                                40.0,
                                palette.accent,
                            );
                            ui.add_space(12.0);
                            if app.disk.is_scanning {
                                let recs = app.disk.scan_progress_records.load(Ordering::Relaxed);
                                ui.label(
                                    RichText::new(match lang {
                                        Language::Ru => format!(
                                            "Читаем структуру диска... записей: {}",
                                            format_count(recs)
                                        ),
                                        Language::En => format!(
                                            "Reading drive layout... records: {}",
                                            format_count(recs)
                                        ),
                                    })
                                    .font(font_semibold(15.0))
                                    .color(palette.text_primary),
                                );
                            } else {
                                ui.label(
                                    RichText::new(tr(
                                        lang,
                                        "Нажмите «Анализ» слева или перетащите папку сюда",
                                        "Click Analyze on the left or drop a folder here",
                                    ))
                                    .font(font_semibold(15.0))
                                    .color(palette.text_primary),
                                );
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(tr(
                                        lang,
                                        "Для NTFS-дисков под правами администратора используется прямое параллельное чтение $MFT.",
                                        "Elevated NTFS scans use direct parallel $MFT parsing for maximum speed.",
                                    ))
                                    .font(font_regular(12.2))
                                    .color(palette.text_muted),
                                );
                                ui.add_space(16.0);
                                let mut quick_target: Option<ScanTarget> = None;
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    ui.spacing_mut().item_spacing.y = 6.0;
                                    for vol in
                                        app.disk.volumes.iter().filter(|v| v.is_ready).take(5)
                                    {
                                        let label = format!("[{}:] {}", vol.letter, vol.label);
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new(label)
                                                        .font(font_semibold(12.2))
                                                        .color(Color32::WHITE),
                                                )
                                                .fill(palette.accent)
                                                .corner_radius(CornerRadius::same(8))
                                                .min_size(egui::vec2(108.0, 34.0)),
                                            )
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .clicked()
                                        {
                                            quick_target = Some(ScanTarget::Volume {
                                                letter: vol.letter,
                                                label: vol.label.clone(),
                                                fs: vol.fs.clone(),
                                                total_bytes: vol.total_bytes,
                                                free_bytes: vol.free_bytes,
                                                is_removable: vol.is_removable,
                                            });
                                        }
                                    }
                                });
                                if let Some(target) = quick_target {
                                    app.disk.start_scan(target, lang, color_scheme, &ctx);
                                }
                            }
                        });
                    },
                );
                return;
            };

            let h_split_h = if show_treemap { 8.0_f32 } else { 0.0_f32 };
            let top_h = if show_treemap {
                ((inner_h - h_split_h) * app.disk.split_vertical_ratio)
                    .clamp(115.0, (inner_h - h_split_h - 105.0).max(115.0))
            } else {
                inner_h
            };
            let map_h = if show_treemap {
                (inner_h - h_split_h - top_h).max(96.0)
            } else {
                0.0
            };

            let (show_file_types, tree_w, ext_w) =
                compute_disk_split_widths(inner_w, show_file_types, app.disk.split_horizontal_ratio);
            let v_split_w = if show_file_types { 8.0_f32 } else { 0.0_f32 };

            // Top split row: Monotone Folder Tree | Vertical Splitter | Monotone File Types Table
            ui.allocate_ui_with_layout(
                egui::vec2(inner_w, top_h),
                egui::Layout::left_to_right(egui::Align::TOP),
                |ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;

                    // LEFT: Breadcrumbs + 9-col WizTree Folder Tree
                    ui.allocate_ui_with_layout(
                        egui::vec2(tree_w, top_h),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.set_clip_rect(ui.max_rect());
                            let bc_h = 26.0;
                            ui.allocate_ui_with_layout(
                                egui::vec2(tree_w, bc_h),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.set_clip_rect(ui.max_rect());
                                    egui::ScrollArea::horizontal()
                                        .id_salt("da_breadcrumbs_hscroll")
                                        .max_width(tree_w)
                                        .max_height(bc_h)
                                        .auto_shrink([false, true])
                                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let can_up = snap
                                    .nodes
                                    .get(cur_root as usize)
                                    .is_some_and(|n| n.parent != NO_NODE && n.parent != cur_root);
                                let up_btn = ui
                                    .add_enabled(
                                        can_up,
                                        egui::Button::new(
                                            RichText::new("↑").font(font_semibold(12.5)),
                                        )
                                        .min_size(egui::vec2(24.0, 22.0))
                                        .corner_radius(CornerRadius::same(5)),
                                    )
                                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                                if up_btn.clicked() {
                                    up_req = true;
                                }
                                let chain = snap.ancestors(cur_root);
                                let show_from = chain.len().saturating_sub(5);
                                for (i, &nid) in chain[show_from..].iter().enumerate() {
                                    if i > 0 {
                                        ui.label(
                                            RichText::new("›")
                                                .font(font_regular(11.5))
                                                .color(palette.text_muted),
                                        );
                                    }
                                    let is_last = show_from + i + 1 == chain.len();
                                    let lbl = snap.node_name(nid);
                                    let col = if is_last {
                                        palette.text_primary
                                    } else {
                                        palette.accent_hover
                                    };
                                    let font = if is_last {
                                        font_semibold(11.5)
                                    } else {
                                        font_regular(11.5)
                                    };
                                    let seg_g = layout_single_line_ellipsis(
                                        ui.painter(),
                                        lbl,
                                        font,
                                        col,
                                        140.0,
                                    );
                                    let (sr, btn) = ui.allocate_exact_size(
                                        egui::vec2(seg_g.size().x + 4.0, 20.0),
                                        if is_last {
                                            egui::Sense::hover()
                                        } else {
                                            egui::Sense::click()
                                        },
                                    );
                                    let btn = if is_last {
                                        btn
                                    } else {
                                        btn.on_hover_cursor(egui::CursorIcon::PointingHand)
                                    };
                                    ui.painter().galley(
                                        egui::pos2(sr.left() + 2.0, sr.center().y - seg_g.size().y * 0.5),
                                        seg_g,
                                        col,
                                    );
                                    btn.clone().on_hover_text(lbl);
                                    if btn.clicked() && !is_last {
                                        drill_req = Some(nid);
                                    }
                                }
                            });
                                });
                                },
                            );
                            ui.add_space(3.0);

                            let hdr_h = 24.0;
                            let body_h = (top_h - bc_h - hdr_h - 14.0).max(40.0);
                            let root_tot = snap.root_size(size_mode).max(1) as f64;
                            let row_h = 23.0_f32;

                            let mut rows = Vec::new();
                            flatten_visible_tree(
                                snap,
                                cur_root,
                                &app.disk.expanded_dirs,
                                &filter_q_lower,
                                filter_ext,
                                app.disk.tree_sort_col,
                                app.disk.tree_sort_asc,
                                size_mode,
                                &mut rows,
                            );

                            let tree_area_h = (top_h - bc_h - 4.0).max(56.0);
                            egui::ScrollArea::horizontal()
                                .id_salt("disk_tree_hscroll")
                                .auto_shrink([false, true])
                                .max_width(tree_w)
                                .max_height(tree_area_h)
                                .show(ui, |ui| {
                                    ui.spacing_mut().item_spacing.y = 0.0;
                                    draw_interactive_headers(
                                        ui,
                                        "da_tree",
                                        &mut app.disk.tree_col_order,
                                        &mut app.disk.tree_col_widths,
                                        |c| c.idx(),
                                        |c| c.header_label(lang),
                                        |c| c.is_right_aligned(),
                                        &mut app.disk.tree_sort_col,
                                        &mut app.disk.tree_sort_asc,
                                        |c| matches!(c, TreeSortCol::Name | TreeSortCol::Attrs),
                                        hdr_h,
                                        palette,
                                    );

                                    let total_tw: f32 = app
                                        .disk
                                        .tree_col_order
                                        .iter()
                                        .map(|&c| app.disk.tree_col_widths[c.idx()])
                                        .sum();
                                    let col_order_snap = app.disk.tree_col_order.clone();
                                    let col_w_snap = app.disk.tree_col_widths;

                                    let mut vscroll = egui::ScrollArea::vertical()
                                        .id_salt("disk_tree_vscroll")
                                        .max_height(body_h)
                                        .auto_shrink([false, false]);
                                    if app.disk.scroll_to_selected_row {
                                        if let Some(pos_idx) =
                                            rows.iter().position(|r| Some(r.node_id) == selected_id)
                                        {
                                            let target_y = ((pos_idx as f32 * row_h) - body_h * 0.25)
                                                .max(0.0);
                                            vscroll = vscroll.vertical_scroll_offset(target_y);
                                        }
                                        app.disk.scroll_to_selected_row = false;
                                    }
                                    vscroll.show_rows(ui, row_h, rows.len(), |ui, range| {
                                            ui.spacing_mut().item_spacing.y = 0.0;
                                            for vi in range {
                                                let row = &rows[vi];
                                                let Some(node) =
                                                    snap.nodes.get(row.node_id as usize)
                                                else {
                                                    continue;
                                                };
                                                let is_sel = selected_id == Some(row.node_id);
                                                let (rr, resp) = ui.allocate_exact_size(
                                                    egui::vec2(total_tw, row_h),
                                                    egui::Sense::click(),
                                                );
                                                let resp = resp.on_hover_cursor(
                                                    egui::CursorIcon::PointingHand,
                                                );
                                                // Clean monotone background: highlight ONLY selected / hovered rows!
                                                if is_sel {
                                                    ui.painter().rect_filled(
                                                        rr,
                                                        CornerRadius::same(3),
                                                        palette.bg_row_selected,
                                                    );
                                                } else if resp.hovered() {
                                                    ui.painter().rect_filled(
                                                        rr,
                                                        CornerRadius::same(3),
                                                        palette.bg_row_hover,
                                                    );
                                                }

                                                let sz = node.size(size_mode);
                                                let parent_tot = if node.parent != NO_NODE {
                                                    snap.node_size(node.parent, size_mode).max(1)
                                                        as f64
                                                } else {
                                                    root_tot
                                                };
                                                let pct_par =
                                                    (sz as f64 / parent_tot * 100.0).min(100.0);
                                                let path_s = snap.node_path(row.node_id);
                                                let safety = classify_path_safety(&path_s);
                                                let mut chev_clicked = false;

                                                let mut cx = rr.left();
                                                for &col in &col_order_snap {
                                                    let cw = col_w_snap[col.idx()];
                                                    let cell = Rect::from_min_size(
                                                        egui::pos2(cx, rr.top()),
                                                        egui::vec2(cw, row_h),
                                                    );
                                                    match col {
                                                        TreeSortCol::Name => {
                                                            let indent = cell.left()
                                                                + 4.0
                                                                + (row.depth as f32) * 12.0;
                                                            let chev_rect = Rect::from_center_size(
                                                                egui::pos2(
                                                                    indent + 6.0,
                                                                    cell.center().y,
                                                                ),
                                                                egui::vec2(14.0, row_h),
                                                            );
                                                            let mut nx = chev_rect.right() + 1.0;
                                                            if row.has_children {
                                                                let cr = ui
                                                                    .interact(
                                                                        chev_rect,
                                                                        ui.make_persistent_id((
                                                                            "dt_ch",
                                                                            row.node_id,
                                                                        )),
                                                                        egui::Sense::click(),
                                                                    )
                                                                    .on_hover_cursor(
                                                                        egui::CursorIcon::PointingHand,
                                                                    );
                                                                icons::paint_chevron(
                                                                    ui.painter(),
                                                                    chev_rect.center(),
                                                                    row.is_expanded,
                                                                    palette.text_muted,
                                                                );
                                                                chev_clicked = cr.clicked();
                                                            }
                                                            if row.is_dir {
                                                                icons::paint_folder_icon(
                                                                    ui.painter(),
                                                                    egui::pos2(
                                                                        nx + 6.0,
                                                                        cell.center().y,
                                                                    ),
                                                                    12.0,
                                                                    GOLDEN_FOLDER,
                                                                );
                                                            } else {
                                                                ui.painter().circle_filled(
                                                                    egui::pos2(
                                                                        nx + 6.0,
                                                                        cell.center().y,
                                                                    ),
                                                                    3.4_f32,
                                                                    rgb_to_c32(
                                                                        snap.node_color(row.node_id),
                                                                    ),
                                                                );
                                                            }
                                                            nx += 15.0;
                                                            if !matches!(safety, PathSafety::Safe)
                                                                && row.depth <= 2
                                                            {
                                                                let dot_c = match safety.risk_level()
                                                                {
                                                                    RiskLevel::Danger => {
                                                                        palette.danger
                                                                    }
                                                                    RiskLevel::Caution => {
                                                                        palette.warning
                                                                    }
                                                                    RiskLevel::Safe => {
                                                                        palette.success
                                                                    }
                                                                };
                                                                ui.painter().circle_filled(
                                                                    egui::pos2(
                                                                        nx + 2.0,
                                                                        cell.center().y,
                                                                    ),
                                                                    2.5_f32,
                                                                    dot_c,
                                                                );
                                                                nx += 8.0;
                                                            }
                                                            let node_state = snap
                                                                .nodes
                                                                .get(row.node_id as usize)
                                                                .map(|n| n.state())
                                                                .unwrap_or(
                                                                    crate::disk_analyzer::model::FileNodeState::Active,
                                                                );
                                                            let display_name = if let Some(badge) =
                                                                node_state.badge_label(lang)
                                                            {
                                                                format!(
                                                                    "{} {badge}",
                                                                    snap.node_name(row.node_id)
                                                                )
                                                            } else {
                                                                snap.node_name(row.node_id)
                                                                    .to_string()
                                                            };
                                                            let name_col = if !matches!(
                                                                node_state,
                                                                crate::disk_analyzer::model::FileNodeState::Active
                                                            ) {
                                                                palette.text_muted
                                                            } else if is_sel {
                                                                palette.text_primary
                                                            } else {
                                                                palette.text_secondary
                                                            };
                                                            let max_nw =
                                                                (cell.right() - nx - 6.0).max(16.0);
                                                            let ng = layout_single_line_ellipsis(
                                                                ui.painter(),
                                                                &display_name,
                                                                if row.is_dir {
                                                                    font_semibold(11.4)
                                                                } else {
                                                                    font_regular(11.3)
                                                                },
                                                                name_col,
                                                                max_nw,
                                                            );
                                                            let text_y =
                                                                cell.center().y - ng.size().y * 0.5;
                                                            let text_w = ng.size().x;
                                                            ui.painter().galley(
                                                                egui::pos2(nx, text_y),
                                                                ng,
                                                                name_col,
                                                            );
                                                            if matches!(
                                                                node_state,
                                                                crate::disk_analyzer::model::FileNodeState::MovedToRecycleBin
                                                                    | crate::disk_analyzer::model::FileNodeState::PermanentlyDeleted
                                                                    | crate::disk_analyzer::model::FileNodeState::RemovedFromSource
                                                            ) {
                                                                let strike_y = cell.center().y;
                                                                ui.painter().line_segment(
                                                                    [
                                                                        egui::pos2(nx, strike_y),
                                                                        egui::pos2(
                                                                            (nx + text_w)
                                                                                .min(cell.right() - 4.0),
                                                                            strike_y,
                                                                        ),
                                                                    ],
                                                                    Stroke::new(
                                                                        1.0_f32,
                                                                        palette.text_muted,
                                                                    ),
                                                                );
                                                            }
                                                        }
                                                        TreeSortCol::Percent => {
                                                            let bar_c = if row.is_dir {
                                                                palette.accent
                                                            } else {
                                                                rgb_to_c32(
                                                                    snap.node_color(row.node_id),
                                                                )
                                                            };
                                                            paint_percent_cell(
                                                                ui.painter(),
                                                                cell,
                                                                pct_par,
                                                                bar_c,
                                                                palette,
                                                            );
                                                        }
                                                        TreeSortCol::LogicalSize => {
                                                            ui.painter().text(
                                                                egui::pos2(
                                                                    cell.right() - 7.0,
                                                                    cell.center().y,
                                                                ),
                                                                egui::Align2::RIGHT_CENTER,
                                                                format_size_unit(
                                                                    node.logical_size,
                                                                    size_unit,
                                                                    lang,
                                                                ),
                                                                font_regular(10.8),
                                                                palette.text_primary,
                                                            );
                                                        }
                                                        TreeSortCol::PhysicalSize => {
                                                            ui.painter().text(
                                                                egui::pos2(
                                                                    cell.right() - 7.0,
                                                                    cell.center().y,
                                                                ),
                                                                egui::Align2::RIGHT_CENTER,
                                                                format_size_unit(
                                                                    node.physical_size,
                                                                    size_unit,
                                                                    lang,
                                                                ),
                                                                font_regular(10.8),
                                                                palette.text_secondary,
                                                            );
                                                        }
                                                        TreeSortCol::Items => {
                                                            let txt = if row.is_dir {
                                                                format_count(
                                                                    node.file_count
                                                                        .saturating_add(
                                                                            node.dir_count,
                                                                        )
                                                                        as u64,
                                                                )
                                                            } else {
                                                                "—".to_string()
                                                            };
                                                            ui.painter().text(
                                                                egui::pos2(
                                                                    cell.right() - 7.0,
                                                                    cell.center().y,
                                                                ),
                                                                egui::Align2::RIGHT_CENTER,
                                                                txt,
                                                                font_regular(10.6),
                                                                palette.text_muted,
                                                            );
                                                        }
                                                        TreeSortCol::Files => {
                                                            let txt = if row.is_dir {
                                                                format_count(node.file_count as u64)
                                                            } else {
                                                                "1".to_string()
                                                            };
                                                            ui.painter().text(
                                                                egui::pos2(
                                                                    cell.right() - 7.0,
                                                                    cell.center().y,
                                                                ),
                                                                egui::Align2::RIGHT_CENTER,
                                                                txt,
                                                                font_regular(10.6),
                                                                palette.text_muted,
                                                            );
                                                        }
                                                        TreeSortCol::Dirs => {
                                                            let txt = if row.is_dir {
                                                                format_count(node.dir_count as u64)
                                                            } else {
                                                                "0".to_string()
                                                            };
                                                            ui.painter().text(
                                                                egui::pos2(
                                                                    cell.right() - 7.0,
                                                                    cell.center().y,
                                                                ),
                                                                egui::Align2::RIGHT_CENTER,
                                                                txt,
                                                                font_regular(10.6),
                                                                palette.text_muted,
                                                            );
                                                        }
                                                        TreeSortCol::Modified => {
                                                            ui.painter().text(
                                                                egui::pos2(
                                                                    cell.left() + 7.0,
                                                                    cell.center().y,
                                                                ),
                                                                egui::Align2::LEFT_CENTER,
                                                                format_unix_datetime(
                                                                    node.modified_unix,
                                                                ),
                                                                font_regular(10.5),
                                                                palette.text_muted,
                                                            );
                                                        }
                                                        TreeSortCol::Attrs => {
                                                            ui.painter().text(
                                                                egui::pos2(
                                                                    cell.left() + 7.0,
                                                                    cell.center().y,
                                                                ),
                                                                egui::Align2::LEFT_CENTER,
                                                                node.attrs_string(),
                                                                font_semibold(10.4),
                                                                palette.text_muted,
                                                            );
                                                        }
                                                    }
                                                    cx += cw;
                                                }

                                                if resp.hovered() {
                                                    *next_hovered = Some(hover_info_for_node(
                                                        snap,
                                                        row.node_id,
                                                        cur_root,
                                                        size_mode,
                                                        size_unit,
                                                        lang,
                                                        app.disk.active_local_inspect.as_ref(),
                                                    ));
                                                }
                                                if chev_clicked {
                                                    toggle_expand_req = Some(row.node_id);
                                                } else if resp.double_clicked() && row.is_dir {
                                                    drill_req = Some(row.node_id);
                                                } else if resp.clicked() {
                                                    select_req = Some(row.node_id);
                                                }

                                                if resp.secondary_clicked() {
                                                    select_req = Some(row.node_id);
                                                    let pos = resp
                                                        .interact_pointer_pos()
                                                        .or_else(|| ctx.pointer_interact_pos())
                                                        .unwrap_or(resp.rect.center());
                                                    app.disk.target_menu_open = false;
                                                    app.disk.disk_settings_menu_open = false;
                                                    app.disk.loupe_menu_open = false;
                                                    app.disk.context_menu =
                                                        Some(DiskContextMenuState {
                                                            node_id: row.node_id,
                                                            pos: [pos.x, pos.y],
                                                            from_map: false,
                                                        });
                                                }
                                            }
                                        });
                                });
                        },
                    );

                    // Vertical Splitter + RIGHT: 6-col WizTree File Types Table
                    if show_file_types {
                        let (vs_rect, vs_resp) = ui.allocate_exact_size(
                            egui::vec2(v_split_w, top_h),
                            egui::Sense::drag(),
                        );
                        let vs_resp = vs_resp.on_hover_cursor(egui::CursorIcon::ResizeHorizontal);
                        let line_col = if vs_resp.hovered() || vs_resp.dragged() {
                            palette.accent
                        } else {
                            palette.border_subtle
                        };
                        ui.painter().line_segment(
                            [
                                egui::pos2(vs_rect.center().x, vs_rect.top() + 4.0),
                                egui::pos2(vs_rect.center().x, vs_rect.bottom() - 4.0),
                            ],
                            Stroke::new(
                                if vs_resp.hovered() || vs_resp.dragged() {
                                    2.0_f32
                                } else {
                                    1.0_f32
                                },
                                line_col,
                            ),
                        );
                        if vs_resp.dragged() {
                            let dx = vs_resp.drag_delta().x;
                            let usable = (inner_w - v_split_w).max(1.0);
                            app.disk.split_horizontal_ratio =
                                (app.disk.split_horizontal_ratio + dx / usable).clamp(0.32, 0.80);
                        }

                        ui.allocate_ui_with_layout(
                            egui::vec2(ext_w, top_h),
                            egui::Layout::top_down(egui::Align::LEFT),
                            |ui| {
                                ui.set_clip_rect(ui.max_rect());
                                let hdr_h = 24.0;
                                let body_h = (top_h - hdr_h - 14.0).max(40.0);
                                let tot_b = snap.root_size(size_mode).max(1) as f64;
                                let row_h = 23.0_f32;

                                let mut ext_order: Vec<u16> = snap.ext_order_phys.clone();
                                let ext_sort_col = app.disk.ext_sort_col;
                                let ext_sort_asc = app.disk.ext_sort_asc;
                                ext_order.sort_unstable_by(|&a, &b| {
                                    let sa = &snap.ext_stats[a as usize];
                                    let sb = &snap.ext_stats[b as usize];
                                    let ord = match ext_sort_col {
                                        ExtSortCol::Ext => sa.ext.cmp(&sb.ext),
                                        ExtSortCol::FileType => {
                                            ext_description(&sa.ext, sa.category, lang).cmp(
                                                &ext_description(&sb.ext, sb.category, lang),
                                            )
                                        }
                                        ExtSortCol::Percent => match size_mode {
                                            SizeMode::Physical => {
                                                sa.physical_bytes.cmp(&sb.physical_bytes)
                                            }
                                            SizeMode::Logical => {
                                                sa.logical_bytes.cmp(&sb.logical_bytes)
                                            }
                                        },
                                        ExtSortCol::LogicalSize => {
                                            sa.logical_bytes.cmp(&sb.logical_bytes)
                                        }
                                        ExtSortCol::PhysicalSize => {
                                            sa.physical_bytes.cmp(&sb.physical_bytes)
                                        }
                                        ExtSortCol::Files => sa.file_count.cmp(&sb.file_count),
                                    };
                                    if ext_sort_asc {
                                        ord
                                    } else {
                                        ord.reverse()
                                    }
                                });

                                egui::ScrollArea::horizontal()
                                    .id_salt("disk_ext_hscroll")
                                    .auto_shrink([false, false])
                                    .max_width(ext_w)
                                    .show(ui, |ui| {
                                        ui.spacing_mut().item_spacing.y = 0.0;
                                        draw_interactive_headers(
                                            ui,
                                            "da_ext",
                                            &mut app.disk.ext_col_order,
                                            &mut app.disk.ext_col_widths,
                                            |c| c.idx(),
                                            |c| c.header_label(lang),
                                            |c| c.is_right_aligned(),
                                            &mut app.disk.ext_sort_col,
                                            &mut app.disk.ext_sort_asc,
                                            |c| {
                                                matches!(
                                                    c,
                                                    ExtSortCol::Ext | ExtSortCol::FileType
                                                )
                                            },
                                            hdr_h,
                                            palette,
                                        );

                                        let total_ew: f32 = app
                                            .disk
                                            .ext_col_order
                                            .iter()
                                            .map(|&c| app.disk.ext_col_widths[c.idx()])
                                            .sum();
                                        let e_order_snap = app.disk.ext_col_order.clone();
                                        let e_w_snap = app.disk.ext_col_widths;

                                        egui::ScrollArea::vertical()
                                            .id_salt("disk_ext_vscroll")
                                            .max_height(body_h)
                                            .auto_shrink([false, false])
                                            .show_rows(ui, row_h, ext_order.len(), |ui, range| {
                                                ui.spacing_mut().item_spacing.y = 0.0;
                                                for vi in range {
                                                    let eid = ext_order[vi];
                                                    let Some(st) = snap.ext_stats.get(eid as usize)
                                                    else {
                                                        continue;
                                                    };
                                                    let is_active = filter_ext == Some(eid);
                                                    let (rr, resp) = ui.allocate_exact_size(
                                                        egui::vec2(total_ew, row_h),
                                                        egui::Sense::click(),
                                                    );
                                                    let resp = resp.on_hover_cursor(
                                                        egui::CursorIcon::PointingHand,
                                                    );
                                                    if is_active {
                                                        ui.painter().rect_filled(
                                                            rr,
                                                            CornerRadius::same(3),
                                                            palette.bg_row_selected,
                                                        );
                                                    } else if resp.hovered() {
                                                        ui.painter().rect_filled(
                                                            rr,
                                                            CornerRadius::same(3),
                                                            palette.bg_row_hover,
                                                        );
                                                    }
                                                    let sw = rgb_to_c32(st.color);
                                                    let sz_active = match size_mode {
                                                        SizeMode::Physical => st.physical_bytes,
                                                        SizeMode::Logical => st.logical_bytes,
                                                    };
                                                    let pct =
                                                        (sz_active as f64 / tot_b * 100.0).min(100.0);
                                                    let ext_lbl = if st.ext.is_empty() {
                                                        tr(lang, "(без расш.)", "(no ext.)")
                                                            .to_string()
                                                    } else {
                                                        format!(".{}", st.ext)
                                                    };
                                                    let desc_lbl =
                                                        ext_description(&st.ext, st.category, lang);

                                                    let mut cx = rr.left();
                                                    for &col in &e_order_snap {
                                                        let cw = e_w_snap[col.idx()];
                                                        let cell = Rect::from_min_size(
                                                            egui::pos2(cx, rr.top()),
                                                            egui::vec2(cw, row_h),
                                                        );
                                                        match col {
                                                            ExtSortCol::Ext => {
                                                                ui.painter().rect_filled(
                                                                    Rect::from_center_size(
                                                                        egui::pos2(
                                                                            cell.left() + 10.0,
                                                                            cell.center().y,
                                                                        ),
                                                                        egui::vec2(10.0, 10.0),
                                                                    ),
                                                                    CornerRadius::same(2),
                                                                    sw,
                                                                );
                                                                let g = layout_single_line_ellipsis(
                                                                    ui.painter(),
                                                                    &ext_lbl,
                                                                    if is_active {
                                                                        font_semibold(11.1)
                                                                    } else {
                                                                        font_regular(11.0)
                                                                    },
                                                                    if is_active {
                                                                        palette.accent_hover
                                                                    } else {
                                                                        palette.text_primary
                                                                    },
                                                                    (cw - 24.0).max(16.0),
                                                                );
                                                                ui.painter().galley(
                                                                    egui::pos2(
                                                                        cell.left() + 20.0,
                                                                        cell.center().y
                                                                            - g.size().y * 0.5,
                                                                    ),
                                                                    g,
                                                                    palette.text_primary,
                                                                );
                                                            }
                                                            ExtSortCol::FileType => {
                                                                let g = layout_single_line_ellipsis(
                                                                    ui.painter(),
                                                                    &desc_lbl,
                                                                    font_regular(10.8),
                                                                    palette.text_muted,
                                                                    (cw - 12.0).max(16.0),
                                                                );
                                                                ui.painter().galley(
                                                                    egui::pos2(
                                                                        cell.left() + 6.0,
                                                                        cell.center().y
                                                                            - g.size().y * 0.5,
                                                                    ),
                                                                    g,
                                                                    palette.text_muted,
                                                                );
                                                            }
                                                            ExtSortCol::Percent => {
                                                                paint_percent_cell(
                                                                    ui.painter(),
                                                                    cell,
                                                                    pct,
                                                                    sw,
                                                                    palette,
                                                                );
                                                            }
                                                            ExtSortCol::LogicalSize => {
                                                                ui.painter().text(
                                                                    egui::pos2(
                                                                        cell.right() - 7.0,
                                                                        cell.center().y,
                                                                    ),
                                                                    egui::Align2::RIGHT_CENTER,
                                                                    format_size_unit(
                                                                        st.logical_bytes,
                                                                        size_unit,
                                                                        lang,
                                                                    ),
                                                                    font_regular(10.7),
                                                                    palette.text_primary,
                                                                );
                                                            }
                                                            ExtSortCol::PhysicalSize => {
                                                                ui.painter().text(
                                                                    egui::pos2(
                                                                        cell.right() - 7.0,
                                                                        cell.center().y,
                                                                    ),
                                                                    egui::Align2::RIGHT_CENTER,
                                                                    format_size_unit(
                                                                        st.physical_bytes,
                                                                        size_unit,
                                                                        lang,
                                                                    ),
                                                                    font_regular(10.7),
                                                                    palette.text_secondary,
                                                                );
                                                            }
                                                            ExtSortCol::Files => {
                                                                ui.painter().text(
                                                                    egui::pos2(
                                                                        cell.right() - 7.0,
                                                                        cell.center().y,
                                                                    ),
                                                                    egui::Align2::RIGHT_CENTER,
                                                                    format_count(st.file_count),
                                                                    font_regular(10.6),
                                                                    palette.text_muted,
                                                                );
                                                            }
                                                        }
                                                        cx += cw;
                                                    }

                                                    if resp.hovered() {
                                                        *next_hovered = Some(HoverInfo {
                                                            title: format!("{ext_lbl} — {desc_lbl}"),
                                                            description: match lang {
                                                                Language::Ru => format!(
                                                                    "На диске: {} • Логический: {}\nФайлов: {} • Доля: {pct:.1}%\nНажмите, чтобы подсветить этот тип на карте.",
                                                                    format_size_unit(st.physical_bytes, size_unit, lang),
                                                                    format_size_unit(st.logical_bytes, size_unit, lang),
                                                                    format_count(st.file_count)
                                                                ),
                                                                Language::En => format!(
                                                                    "On disk: {} • Logical: {}\nFiles: {} • Share: {pct:.1}%\nClick to highlight this type on the map.",
                                                                    format_size_unit(st.physical_bytes, size_unit, lang),
                                                                    format_size_unit(st.logical_bytes, size_unit, lang),
                                                                    format_count(st.file_count)
                                                                ),
                                                            },
                                                            warning: None,
                                                            risk: RiskLevel::Safe,
                                                            deletion_safety: None,
                                                            cyber_verdict: None,
                                                            detail: None,
                                                        });
                                                    }
                                                    if resp.clicked() {
                                                        toggle_ext_req = Some(eid);
                                                    }
                                                }
                                            });
                                    });
                            },
                        );
                    }
                },
            );

            if !show_treemap {
                return;
            }

            // Horizontal Draggable Splitter
            let (hs_rect, hs_resp) = ui.allocate_exact_size(
                egui::vec2(inner_w, h_split_h),
                egui::Sense::drag(),
            );
            let hs_resp = hs_resp.on_hover_cursor(egui::CursorIcon::ResizeVertical);
            let hline_col = if hs_resp.hovered() || hs_resp.dragged() {
                palette.accent
            } else {
                palette.border_subtle
            };
            ui.painter().line_segment(
                [
                    egui::pos2(hs_rect.left() + 4.0, hs_rect.center().y),
                    egui::pos2(hs_rect.right() - 4.0, hs_rect.center().y),
                ],
                Stroke::new(
                    if hs_resp.hovered() || hs_resp.dragged() {
                        2.0_f32
                    } else {
                        1.0_f32
                    },
                    hline_col,
                ),
            );
            if hs_resp.dragged() {
                let dy = hs_resp.drag_delta().y;
                let usable = (inner_h - h_split_h).max(1.0);
                app.disk.split_vertical_ratio =
                    (app.disk.split_vertical_ratio + dy / usable).clamp(0.24, 0.72);
            }

            // BOTTOM: Visual Map rendered strictly on background thread!
            let (map_rect, map_resp) = ui.allocate_exact_size(
                egui::vec2(inner_w, map_h),
                egui::Sense::click(),
            );
            let ppp = ctx.pixels_per_point().clamp(0.85, 3.0);
            let px_w = (map_rect.width() * ppp).round().clamp(64.0, 3840.0) as u32;
            let px_h = (map_rect.height() * ppp).round().clamp(64.0, 2400.0) as u32;
            let key = MapRenderKey {
                snap_ptr: Arc::as_ptr(snap) as usize,
                root_node: cur_root,
                width: px_w,
                height: px_h,
                dpi_bits: ppp.to_bits(),
                mode: map_mode,
                size_mode,
                is_dark: palette.is_dark,
                filter_query: app.disk.filter_query.trim().to_string(),
                filter_ext,
                show_labels: show_map_labels,
                show_free_space,
                size_unit,
                lang,
                color_scheme,
            };
            let bg_rgb = [
                palette.bg_canvas.r(),
                palette.bg_canvas.g(),
                palette.bg_canvas.b(),
            ];
            app.disk.request_map_render(key, bg_rgb, &ctx);

            ui.painter()
                .rect_filled(map_rect, CornerRadius::same(8), palette.bg_canvas);

            // Compute Sunburst reveal cubic ease-out animation (320ms, zero idle CPU after finish!)
            let mut sb_scale = 1.0_f32;
            let mut sb_alpha = 255u8;
            if map_mode == MapMode::Sunburst {
                if let Some(t0) = app.disk.sunburst_anim_start {
                    let el = t0.elapsed().as_secs_f32();
                    if el >= 0.34 {
                        app.disk.sunburst_anim_start = None;
                    } else {
                        let p = (el / 0.32).clamp(0.0, 1.0);
                        let ease = 1.0 - (1.0 - p).powi(3);
                        sb_scale = 0.86 + 0.14 * ease;
                        sb_alpha = (ease * 255.0).round().clamp(0.0, 255.0) as u8;
                    }
                }
            }

            if let Some(ref tex) = app.disk.map_texture {
                let draw_rect = if (sb_scale - 1.0).abs() > 0.001 {
                    let sz = map_rect.size() * sb_scale;
                    Rect::from_center_size(map_rect.center(), sz)
                } else {
                    map_rect
                };
                ui.painter().image(
                    tex.id(),
                    draw_rect,
                    Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                    Color32::from_rgba_unmultiplied(255, 255, 255, sb_alpha),
                );
            }

            // Overlay non-overlapping dark-pill labels + animated Sunburst hover wedge + hit-testing
            if let Some(ref out) = app.disk.last_render_output {
                let sx = map_rect.width() / out.width.max(1) as f32;
                let sy = map_rect.height() / out.height.max(1) as f32;

                // Hit-test pointer hover first so Sunburst center readout stays live
                let mut hovered_free = false;
                let any_overlay_open = app.disk.context_menu.is_some()
                    || app.disk.target_menu_open
                    || app.disk.disk_settings_menu_open
                    || app.disk.loupe_menu_open
                    || app.show_settings;
                let effective_hover_pos = map_resp.hover_pos().or_else(|| {
                    if any_overlay_open {
                        None
                    } else {
                        ctx.pointer_hover_pos().filter(|p| map_rect.contains(*p))
                    }
                });
                if let Some(pos) = effective_hover_pos {
                    let px = (pos.x - map_rect.left()) / sx;
                    let py = (pos.y - map_rect.top()) / sy;
                    if out.hit_free_space(px, py) {
                        hovered_free = true;
                        app.disk.hovered_node = None;
                        *next_hovered = Some(HoverInfo {
                            title: tr(lang, "Свободное место", "Free space").to_string(),
                            description: format_size_unit(snap.volume_free_bytes, size_unit, lang),
                            warning: None,
                            risk: RiskLevel::Safe,
                            deletion_safety: None,
                            cyber_verdict: None,
                            detail: None,
                        });
                    } else if let Some(hit_id) = out.hit_test(px, py) {
                        app.disk.hovered_node = Some(hit_id);
                        *next_hovered = Some(hover_info_for_node(
                            snap,
                            hit_id,
                            cur_root,
                            size_mode,
                            size_unit,
                            lang,
                            app.disk.active_local_inspect.as_ref(),
                        ));
                        if map_resp.double_clicked() {
                            drill_req = Some(hit_id);
                        } else if map_resp.clicked() {
                            focus_req = Some(hit_id);
                        }
                    } else {
                        app.disk.hovered_node = None;
                    }
                } else {
                    app.disk.hovered_node = None;
                }

                if map_mode != MapMode::Sunburst {
                    // WizTree-style labels: dedicated folder header strips first, then shadowed leaf labels
                    if show_map_labels {
                        let style = map_theme_style(color_scheme, palette.is_dark);
                        let hdr_txt_col = rgb_to_c32(style.header_text_rgb);
                        let mut placed_labels: Vec<Rect> = Vec::with_capacity(96);

                        // Pass 1: Dedicated folder header strips (never overlap children by construction!)
                        for hr in &out.hit_rects {
                            if hr.dimmed || !hr.is_dir_header {
                                continue;
                            }
                            let Some(ref lbl) = hr.label else {
                                continue;
                            };
                            let r = Rect::from_min_max(
                                egui::pos2(
                                    map_rect.left() + hr.rect[0] * sx,
                                    map_rect.top() + hr.rect[1] * sy,
                                ),
                                egui::pos2(
                                    map_rect.left() + hr.rect[2] * sx,
                                    map_rect.top() + hr.rect[3] * sy,
                                ),
                            );
                            if r.width() < 26.0 || r.height() < 10.0 {
                                continue;
                            }
                            let g = layout_single_line_ellipsis(
                                ui.painter(),
                                lbl,
                                font_semibold(9.6),
                                hdr_txt_col,
                                (r.width() - 8.0).max(16.0),
                            );
                            ui.painter().galley(
                                egui::pos2(r.left() + 4.0, r.center().y - g.size().y * 0.5),
                                g,
                                hdr_txt_col,
                            );
                            placed_labels.push(r);
                        }

                        // Pass 2: Leaf file / tile top-left labels with crisp 1px dark drop shadow
                        for hr in &out.hit_rects {
                            if hr.dimmed || hr.is_dir_header {
                                continue;
                            }
                            let Some(ref lbl) = hr.label else {
                                continue;
                            };
                            let r = Rect::from_min_max(
                                egui::pos2(
                                    map_rect.left() + hr.rect[0] * sx,
                                    map_rect.top() + hr.rect[1] * sy,
                                ),
                                egui::pos2(
                                    map_rect.left() + hr.rect[2] * sx,
                                    map_rect.top() + hr.rect[3] * sy,
                                ),
                            );
                            if r.width() < 56.0 || r.height() < 20.0 {
                                continue;
                            }
                            let text_fg = Color32::from_rgba_unmultiplied(255, 255, 255, 240);
                            let shadow_fg = Color32::from_rgba_unmultiplied(0, 0, 0, 195);
                            let g_fg = layout_single_line_ellipsis(
                                ui.painter(),
                                lbl,
                                font_regular(10.0),
                                text_fg,
                                (r.width() - 10.0).max(20.0),
                            );
                            let lbox = Rect::from_min_size(
                                egui::pos2(r.left() + 4.0, r.top() + 3.0),
                                egui::vec2(g_fg.size().x + 2.0, g_fg.size().y + 1.0),
                            );
                            if !map_rect.contains_rect(lbox)
                                || placed_labels.iter().any(|p| p.intersects(lbox.expand(1.5)))
                            {
                                continue;
                            }
                            let g_sh = layout_single_line_ellipsis(
                                ui.painter(),
                                lbl,
                                font_regular(10.0),
                                shadow_fg,
                                (r.width() - 10.0).max(20.0),
                            );
                            ui.painter().galley(
                                egui::pos2(lbox.left() + 1.0, lbox.top() + 1.0),
                                g_sh,
                                shadow_fg,
                            );
                            ui.painter().galley(lbox.min, g_fg, text_fg);
                            placed_labels.push(lbox);
                        }
                    }

                    let outline_rad = if map_mode == MapMode::Classic {
                        CornerRadius::ZERO
                    } else {
                        CornerRadius::same(3)
                    };
                    let draw_hi = |painter: &egui::Painter, r: Rect, stroke_w: f32, col: Color32| {
                        if r.width() < 6.0 || r.height() < 6.0 {
                            let er = r.expand(1.5).intersect(map_rect);
                            painter.rect_stroke(
                                er,
                                outline_rad,
                                Stroke::new(1.5_f32, Color32::from_rgba_unmultiplied(0, 0, 0, 215)),
                                StrokeKind::Outside,
                            );
                            painter.rect_stroke(
                                er,
                                outline_rad,
                                Stroke::new(1.8_f32, col),
                                StrokeKind::Middle,
                            );
                        } else {
                            painter.rect_stroke(
                                r,
                                outline_rad,
                                Stroke::new(stroke_w, col),
                                StrokeKind::Inside,
                            );
                        }
                    };
                    if let Some(sel) = selected_id {
                        if let Some(rr) = out.rect_for_node(sel) {
                            let r = Rect::from_min_max(
                                egui::pos2(
                                    map_rect.left() + rr[0] * sx,
                                    map_rect.top() + rr[1] * sy,
                                ),
                                egui::pos2(
                                    map_rect.left() + rr[2] * sx,
                                    map_rect.top() + rr[3] * sy,
                                ),
                            );
                            draw_hi(ui.painter(), r, 2.0_f32, Color32::WHITE);
                        }
                    }
                    if !hovered_free {
                        if let Some(hid) = app.disk.hovered_node {
                            if let Some(rr) = out.rect_for_node(hid) {
                                let r = Rect::from_min_max(
                                    egui::pos2(
                                        map_rect.left() + rr[0] * sx,
                                        map_rect.top() + rr[1] * sy,
                                    ),
                                    egui::pos2(
                                        map_rect.left() + rr[2] * sx,
                                        map_rect.top() + rr[3] * sy,
                                    ),
                                );
                                draw_hi(ui.painter(), r, 1.8_f32, palette.accent_hover);
                            }
                        }
                    }
                } else {
                    // Sunburst animated hover wedge highlight + live center readout
                    let center = egui::pos2(
                        map_rect.left() + out.sunburst_center[0] * sx,
                        map_rect.top() + out.sunburst_center[1] * sy,
                    );
                    if let Some(hid) = app.disk.hovered_node {
                        if let Some(arc) = out.arc_for_node(hid) {
                            paint_sunburst_hover_wedge(ui.painter(), center, arc, sx, sy, 5.5);
                        }
                    }

                    let focus_id = app.disk.hovered_node.unwrap_or(cur_root);
                    let root_lbl = snap.node_name(focus_id);
                    let sz_val = snap.node_size(focus_id, size_mode);
                    let sz_lbl = format_size_unit(sz_val, size_unit, lang);
                    let root_tot = snap.root_size(size_mode).max(1) as f64;
                    let pct = (sz_val as f64 / root_tot * 100.0).min(100.0);
                    let max_hub = (out.sunburst_inner_r * sx * 1.72).max(46.0);
                    let g1 = layout_single_line_ellipsis(
                        ui.painter(),
                        root_lbl,
                        font_semibold(11.5),
                        palette.text_primary,
                        max_hub,
                    );
                    let g2 = layout_single_line_ellipsis(
                        ui.painter(),
                        &sz_lbl,
                        font_regular(10.8),
                        palette.accent_hover,
                        max_hub,
                    );
                    let g3 = if focus_id != cur_root {
                        Some(layout_single_line_ellipsis(
                            ui.painter(),
                            &format!("{pct:.1}%"),
                            font_regular(10.0),
                            palette.text_muted,
                            max_hub,
                        ))
                    } else {
                        None
                    };
                    let y_shift = if g3.is_some() { 8.0 } else { 1.0 };
                    ui.painter().galley(
                        egui::pos2(center.x - g1.size().x * 0.5, center.y - g1.size().y - y_shift + 4.0),
                        g1,
                        palette.text_primary,
                    );
                    ui.painter().galley(
                        egui::pos2(center.x - g2.size().x * 0.5, center.y - y_shift + 6.0),
                        g2,
                        palette.accent_hover,
                    );
                    if let Some(g3) = g3 {
                        ui.painter().galley(
                            egui::pos2(center.x - g3.size().x * 0.5, center.y + g2_h_pad()),
                            g3,
                            palette.text_muted,
                        );
                    }
                }

                if map_resp.secondary_clicked() {
                    let pos = map_resp
                        .interact_pointer_pos()
                        .or_else(|| ctx.pointer_interact_pos())
                        .unwrap_or(map_rect.center());
                    let px = (pos.x - map_rect.left()) / sx;
                    let py = (pos.y - map_rect.top()) / sy;
                    let hit_id = out
                        .hit_test(px, py)
                        .or(app.disk.hovered_node)
                        .or(selected_id)
                        .unwrap_or(cur_root);
                    focus_req = Some(hit_id);
                    app.disk.target_menu_open = false;
                    app.disk.disk_settings_menu_open = false;
                    app.disk.loupe_menu_open = false;
                    app.disk.context_menu = Some(DiskContextMenuState {
                        node_id: hit_id,
                        pos: [pos.x, pos.y],
                        from_map: true,
                    });
                }
            }

            if app.disk.is_rendering_map {
                ui.painter().text(
                    egui::pos2(map_rect.right() - 10.0, map_rect.bottom() - 8.0),
                    egui::Align2::RIGHT_BOTTOM,
                    tr(lang, "Отрисовка...", "Rendering..."),
                    font_regular(10.5),
                    palette.text_muted,
                );
            }
        });

    // Apply collected tree/map actions outside borrow
    if let Some(id) = toggle_expand_req {
        if !app.disk.expanded_dirs.remove(&id) {
            app.disk.expanded_dirs.insert(id);
        }
    }
    if let Some(id) = select_req {
        app.disk.select_and_reveal(id);
    }
    if let Some(id) = focus_req {
        app.disk.focus_node_in_tree(id);
    }
    if let Some(id) = drill_req {
        app.disk.drill_down(id, app.config.reduced_motion);
    }
    if up_req {
        app.disk.navigate_up(app.config.reduced_motion);
    }
    if let Some(eid) = toggle_ext_req {
        app.disk.filter_ext = if app.disk.filter_ext == Some(eid) {
            None
        } else {
            Some(eid)
        };
    }
    if let Some(dir) = open_folder_req {
        if let Err(err) = open_folder_in_explorer(&dir) {
            app.push_toast(false, err);
        }
    }
    if let Some(path) = copy_path_req {
        ctx.copy_text(path);
        app.push_toast(
            true,
            tr(
                lang,
                "Путь скопирован в буфер обмена.",
                "Path copied to clipboard.",
            )
            .to_string(),
        );
    }

    // 4. Bottom Control Bar (wraps cleanly onto 2 rows below 740pt)
    ui.add_space(10.0);
    egui::Frame::new()
        .fill(palette.bg_card)
        .stroke(Stroke::new(1.0_f32, palette.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(12, 7))
        .show(ui, |ui| {
            let status_data = app.disk.active_snapshot.as_ref().map(|snap| {
                let mut parts = vec![match lang {
                    Language::Ru => format!(
                        "Файлов: {} • Папок: {}",
                        format_count(snap.scanned_files),
                        format_count(snap.scanned_dirs)
                    ),
                    Language::En => format!(
                        "Files: {} • Folders: {}",
                        format_count(snap.scanned_files),
                        format_count(snap.scanned_dirs)
                    ),
                }];
                if snap.cloud_placeholders > 0 {
                    parts.push(match lang {
                        Language::Ru => format!("Облачных: {}", snap.cloud_placeholders),
                        Language::En => format!("Cloud stubs: {}", snap.cloud_placeholders),
                    });
                }
                if snap.hardlink_dups > 0 {
                    parts.push(match lang {
                        Language::Ru => format!("Хардлинков: {}", snap.hardlink_dups),
                        Language::En => format!("Hardlinks: {}", snap.hardlink_dups),
                    });
                }
                if app.disk.session_recycled_bytes > 0 {
                    let rs = format_bytes_lang(app.disk.session_recycled_bytes, lang);
                    parts.push(match lang {
                        Language::Ru => format!("В Корзине: {rs}"),
                        Language::En => format!("Recycled: {rs}"),
                    });
                }
                if app.disk.session_permanently_freed_bytes > 0 {
                    let fs = format_bytes_lang(app.disk.session_permanently_freed_bytes, lang);
                    parts.push(match lang {
                        Language::Ru => format!("Освобождено: {fs}"),
                        Language::En => format!("Freed: {fs}"),
                    });
                }
                if let Some(ref p) = app.disk.last_scan_profile {
                    let media = p.media_type.short_label();
                    if !media.is_empty() {
                        parts.push(format!("{media} ({}t)", p.threads_used));
                    }
                }
                match &app.disk.watch_status {
                    FsWatchStatus::Active {
                        engine: FsWatchEngine::UsnJournal,
                        ..
                    } => parts.push("● USN".to_string()),
                    FsWatchStatus::Active {
                        engine: FsWatchEngine::DirectoryChanges,
                        ..
                    } => parts.push("● Live".to_string()),
                    FsWatchStatus::Lost { .. } => {
                        parts.push(tr(lang, "⚠ Сброс USN", "⚠ Watch lost").to_string())
                    }
                    FsWatchStatus::Unavailable { .. } | FsWatchStatus::Inactive => {}
                }
                let txt = parts.join(" • ");
                let col = if matches!(app.disk.watch_status, FsWatchStatus::Lost { .. }) {
                    palette.warning
                } else {
                    palette.text_muted
                };
                let tip = app.disk.last_scan_profile.as_ref().map(|p| {
                    let ram_mb = p.estimated_ram_bytes as f64 / (1024.0 * 1024.0);
                    match lang {
                        Language::Ru => format!(
                            "{txt}\nПрофиль: {} потоков, чанк {} КБ, $BITMAP: {}\nЧтение/парс: {} мс • дерево: {} мс • итог: {} мс • RAM: {:.1} МБ",
                            p.threads_used,
                            p.chunk_bytes / 1024,
                            if p.bitmap_used { "да" } else { "нет" },
                            p.read_and_parse_ms,
                            p.assemble_tree_ms,
                            p.finalize_ms,
                            ram_mb
                        ),
                        Language::En => format!(
                            "{txt}\nProfile: {} threads, chunk {} KB, $BITMAP: {}\nRead/parse: {} ms • tree: {} ms • finalize: {} ms • RAM: {:.1} MB",
                            p.threads_used,
                            p.chunk_bytes / 1024,
                            if p.bitmap_used { "yes" } else { "no" },
                            p.read_and_parse_ms,
                            p.assemble_tree_ms,
                            p.finalize_ms,
                            ram_mb
                        ),
                    }
                });
                (txt, col, tip)
            });

            let mut draw_toggles = |ui: &mut egui::Ui| {
                for mode in MapMode::ALL {
                    let active = app.disk.map_mode == mode;
                    let btn = styled_pill_toggle(ui, mode.label(), active, 74.0, 28.0, palette);
                    if btn.clicked() && app.disk.map_mode != mode {
                        app.disk.map_mode = mode;
                        app.disk.last_render_key = None;
                        if mode == MapMode::Sunburst {
                            app.disk.trigger_sunburst_anim(app.config.reduced_motion);
                        }
                    }
                }
                ui.add_space(4.0);
                ui.label(RichText::new("|").color(palette.border));
                ui.add_space(4.0);
                for sm in [SizeMode::Physical, SizeMode::Logical] {
                    let active = app.disk.size_mode == sm;
                    let btn = styled_pill_toggle(ui, sm.label(lang), active, 86.0, 28.0, palette);
                    if btn.clicked() && app.disk.size_mode != sm {
                        app.disk.size_mode = sm;
                        app.disk.recompute_diff();
                        app.disk.last_render_key = None;
                    }
                }
            };

            if stack_bottom {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 5.0;
                    ui.spacing_mut().item_spacing.y = 5.0;
                    draw_toggles(ui);
                });
                if let Some((txt, col, tip)) = status_data {
                    ui.add_space(4.0);
                    let w = ui.available_width();
                    let g = layout_single_line_ellipsis(
                        ui.painter(),
                        &txt,
                        font_regular(11.2),
                        col,
                        w,
                    );
                    let (sr, sresp) = ui.allocate_exact_size(
                        egui::vec2(w, g.size().y.max(15.0)),
                        egui::Sense::hover(),
                    );
                    ui.painter().galley(sr.min, g, col);
                    sresp.on_hover_text(tip.unwrap_or(txt));
                }
            } else {
                ui.horizontal(|ui| {
                    draw_toggles(ui);
                    if let Some((txt, col, tip)) = status_data {
                        let rem = ui.available_width().max(40.0) - 10.0;
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let g = layout_single_line_ellipsis(
                                ui.painter(),
                                &txt,
                                font_regular(11.3),
                                col,
                                rem.max(40.0),
                            );
                            let (sr, sresp) = ui.allocate_exact_size(
                                egui::vec2(g.size().x.min(rem.max(40.0)), g.size().y.max(16.0)),
                                egui::Sense::hover(),
                            );
                            ui.painter().galley(
                                egui::pos2(sr.left(), sr.center().y - g.size().y * 0.5),
                                g,
                                col,
                            );
                            sresp.on_hover_text(tip.unwrap_or(txt));
                        });
                    }
                });
            }
        });
}

fn g2_h_pad() -> f32 {
    12.5
}

/// Computes responsive tree / file-types split widths inside the Disk Analyzer central card.
/// Below `540pt` inner width the secondary right-hand File Types table auto-hides so the tree stays usable.
pub fn compute_disk_split_widths(
    inner_w: f32,
    user_show_file_types: bool,
    split_ratio: f32,
) -> (bool, f32, f32) {
    let w = inner_w.max(160.0);
    if !user_show_file_types || w < 540.0 {
        return (false, w, 0.0);
    }
    let v_split_w = 8.0_f32;
    let avail = (w - v_split_w).max(320.0);
    let min_tree = 220.0_f32;
    let min_ext = 150.0_f32;
    let tree_w = (avail * split_ratio.clamp(0.25, 0.85))
        .clamp(min_tree, (avail - min_ext).max(min_tree));
    let ext_w = (avail - tree_w).max(min_ext).min(avail - min_tree);
    (true, tree_w, ext_w.max(120.0))
}

/// Renders all Disk Analyzer native modals & rich context menu.
pub fn render_modals(app: &mut TrixApp, ctx: &egui::Context, palette: ThemePalette) {
    render_multi_select_modal(app, ctx, palette);
    render_snapshots_modal(app, ctx, palette);
    render_duplicates_modal(app, ctx, palette);
    render_delete_confirm_modal(app, ctx, palette);
    render_smart_uninstall_modal(app, ctx, palette);
    render_kb_import_modal(app, ctx, palette);
    render_context_menu(app, ctx, palette);
}

fn render_kb_import_modal(app: &mut TrixApp, ctx: &egui::Context, palette: ThemePalette) {
    if !app.disk.kb_import_modal_open {
        return;
    }
    let lang = app.config.language;
    let screen = ctx.screen_rect();
    let (win_w, win_h) = fit_modal_size(screen, 520.0, 290.0, 300.0, 220.0);
    let content_w = (win_w - 32.0).max(240.0);
    let mut close = false;
    let mut do_import = false;
    let mut do_browse = false;

    egui::Window::new(tr(
        lang,
        "Импорт проверенного пакета базы знаний",
        "Import Verified Knowledge Base Bundle",
    ))
    .id(egui::Id::new("kb_import_modal_win"))
    .collapsible(false)
    .resizable(false)
    .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
    .fixed_size(egui::vec2(win_w, win_h))
    .frame(
        egui::Frame::new()
            .fill(palette.bg_card)
            .stroke(Stroke::new(1.0_f32, palette.border))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(16)),
    )
    .show(ctx, |ui| {
        ui.set_width(content_w);
        ui.label(
            RichText::new(tr(
                lang,
                "Пакет (.zst) проверяется по SHA-256 и версии схемы ДО распаковки и сохраняется внутри .exe (поток NTFS ADS), без создания файлов рядом с программой.",
                "The (.zst) bundle is verified by SHA-256 and schema version BEFORE decompression and stored inside the .exe (NTFS ADS) with no external files.",
            ))
            .font(font_regular(11.3))
            .color(palette.text_secondary),
        );
        ui.add_space(10.0);
        ui.label(
            RichText::new(tr(lang, "Путь к файлу пакета:", "Bundle file path:"))
                .font(font_semibold(11.5))
                .color(palette.text_primary),
        );
        ui.horizontal(|ui| {
            let input_w = (content_w - 98.0).max(120.0);
            ui.add_sized(
                [input_w, 28.0],
                egui::TextEdit::singleline(&mut app.disk.kb_import_path)
                    .hint_text(r"C:\path\to\kb_bundle.trixkb.zst"),
            );
            if styled_btn(
                ui,
                tr(lang, "Обзор...", "Browse..."),
                88.0,
                28.0,
                palette.bg_elevated,
                palette.border,
                palette.text_primary,
                11.4,
                true,
            )
            .clicked()
            {
                do_browse = true;
            }
        });
        ui.add_space(8.0);
        ui.label(
            RichText::new(tr(lang, "Ожидаемый SHA-256 (64 hex-символа):", "Expected SHA-256 (64 hex chars):"))
                .font(font_semibold(11.5))
                .color(palette.text_primary),
        );
        ui.add_sized(
            [content_w, 28.0],
            egui::TextEdit::singleline(&mut app.disk.kb_import_sha256)
                .hint_text("0123456789abcdef..."),
        );
        if let Some(ref err) = app.disk.kb_import_error {
            ui.add_space(6.0);
            ui.label(
                RichText::new(err)
                    .font(font_regular(11.0))
                    .color(palette.danger),
            );
        }
        ui.add_space(14.0);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let can_import = !app.disk.kb_import_path.trim().is_empty()
                && app.disk.kb_import_sha256.trim().len() == 64;
            if styled_btn(
                ui,
                tr(lang, "Проверить и применить", "Verify & install"),
                156.0,
                30.0,
                if can_import {
                    palette.accent
                } else {
                    palette.bg_elevated
                },
                if can_import {
                    palette.accent
                } else {
                    palette.border
                },
                if can_import {
                    Color32::WHITE
                } else {
                    palette.text_muted
                },
                11.5,
                can_import,
            )
            .clicked()
                && can_import
            {
                do_import = true;
            }
            ui.add_space(8.0);
            if styled_btn(
                ui,
                tr(lang, "Отмена", "Cancel"),
                90.0,
                30.0,
                palette.bg_elevated,
                palette.border,
                palette.text_primary,
                11.5,
                true,
            )
            .clicked()
            {
                close = true;
            }
        });
    });

    if do_browse {
        app.disk.open_kb_import_dialog(lang);
    }
    if do_import {
        let path_s = app.disk.kb_import_path.trim().to_string();
        let sha_s = app.disk.kb_import_sha256.trim().to_string();
        match std::fs::read(&path_s) {
            Ok(bytes) => match install_verified_kb_overlay(&bytes, &sha_s) {
                Ok((st, persist)) => {
                    app.disk.local_inspect_cache.clear();
                    app.disk.active_local_inspect = None;
                    app.disk.kb_import_modal_open = false;
                    app.disk.kb_import_error = None;
                    let note = if persist == crate::storage::PersistStatus::MemoryOnlyNonNtfs {
                        tr(
                            lang,
                            " (том не NTFS — только в памяти до закрытия)",
                            " (non-NTFS volume — RAM-only until exit)",
                        )
                    } else {
                        ""
                    };
                    app.push_toast(
                        true,
                        match lang {
                            Language::Ru => format!(
                                "Пакет базы знаний v{} установлен ({} хэш., {} имён){note}.",
                                st.data_version, st.hash_count, st.file_count
                            ),
                            Language::En => format!(
                                "KB overlay v{} installed ({} hashes, {} names){note}.",
                                st.data_version, st.hash_count, st.file_count
                            ),
                        },
                    );
                }
                Err(e) => app.disk.kb_import_error = Some(e),
            },
            Err(e) => {
                app.disk.kb_import_error = Some(format!(
                    "{}: {e}",
                    tr(lang, "Не удалось прочитать файл", "Failed to read file")
                ));
            }
        }
    }
    if close {
        app.disk.kb_import_modal_open = false;
        app.disk.kb_import_error = None;
    }
}

fn render_multi_select_modal(app: &mut TrixApp, ctx: &egui::Context, palette: ThemePalette) {
    if !app.disk.multi_select_modal_open {
        return;
    }
    let lang = app.config.language;
    let size_unit = app.config.disk_settings.size_unit;
    let screen = ctx.screen_rect();
    let (win_w, win_h) = fit_modal_size(screen, 560.0, 440.0, 300.0, 240.0);
    let content_w = (win_w - 32.0).max(240.0);

    let mut is_open = true;
    let mut close_clicked = false;
    let mut start_multi = false;
    let mut add_folder = false;
    let mut remove_folder: Option<usize> = None;

    egui::Window::new(tr(
        lang,
        "Выбор нескольких дисков и папок",
        "Select multiple drives & folders",
    ))
    .id(egui::Id::new("da_multi_select_modal"))
    .open(&mut is_open)
    .collapsible(false)
    .resizable(false)
    .fixed_size([win_w, win_h])
    .constrain_to(screen.shrink(16.0))
    .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
    .frame(
        egui::Frame::new()
            .fill(palette.bg_card)
            .stroke(Stroke::new(1.0_f32, palette.border))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(16)),
    )
    .show(ctx, |ui| {
        ui.set_width(content_w);
        ui.set_max_width(content_w);
        ui.label(
            RichText::new(tr(
                lang,
                "Отметьте нужные диски и при желании добавьте отдельные папки:",
                "Check the drives to scan and optionally add extra folders:",
            ))
            .font(font_regular(12.0))
            .color(palette.text_secondary),
        );
        ui.add_space(10.0);

        let list_h = (win_h - 168.0).clamp(110.0, 260.0);
        egui::Frame::new()
            .fill(palette.bg_canvas)
            .stroke(Stroke::new(1.0_f32, palette.border_subtle))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(8))
            .show(ui, |ui| {
                let inner_w = (content_w - 18.0).max(200.0);
                ui.set_width(inner_w);
                egui::ScrollArea::vertical()
                    .id_salt("da_multi_list_scroll")
                    .max_height(list_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        for vol in app.disk.volumes.iter().filter(|v| v.is_ready) {
                            let checked = app.disk.multi_checked_drives.contains(&vol.letter);
                            let used = vol.total_bytes.saturating_sub(vol.free_bytes);
                            let label = match lang {
                                Language::Ru => format!(
                                    "[{}:] {} ({}) — занято {} / {}",
                                    vol.letter,
                                    vol.label,
                                    vol.fs,
                                    format_size_unit(used, size_unit, lang),
                                    format_size_unit(vol.total_bytes, size_unit, lang),
                                ),
                                Language::En => format!(
                                    "[{}:] {} ({}) — used {} / {}",
                                    vol.letter,
                                    vol.label,
                                    vol.fs,
                                    format_size_unit(used, size_unit, lang),
                                    format_size_unit(vol.total_bytes, size_unit, lang),
                                ),
                            };
                            let (rr, resp) = ui.allocate_exact_size(
                                egui::vec2(ui.available_width(), 28.0),
                                egui::Sense::click(),
                            );
                            let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                            let hov_t = ctx.animate_bool_with_time(
                                ui.make_persistent_id(("da_mv_hov", vol.letter)),
                                resp.hovered(),
                                0.10,
                            );
                            if resp.hovered() {
                                ui.painter().rect_filled(
                                    rr,
                                    CornerRadius::same(6),
                                    palette.bg_row_hover,
                                );
                            }
                            icons::paint_checkbox(
                                ui.painter(),
                                egui::pos2(rr.left() + 14.0, rr.center().y),
                                checked,
                                true,
                                hov_t,
                                palette,
                            );
                            let g = layout_single_line_ellipsis(
                                ui.painter(),
                                &label,
                                font_regular(12.0),
                                palette.text_primary,
                                (rr.width() - 38.0).max(80.0),
                            );
                            ui.painter().galley(
                                egui::pos2(rr.left() + 30.0, rr.center().y - g.size().y * 0.5),
                                g,
                                palette.text_primary,
                            );
                            if resp.clicked() {
                                if checked {
                                    app.disk.multi_checked_drives.remove(&vol.letter);
                                } else {
                                    app.disk.multi_checked_drives.insert(vol.letter);
                                }
                            }
                        }

                        if !app.disk.multi_extra_folders.is_empty() {
                            ui.add_space(4.0);
                            ui.separator();
                            ui.add_space(4.0);
                            for (i, folder) in app.disk.multi_extra_folders.iter().enumerate() {
                                let (rr, resp) = ui.allocate_exact_size(
                                    egui::vec2(ui.available_width(), 26.0),
                                    egui::Sense::hover(),
                                );
                                if resp.hovered() {
                                    ui.painter().rect_filled(
                                        rr,
                                        CornerRadius::same(6),
                                        palette.bg_row_hover,
                                    );
                                }
                                let p_str = folder.to_string_lossy().into_owned();
                                let g = layout_single_line_ellipsis(
                                    ui.painter(),
                                    &p_str,
                                    font_regular(11.5),
                                    palette.text_primary,
                                    (rr.width() - 36.0).max(60.0),
                                );
                                ui.painter().galley(
                                    egui::pos2(rr.left() + 8.0, rr.center().y - g.size().y * 0.5),
                                    g,
                                    palette.text_primary,
                                );
                                let x_rect = Rect::from_center_size(
                                    egui::pos2(rr.right() - 14.0, rr.center().y),
                                    egui::vec2(20.0, 20.0),
                                );
                                let xr = ui
                                    .interact(
                                        x_rect,
                                        ui.make_persistent_id(("da_mf_del", i)),
                                        egui::Sense::click(),
                                    )
                                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                                ui.painter().text(
                                    x_rect.center(),
                                    egui::Align2::CENTER_CENTER,
                                    "×",
                                    font_semibold(14.0),
                                    if xr.hovered() {
                                        palette.danger
                                    } else {
                                        palette.text_muted
                                    },
                                );
                                if xr.clicked() {
                                    remove_folder = Some(i);
                                }
                            }
                        }
                    });
            });

        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            if styled_btn(
                ui,
                tr(lang, "+ Добавить папку...", "+ Add folder..."),
                132.0,
                28.0,
                palette.bg_elevated,
                palette.border,
                palette.text_primary,
                11.8,
                true,
            )
            .clicked()
            {
                add_folder = true;
            }
            if styled_btn(
                ui,
                tr(lang, "Выбрать все", "Select all"),
                96.0,
                28.0,
                palette.bg_elevated,
                palette.border_subtle,
                palette.text_secondary,
                11.8,
                true,
            )
            .clicked()
            {
                for v in app.disk.volumes.iter().filter(|v| v.is_ready) {
                    app.disk.multi_checked_drives.insert(v.letter);
                }
            }
            if styled_btn(
                ui,
                tr(lang, "Снять все", "Clear"),
                86.0,
                28.0,
                palette.bg_elevated,
                palette.border_subtle,
                palette.text_secondary,
                11.8,
                true,
            )
            .clicked()
            {
                app.disk.multi_checked_drives.clear();
                app.disk.multi_extra_folders.clear();
            }
        });

        ui.add_space(12.0);
        let total_chosen =
            app.disk.multi_checked_drives.len() + app.disk.multi_extra_folders.len();
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            if styled_btn(
                ui,
                tr(lang, "Отмена", "Cancel"),
                92.0,
                30.0,
                palette.bg_elevated,
                palette.border,
                palette.text_secondary,
                12.2,
                true,
            )
            .clicked()
            {
                close_clicked = true;
            }
            if styled_btn(
                ui,
                &match lang {
                    Language::Ru => format!("Сканировать ({total_chosen})"),
                    Language::En => format!("Scan ({total_chosen})"),
                },
                148.0,
                30.0,
                if total_chosen > 0 {
                    palette.accent
                } else {
                    palette.bg_elevated
                },
                if total_chosen > 0 {
                    palette.accent
                } else {
                    palette.border
                },
                Color32::WHITE,
                12.2,
                total_chosen > 0,
            )
            .clicked()
            {
                start_multi = true;
            }
        });
    });

    if let Some(i) = remove_folder {
        if i < app.disk.multi_extra_folders.len() {
            app.disk.multi_extra_folders.remove(i);
        }
    }
    if add_folder {
        app.disk.request_add_multi_folder(lang, ctx);
    }
    if start_multi {
        let volumes: Vec<_> = app
            .disk
            .volumes
            .iter()
            .filter(|v| v.is_ready && app.disk.multi_checked_drives.contains(&v.letter))
            .cloned()
            .collect();
        let folders = app.disk.multi_extra_folders.clone();
        app.disk.multi_select_modal_open = false;
        let target = if volumes.len() == 1 && folders.is_empty() {
            let v = &volumes[0];
            ScanTarget::Volume {
                letter: v.letter,
                label: v.label.clone(),
                fs: v.fs.clone(),
                total_bytes: v.total_bytes,
                free_bytes: v.free_bytes,
                is_removable: v.is_removable,
            }
        } else if volumes.is_empty() && folders.len() == 1 {
            ScanTarget::Folder(folders[0].clone())
        } else {
            ScanTarget::MultiTargets { volumes, folders }
        };
        app.disk
            .start_scan(target, lang, app.config.disk_settings.map_color_scheme, ctx);
    } else if close_clicked || !is_open {
        app.disk.multi_select_modal_open = false;
    }
}

fn render_snapshots_modal(app: &mut TrixApp, ctx: &egui::Context, palette: ThemePalette) {
    if !app.disk.snapshots_modal_open {
        return;
    }
    let lang = app.config.language;
    let size_unit = app.config.disk_settings.size_unit;
    let screen = ctx.screen_rect();
    let (win_w, win_h) = fit_modal_size(screen, 900.0, 600.0, 300.0, 260.0);
    let content_w = (win_w - 32.0).max(240.0);

    let mut is_open = true;
    let mut close_clicked = false;
    let mut act_capture = false;
    let mut act_save = false;
    let mut act_load = false;
    let mut act_recompute = false;
    let mut open_path: Option<PathBuf> = None;
    let mut copy_path: Option<String> = None;

    egui::Window::new(tr(
        lang,
        "Снимки диска (.zst) и сравнение изменений (Diff)",
        "Disk snapshots (.zst) & Diff",
    ))
    .id(egui::Id::new("da_snapshots_modal"))
    .open(&mut is_open)
    .collapsible(false)
    .resizable(false)
    .fixed_size([win_w, win_h])
    .constrain_to(screen.shrink(16.0))
    .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
    .frame(
        egui::Frame::new()
            .fill(palette.bg_card)
            .stroke(Stroke::new(1.0_f32, palette.border))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(16)),
    )
    .show(ctx, |ui| {
        ui.set_width(content_w);
        ui.set_max_width(content_w);

        ui.add(
            egui::Label::new(
                RichText::new(tr(
                    lang,
                    "1) Сохраните текущий скан как «До» (в памяти или .zst).   2) После чистки или установки обновите скан — увидите изменения.",
                    "1) Capture current scan as 'Before' (RAM or .zst).   2) Re-scan later to see what grew, shrank, or disappeared.",
                ))
                .font(font_regular(11.6))
                .color(palette.text_secondary),
            )
            .wrap(),
        );
        ui.add_space(10.0);

        // Top action buttons (unified 30px height, 7px radius, 12.0 semibold)
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            ui.spacing_mut().item_spacing.y = 6.0;
            let has_cur = app.disk.active_snapshot.is_some();
            if styled_btn(
                ui,
                tr(lang, "Зафиксировать «До»", "Set as 'Before'"),
                156.0,
                30.0,
                if has_cur && !app.disk.snap_io_busy {
                    palette.accent
                } else {
                    palette.bg_elevated
                },
                if has_cur && !app.disk.snap_io_busy {
                    palette.accent
                } else {
                    palette.border
                },
                Color32::WHITE,
                12.0,
                has_cur && !app.disk.snap_io_busy,
            )
            .clicked()
            {
                act_capture = true;
            }
            if styled_btn(
                ui,
                tr(lang, "Сохранить .zst...", "Save .zst..."),
                128.0,
                30.0,
                palette.bg_elevated,
                palette.border,
                palette.text_primary,
                12.0,
                has_cur && !app.disk.snap_io_busy,
            )
            .clicked()
            {
                act_save = true;
            }
            if styled_btn(
                ui,
                tr(lang, "Загрузить .zst...", "Load .zst..."),
                128.0,
                30.0,
                palette.bg_elevated,
                palette.border,
                palette.text_primary,
                12.0,
                !app.disk.snap_io_busy,
            )
            .clicked()
            {
                act_load = true;
            }
            if styled_btn(
                ui,
                tr(lang, "Пересчитать", "Recalculate"),
                104.0,
                30.0,
                palette.bg_elevated,
                palette.border_subtle,
                palette.text_secondary,
                12.0,
                app.disk.diff_report.is_some() && !app.disk.snap_io_busy,
            )
            .clicked()
            {
                act_recompute = true;
            }
        });

        ui.add_space(10.0);

        let center_h = (ui.available_height() - 42.0).max(120.0);
        ui.allocate_ui_with_layout(
            egui::vec2(content_w, center_h),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                ui.set_max_width(content_w);
                if app.disk.snap_io_busy {
                    egui::Frame::new()
                        .fill(palette.bg_canvas)
                        .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::same(16))
                        .show(ui, |ui| {
                            ui.set_width((content_w - 34.0).max(200.0));
                            ui.label(
                                RichText::new(tr(
                                    lang,
                                    "Выполняется чтение/запись снимка...",
                                    "Snapshot I/O in progress...",
                                ))
                                .font(font_semibold(12.2))
                                .color(palette.accent_hover),
                            );
                        });
                    return;
                }

                let Some(ref diff) = app.disk.diff_report else {
                    egui::Frame::new()
                        .fill(palette.bg_canvas)
                        .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::same(16))
                        .show(ui, |ui| {
                            ui.set_width((content_w - 34.0).max(200.0));
                            let msg = if app.disk.baseline_snapshot.is_none() {
                                tr(
                                    lang,
                                    "Снимок «До» ещё не задан. Нажмите «Зафиксировать «До»» или загрузите ранее сохранённый .zst.",
                                    "No 'Before' snapshot yet. Click 'Set as Before' or load a saved .zst file.",
                                )
                            } else {
                                tr(
                                    lang,
                                    "Снимок «До» готов — выполните сканирование для сравнения.",
                                    "Baseline snapshot ready — run a scan to compute changes.",
                                )
                            };
                            ui.label(
                                RichText::new(msg)
                                    .font(font_regular(12.0))
                                    .color(palette.text_muted),
                            );
                        });
                    return;
                };

                // Summary bar
                let delta_s = format_signed_size(diff.delta_bytes, size_unit, lang);
                let delta_c = if diff.delta_bytes > 0 {
                    palette.warning
                } else if diff.delta_bytes < 0 {
                    palette.success
                } else {
                    palette.text_secondary
                };
                egui::Frame::new()
                    .fill(palette.bg_canvas)
                    .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        let sw = (content_w - 26.0).max(200.0);
                        let (sr, _) = ui.allocate_exact_size(egui::vec2(sw, 18.0), egui::Sense::hover());
                        let right_s = format!(
                            "+{}  -{}  ▲{}  ▼{}",
                            diff.added_count,
                            diff.removed_count,
                            diff.grown_count,
                            diff.shrunk_count
                        );
                        let rg = layout_single_line_ellipsis(
                            ui.painter(),
                            &right_s,
                            font_regular(11.3),
                            palette.text_muted,
                            180.0,
                        );
                        let left_s = format!(
                            "{} → {}  •  {} → {}  |  {} ({})",
                            diff.before_label,
                            diff.after_label,
                            format_size_unit(diff.total_before, size_unit, lang),
                            format_size_unit(diff.total_after, size_unit, lang),
                            delta_s,
                            format_unix_datetime(
                                app.disk.baseline_created_unix.min(u32::MAX as u64) as u32
                            ),
                        );
                        let lg = layout_single_line_ellipsis(
                            ui.painter(),
                            &left_s,
                            font_semibold(11.8),
                            delta_c,
                            (sw - rg.size().x - 16.0).max(80.0),
                        );
                        ui.painter().galley(
                            egui::pos2(sr.left(), sr.center().y - lg.size().y * 0.5),
                            lg,
                            delta_c,
                        );
                        ui.painter().galley(
                            egui::pos2(sr.right() - rg.size().x, sr.center().y - rg.size().y * 0.5),
                            rg,
                            palette.text_muted,
                        );
                    });

                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.spacing_mut().item_spacing.y = 4.0;
                    let filters = [
                        (None, tr(lang, "Все", "All"), 52.0),
                        (Some(DiffKind::Grown), tr(lang, "Выросли", "Grew"), 74.0),
                        (Some(DiffKind::Shrunk), tr(lang, "Уменьш.", "Shrank"), 78.0),
                        (Some(DiffKind::Added), tr(lang, "Новые", "Added"), 68.0),
                        (Some(DiffKind::Removed), tr(lang, "Удалённые", "Removed"), 86.0),
                    ];
                    for (fk, lbl, mw) in filters {
                        let active = app.disk.diff_filter_kind == fk;
                        if styled_pill_toggle(ui, lbl, active, mw, 26.0, palette).clicked() {
                            app.disk.diff_filter_kind = fk;
                        }
                    }
                    ui.separator();
                    if styled_pill_toggle(
                        ui,
                        tr(lang, "Файлы", "Files"),
                        !app.disk.diff_show_dirs,
                        66.0,
                        26.0,
                        palette,
                    )
                    .clicked()
                    {
                        app.disk.diff_show_dirs = false;
                    }
                    if styled_pill_toggle(
                        ui,
                        tr(lang, "Папки", "Folders"),
                        app.disk.diff_show_dirs,
                        66.0,
                        26.0,
                        palette,
                    )
                    .clicked()
                    {
                        app.disk.diff_show_dirs = true;
                    }
                });
                ui.add_space(6.0);
                ui.add_sized(
                    [content_w, 30.0],
                    egui::TextEdit::singleline(&mut app.disk.diff_search)
                        .font(font_regular(12.2))
                        .hint_text(tr(lang, "Фильтр по пути...", "Filter path..."))
                        .margin(Margin::symmetric(10, 6)),
                );
                ui.add_space(8.0);

                let src = if app.disk.diff_show_dirs {
                    &diff.dir_entries
                } else {
                    &diff.file_entries
                };
                let q = app.disk.diff_search.trim().to_lowercase();
                let filtered: Vec<_> = src
                    .iter()
                    .filter(|e| {
                        app.disk.diff_filter_kind.is_none_or(|k| e.kind == k)
                            && (q.is_empty() || e.path.to_lowercase().contains(&q))
                    })
                    .collect();

                let table_h = (ui.available_height() - 2.0).max(100.0);
                let row_h = 24.0_f32;
                let hdr_h = 24.0_f32;
                egui::Frame::new()
                    .fill(palette.bg_canvas)
                    .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                    .corner_radius(CornerRadius::same(8))
                    .show(ui, |ui| {
                        let tw = (content_w - 2.0).max(240.0);
                        ui.set_width(tw);
                        // Sticky header
                        let (hdr, _) = ui.allocate_exact_size(egui::vec2(tw, hdr_h), egui::Sense::hover());
                        ui.painter().rect_filled(
                            hdr,
                            CornerRadius { nw: 8, ne: 8, sw: 0, se: 0 },
                            palette.bg_elevated,
                        );
                        ui.painter().line_segment(
                            [hdr.left_bottom(), hdr.right_bottom()],
                            Stroke::new(1.0_f32, palette.border_subtle),
                        );
                        ui.painter().text(
                            egui::pos2(hdr.left() + 8.0, hdr.center().y),
                            egui::Align2::LEFT_CENTER,
                            tr(lang, "Тип", "Type"),
                            font_semibold(10.8),
                            palette.text_muted,
                        );
                        ui.painter().text(
                            egui::pos2(hdr.left() + 56.0, hdr.center().y),
                            egui::Align2::LEFT_CENTER,
                            tr(lang, "Путь", "Path"),
                            font_semibold(10.8),
                            palette.text_muted,
                        );
                        ui.painter().text(
                            egui::pos2(hdr.right() - 108.0, hdr.center().y),
                            egui::Align2::RIGHT_CENTER,
                            tr(lang, "Было → Стало", "Before → After"),
                            font_semibold(10.8),
                            palette.text_muted,
                        );
                        ui.painter().text(
                            egui::pos2(hdr.right() - 10.0, hdr.center().y),
                            egui::Align2::RIGHT_CENTER,
                            tr(lang, "Дельта", "Delta"),
                            font_semibold(10.8),
                            palette.text_muted,
                        );

                        egui::ScrollArea::vertical()
                            .id_salt("da_diff_scroll")
                            .max_height((table_h - hdr_h - 4.0).max(60.0))
                            .auto_shrink([false, false])
                            .show_rows(ui, row_h, filtered.len(), |ui, range| {
                                ui.spacing_mut().item_spacing.y = 0.0;
                                for i in range {
                                    let e = filtered[i];
                                    let (tag, col) = match e.kind {
                                        DiffKind::Added => (tr(lang, "НОВ", "NEW"), palette.warning),
                                        DiffKind::Removed => (tr(lang, "УДАЛ", "DEL"), palette.success),
                                        DiffKind::Grown => (tr(lang, "РОСТ", "GRW"), palette.danger),
                                        DiffKind::Shrunk => (tr(lang, "СЖАТ", "SHR"), palette.accent_hover),
                                    };
                                    let (r, resp) = ui.allocate_exact_size(
                                        egui::vec2(tw - 10.0, row_h),
                                        egui::Sense::click(),
                                    );
                                    if resp.hovered() {
                                        ui.painter().rect_filled(
                                            r,
                                            CornerRadius::same(3),
                                            palette.bg_row_hover,
                                        );
                                    }
                                    ui.painter().text(
                                        egui::pos2(r.left() + 8.0, r.center().y),
                                        egui::Align2::LEFT_CENTER,
                                        tag,
                                        font_semibold(10.0),
                                        col,
                                    );
                                    let path_max = (r.width() - 290.0).max(80.0);
                                    let pg = layout_single_line_ellipsis(
                                        ui.painter(),
                                        &e.path,
                                        font_regular(11.2),
                                        palette.text_primary,
                                        path_max,
                                    );
                                    ui.painter().galley(
                                        egui::pos2(r.left() + 56.0, r.center().y - pg.size().y * 0.5),
                                        pg,
                                        palette.text_primary,
                                    );
                                    ui.painter().text(
                                        egui::pos2(r.right() - 104.0, r.center().y),
                                        egui::Align2::RIGHT_CENTER,
                                        format!(
                                            "{} → {}",
                                            format_size_unit(e.before_bytes, size_unit, lang),
                                            format_size_unit(e.after_bytes, size_unit, lang)
                                        ),
                                        font_regular(10.4),
                                        palette.text_muted,
                                    );
                                    ui.painter().text(
                                        egui::pos2(r.right() - 6.0, r.center().y),
                                        egui::Align2::RIGHT_CENTER,
                                        format_signed_size(e.delta_bytes, size_unit, lang),
                                        font_semibold(10.8),
                                        col,
                                    );
                                    let resp = resp.on_hover_text(&e.path);
                                    resp.context_menu(|ui| {
                                        ui.set_min_width(210.0);
                                        if ui
                                            .button(tr(lang, "Открыть папку", "Open folder"))
                                            .clicked()
                                        {
                                            let p = PathBuf::from(&e.path);
                                            open_path = Some(if p.is_dir() {
                                                p
                                            } else {
                                                p.parent().map(PathBuf::from).unwrap_or(p)
                                            });
                                            ui.close_menu();
                                        }
                                        if ui
                                            .button(tr(lang, "Копировать путь", "Copy path"))
                                            .clicked()
                                        {
                                            copy_path = Some(e.path.clone());
                                            ui.close_menu();
                                        }
                                    });
                                }
                            });
                    });
            },
        );

        ui.add_space(10.0);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if styled_btn(
                ui,
                tr(lang, "Закрыть", "Close"),
                96.0,
                30.0,
                palette.bg_elevated,
                palette.border,
                palette.text_secondary,
                12.2,
                true,
            )
            .clicked()
            {
                close_clicked = true;
            }
        });
    });

    if act_capture {
        app.disk.capture_baseline_from_current();
        app.push_toast(
            true,
            tr(
                lang,
                "Текущий скан зафиксирован как снимок «До».",
                "Current scan saved as 'Before' baseline.",
            )
            .to_string(),
        );
    }
    if act_save {
        app.disk.request_save_snapshot_zst(lang, ctx);
    }
    if act_load {
        app.disk.request_load_snapshot_zst(lang, ctx);
    }
    if act_recompute {
        app.disk.recompute_diff();
    }
    if let Some(p) = open_path {
        let _ = open_folder_in_explorer(&p);
    }
    if let Some(p) = copy_path {
        ctx.copy_text(p);
    }
    if close_clicked || !is_open {
        app.disk.snapshots_modal_open = false;
    }
}

enum DupRow {
    GroupHeader(usize),
    FileEntry(usize, usize),
}

fn render_duplicates_modal(app: &mut TrixApp, ctx: &egui::Context, palette: ThemePalette) {
    if !app.disk.duplicates_modal_open {
        return;
    }
    let lang = app.config.language;
    let size_unit = app.config.disk_settings.size_unit;
    let screen = ctx.screen_rect();
    let (win_w, win_h) = fit_modal_size(screen, 900.0, 620.0, 300.0, 260.0);
    let content_w = (win_w - 32.0).max(240.0);

    let mut is_open = true;
    let mut close_clicked = false;
    let mut act_scan = false;
    let mut act_auto = false;
    let mut act_clear = false;
    let mut act_delete = false;
    let mut open_path: Option<PathBuf> = None;

    egui::Window::new(tr(
        lang,
        "Поиск дубликатов (7 ступеней • BLAKE3)",
        "Duplicate Finder (7 stages • BLAKE3)",
    ))
    .id(egui::Id::new("da_duplicates_modal"))
    .open(&mut is_open)
    .collapsible(false)
    .resizable(false)
    .fixed_size([win_w, win_h])
    .constrain_to(screen.shrink(16.0))
    .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
    .frame(
        egui::Frame::new()
            .fill(palette.bg_card)
            .stroke(Stroke::new(1.0_f32, palette.border))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(16)),
    )
    .show(ctx, |ui| {
        ui.set_width(content_w);
        ui.set_max_width(content_w);

        // Top toolbar: Min-size pills + Find/Stop button (wraps cleanly on narrow screens!)
        let can_scan = app.disk.active_snapshot.is_some() && !app.disk.dup_deleting;
        let (btn_lbl, btn_bg) = if app.disk.dup_scanning {
            (tr(lang, "Стоп", "Stop"), palette.danger)
        } else {
            (tr(lang, "Найти дубликаты", "Find duplicates"), palette.accent)
        };
        let draw_dup_scan_btn = |ui: &mut egui::Ui| {
            styled_btn(
                ui,
                btn_lbl,
                148.0,
                30.0,
                if can_scan { btn_bg } else { palette.bg_elevated },
                if can_scan { btn_bg } else { palette.border },
                Color32::WHITE,
                12.2,
                can_scan,
            )
            .clicked()
        };
        let mut draw_dup_presets = |ui: &mut egui::Ui| {
            ui.label(
                RichText::new(tr(lang, "Мин. размер:", "Min size:"))
                    .font(font_regular(12.0))
                    .color(palette.text_secondary),
            );
            let presets = [
                (100 * 1024u64, tr(lang, "100 КБ", "100 KB")),
                (1024 * 1024, tr(lang, "1 МБ", "1 MB")),
                (10 * 1024 * 1024, tr(lang, "10 МБ", "10 MB")),
                (100 * 1024 * 1024, tr(lang, "100 МБ", "100 MB")),
            ];
            for (sz, lbl) in presets {
                let active = app.disk.dup_min_size == sz;
                if styled_pill_toggle(ui, lbl, active, 62.0, 28.0, palette).clicked() {
                    app.disk.dup_min_size = sz;
                }
            }
        };
        if content_w < 620.0 {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.spacing_mut().item_spacing.y = 6.0;
                draw_dup_presets(ui);
                if draw_dup_scan_btn(ui) {
                    act_scan = true;
                }
            });
        } else {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                draw_dup_presets(ui);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if draw_dup_scan_btn(ui) {
                        act_scan = true;
                    }
                });
            });
        }

        ui.add_space(10.0);

        let mut sel_cnt = 0usize;
        let mut sel_bytes = 0u64;
        if let Some(ref rep) = app.disk.dup_report {
            for g in &rep.groups {
                for f in &g.files {
                    if app.disk.dup_checked_paths.contains(&f.path) {
                        sel_cnt += 1;
                        sel_bytes = sel_bytes.saturating_add(g.file_size);
                    }
                }
            }
        }

        let center_h = (ui.available_height() - 42.0).max(120.0);
        ui.allocate_ui_with_layout(
            egui::vec2(content_w, center_h),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                ui.set_max_width(content_w);

                if app.disk.dup_scanning {
                    let p = &app.disk.dup_progress;
                    let frac = if p.total > 0 {
                        (p.done as f32 / p.total as f32).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    let stage_txt = format!(
                        "{}/7 • {} ({}/{})",
                        p.stage.max(1),
                        tr(lang, p.stage_ru, p.stage_en),
                        p.done,
                        p.total
                    );
                    egui::Frame::new()
                        .fill(palette.bg_canvas)
                        .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::same(16))
                        .show(ui, |ui| {
                            ui.set_width((content_w - 34.0).max(200.0));
                            ui.add(egui::ProgressBar::new(frac).text(stage_txt).animate(true));
                        });
                    return;
                }

                let Some(ref rep) = app.disk.dup_report else {
                    egui::Frame::new()
                        .fill(palette.bg_canvas)
                        .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::same(16))
                        .show(ui, |ui| {
                            ui.set_width((content_w - 34.0).max(200.0));
                            let msg = if app.disk.active_snapshot.is_none() {
                                tr(
                                    lang,
                                    "Сначала выполните анализ диска, чтобы искать дубликаты.",
                                    "Run a disk scan first to search for duplicates.",
                                )
                            } else {
                                tr(
                                    lang,
                                    "Выберите минимальный размер и нажмите «Найти дубликаты». Удаление всегда идёт безопасно в Корзину (системные пути заблокированы).",
                                    "Choose a minimum size and click 'Find duplicates'. Deletion always goes safely to the Recycle Bin (system paths are blocked).",
                                )
                            };
                            ui.label(
                                RichText::new(msg)
                                    .font(font_regular(12.0))
                                    .color(palette.text_muted),
                            );
                        });
                    return;
                };

                // Summary + quick-select row (width clamped!)
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    let summary = match lang {
                        Language::Ru => format!(
                            "Групп: {} • Файлов: {} • Лишнее: {} • {}",
                            format_count(rep.groups.len() as u64),
                            format_count(rep.total_duplicate_files as u64),
                            format_size_unit(rep.wasted_bytes, size_unit, lang),
                            format_elapsed(rep.elapsed_ms, lang),
                        ),
                        Language::En => format!(
                            "Groups: {} • Files: {} • Wasted: {} • {}",
                            format_count(rep.groups.len() as u64),
                            format_count(rep.total_duplicate_files as u64),
                            format_size_unit(rep.wasted_bytes, size_unit, lang),
                            format_elapsed(rep.elapsed_ms, lang),
                        ),
                    };
                    let sum_max = (content_w - 290.0).max(120.0);
                    let sg = layout_single_line_ellipsis(
                        ui.painter(),
                        &summary,
                        font_semibold(11.8),
                        palette.accent_hover,
                        sum_max,
                    );
                    let (sr, _) = ui.allocate_exact_size(
                        egui::vec2(sum_max, 28.0),
                        egui::Sense::hover(),
                    );
                    ui.painter().galley(
                        egui::pos2(sr.left(), sr.center().y - sg.size().y * 0.5),
                        sg,
                        palette.accent_hover,
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if styled_btn(
                            ui,
                            tr(lang, "Снять все", "Clear"),
                            84.0,
                            28.0,
                            palette.bg_elevated,
                            palette.border_subtle,
                            palette.text_secondary,
                            11.6,
                            true,
                        )
                        .clicked()
                        {
                            act_clear = true;
                        }
                        if styled_btn(
                            ui,
                            tr(lang, "Отметить лишние (по 1)", "Select extras (keep 1)"),
                            176.0,
                            28.0,
                            palette.bg_elevated,
                            palette.border,
                            palette.text_primary,
                            11.6,
                            true,
                        )
                        .clicked()
                        {
                            act_auto = true;
                        }
                    });
                });

                ui.add_space(8.0);

                // Flatten groups into virtualized rows so even 10,000+ duplicates stay razor-fast & NEVER overflow!
                let mut flat_rows: Vec<DupRow> = Vec::with_capacity(rep.groups.len() + rep.total_duplicate_files);
                for (gi, grp) in rep.groups.iter().enumerate() {
                    flat_rows.push(DupRow::GroupHeader(gi));
                    for fi in 0..grp.files.len() {
                        flat_rows.push(DupRow::FileEntry(gi, fi));
                    }
                }

                let table_h = (ui.available_height() - 2.0).max(100.0);
                let row_h = 25.0_f32;
                let hdr_h = 24.0_f32;
                let tw = (content_w - 2.0).max(260.0);
                egui::Frame::new()
                    .fill(palette.bg_canvas)
                    .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                    .corner_radius(CornerRadius::same(8))
                    .show(ui, |ui| {
                        ui.set_width(tw);
                        // Sticky table header matching TrixWinTweaker inspector modal
                        let (hdr, _) = ui.allocate_exact_size(egui::vec2(tw, hdr_h), egui::Sense::hover());
                        ui.painter().rect_filled(
                            hdr,
                            CornerRadius { nw: 8, ne: 8, sw: 0, se: 0 },
                            palette.bg_elevated,
                        );
                        ui.painter().line_segment(
                            [hdr.left_bottom(), hdr.right_bottom()],
                            Stroke::new(1.0_f32, palette.border_subtle),
                        );
                        ui.painter().text(
                            egui::pos2(hdr.left() + 46.0, hdr.center().y),
                            egui::Align2::LEFT_CENTER,
                            tr(lang, "Файл / Группа дубликатов", "File / Duplicate group"),
                            font_semibold(11.0),
                            palette.text_muted,
                        );
                        ui.painter().text(
                            egui::pos2(hdr.right() - 12.0, hdr.center().y),
                            egui::Align2::RIGHT_CENTER,
                            tr(lang, "Изменено", "Modified"),
                            font_semibold(11.0),
                            palette.text_muted,
                        );

                        egui::ScrollArea::vertical()
                            .id_salt("da_dup_vscroll")
                            .max_height((table_h - hdr_h - 4.0).max(60.0))
                            .auto_shrink([false, false])
                            .show_rows(ui, row_h, flat_rows.len(), |ui, range| {
                                ui.spacing_mut().item_spacing.y = 0.0;
                                let inner_row_w = (tw - 10.0).max(200.0);
                                for vi in range {
                                    match flat_rows[vi] {
                                        DupRow::GroupHeader(gi) => {
                                            let grp = &rep.groups[gi];
                                            let (gr, _) = ui.allocate_exact_size(
                                                egui::vec2(inner_row_w, row_h),
                                                egui::Sense::hover(),
                                            );
                                            let bg = if palette.is_dark {
                                                Color32::from_rgba_unmultiplied(255, 255, 255, 8)
                                            } else {
                                                Color32::from_rgba_unmultiplied(0, 0, 0, 8)
                                            };
                                            ui.painter().rect_filled(gr, CornerRadius::ZERO, bg);
                                            ui.painter().line_segment(
                                                [gr.left_top(), gr.right_top()],
                                                Stroke::new(1.0_f32, palette.border_subtle),
                                            );
                                            let gtxt = match lang {
                                                Language::Ru => format!(
                                                    "{} × {}  •  лишнее: {}",
                                                    format_size_unit(grp.file_size, size_unit, lang),
                                                    grp.files.len(),
                                                    format_size_unit(grp.wasted_bytes(), size_unit, lang),
                                                ),
                                                Language::En => format!(
                                                    "{} × {}  •  wasted: {}",
                                                    format_size_unit(grp.file_size, size_unit, lang),
                                                    grp.files.len(),
                                                    format_size_unit(grp.wasted_bytes(), size_unit, lang),
                                                ),
                                            };
                                            let gg = layout_single_line_ellipsis(
                                                ui.painter(),
                                                &gtxt,
                                                font_semibold(11.1),
                                                palette.accent_hover,
                                                (gr.width() - 20.0).max(80.0),
                                            );
                                            ui.painter().galley(
                                                egui::pos2(gr.left() + 10.0, gr.center().y - gg.size().y * 0.5),
                                                gg,
                                                palette.accent_hover,
                                            );
                                        }
                                        DupRow::FileEntry(gi, fi) => {
                                            let f = &rep.groups[gi].files[fi];
                                            let blocked = f.safety.is_blocked();
                                            let checked = app.disk.dup_checked_paths.contains(&f.path);
                                            let (rr, resp) = ui.allocate_exact_size(
                                                egui::vec2(inner_row_w, row_h),
                                                if blocked {
                                                    egui::Sense::hover()
                                                } else {
                                                    egui::Sense::click()
                                                },
                                            );
                                            let resp = if blocked {
                                                resp
                                            } else {
                                                resp.on_hover_cursor(egui::CursorIcon::PointingHand)
                                            };
                                            if checked && !blocked {
                                                ui.painter().rect_filled(
                                                    rr,
                                                    CornerRadius::same(3),
                                                    palette.bg_row_selected,
                                                );
                                            } else if resp.hovered() {
                                                ui.painter().rect_filled(
                                                    rr,
                                                    CornerRadius::same(3),
                                                    palette.bg_row_hover,
                                                );
                                            }
                                            icons::paint_checkbox(
                                                ui.painter(),
                                                egui::pos2(rr.left() + 16.0, rr.center().y),
                                                checked && !blocked,
                                                !blocked,
                                                if resp.hovered() && !blocked { 1.0 } else { 0.0 },
                                                palette,
                                            );
                                            let dot_c = match f.safety.risk_level() {
                                                RiskLevel::Danger => palette.danger,
                                                RiskLevel::Caution => palette.warning,
                                                RiskLevel::Safe => palette.success,
                                            };
                                            ui.painter().circle_filled(
                                                egui::pos2(rr.left() + 36.0, rr.center().y),
                                                3.0_f32,
                                                dot_c,
                                            );

                                            let date_s = format_unix_datetime(f.modified_unix);
                                            let path_max = (rr.width() - 172.0).max(80.0);
                                            let p_str = f.path.to_string_lossy().into_owned();
                                            let pg = layout_single_line_ellipsis(
                                                ui.painter(),
                                                &p_str,
                                                font_regular(11.0),
                                                if blocked {
                                                    palette.text_muted
                                                } else {
                                                    palette.text_primary
                                                },
                                                path_max,
                                            );
                                            ui.painter().galley(
                                                egui::pos2(rr.left() + 48.0, rr.center().y - pg.size().y * 0.5),
                                                pg,
                                                palette.text_primary,
                                            );
                                            ui.painter().text(
                                                egui::pos2(rr.right() - 8.0, rr.center().y),
                                                egui::Align2::RIGHT_CENTER,
                                                date_s,
                                                font_regular(10.4),
                                                palette.text_muted,
                                            );
                                            let resp = resp.on_hover_text(&p_str);
                                            if !blocked && resp.clicked() {
                                                if checked {
                                                    app.disk.dup_checked_paths.remove(&f.path);
                                                } else {
                                                    app.disk.dup_checked_paths.insert(f.path.clone());
                                                }
                                            }
                                            resp.context_menu(|ui| {
                                                ui.set_min_width(210.0);
                                                if ui
                                                    .button(tr(lang, "Открыть папку", "Open folder"))
                                                    .clicked()
                                                {
                                                    if let Some(par) = f.path.parent() {
                                                        open_path = Some(par.to_path_buf());
                                                    }
                                                    ui.close_menu();
                                                }
                                            });
                                        }
                                    }
                                }
                            });
                    });
            },
        );

        // Unified bottom footer bar: selection readout left, Delete + Close right
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            let sel_txt = match lang {
                Language::Ru => format!(
                    "Выбрано: {sel_cnt} ({})",
                    format_size_unit(sel_bytes, size_unit, lang)
                ),
                Language::En => format!(
                    "Selected: {sel_cnt} ({})",
                    format_size_unit(sel_bytes, size_unit, lang)
                ),
            };
            ui.label(
                RichText::new(sel_txt)
                    .font(font_semibold(12.0))
                    .color(palette.text_secondary),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                if styled_btn(
                    ui,
                    tr(lang, "Закрыть", "Close"),
                    96.0,
                    30.0,
                    palette.bg_elevated,
                    palette.border,
                    palette.text_secondary,
                    12.2,
                    true,
                )
                .clicked()
                {
                    close_clicked = true;
                }
                let can_del = sel_cnt > 0 && !app.disk.dup_deleting && !app.disk.dup_scanning;
                if styled_btn(
                    ui,
                    if app.disk.dup_deleting {
                        tr(lang, "Удаление...", "Recycling...")
                    } else {
                        tr(lang, "Удалить в Корзину", "Move to Recycle Bin")
                    },
                    162.0,
                    30.0,
                    if can_del {
                        palette.danger
                    } else {
                        palette.bg_elevated
                    },
                    if can_del {
                        palette.danger
                    } else {
                        palette.border
                    },
                    Color32::WHITE,
                    12.2,
                    can_del,
                )
                .clicked()
                {
                    act_delete = true;
                }
            });
        });
    });

    if act_scan {
        app.disk.start_duplicate_scan(ctx);
    }
    if act_auto {
        app.disk.auto_select_excess_duplicates();
    }
    if act_clear {
        app.disk.dup_checked_paths.clear();
    }
    if act_delete {
        app.disk.start_delete_checked_duplicates(ctx);
    }
    if let Some(p) = open_path {
        let _ = open_folder_in_explorer(&p);
    }
    if close_clicked || !is_open {
        app.disk.duplicates_modal_open = false;
    }
}

/// Popup anchored right above the sidebar loupe button on the Disk Analyzer tab.
pub fn render_loupe_popup(
    app: &mut TrixApp,
    ctx: &egui::Context,
    palette: ThemePalette,
    anchor_rect: Rect,
) {
    if !app.disk.loupe_menu_open {
        return;
    }
    let lang = app.config.language;
    let selected_info: Option<(String, bool)> = app.disk.selected_node.and_then(|id| {
        let snap = app.disk.active_snapshot.as_ref()?;
        let n = snap.nodes.get(id as usize)?;
        let raw = snap.node_name(id);
        let nm = if raw.is_empty() {
            snap.node_path(id)
        } else {
            raw.to_string()
        };
        Some((nm, n.is_dir()))
    });

    let has_selection = selected_info.is_some();
    let is_file = selected_info.as_ref().is_some_and(|(_, d)| !*d);
    let popup_w = 240.0_f32;
    let screen = ctx.screen_rect();
    let anchor_x = anchor_rect.right().min(screen.right() - 8.0).max(screen.left() + popup_w + 8.0);
    let anchor_y = (anchor_rect.top() - 8.0).max(screen.top() + 90.0);

    let mut chosen: Option<LookupKind> = None;
    let area_resp = egui::Area::new(egui::Id::new("disk_loupe_popup"))
        .order(egui::Order::Foreground)
        .pivot(egui::Align2::RIGHT_BOTTOM)
        .fixed_pos(egui::pos2(anchor_x, anchor_y))
        .show(ctx, |ui| {
            egui::Frame::new()
                .fill(palette.bg_elevated)
                .stroke(Stroke::new(1.0_f32, palette.border))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(8))
                .show(ui, |ui| {
                    ui.set_width(popup_w - 16.0);
                    // Target preview header
                    if let Some((ref nm, is_dir)) = selected_info {
                        let prefix = if is_dir { "📁 " } else { "📄 " };
                        let g = layout_single_line_ellipsis(
                            ui.painter(),
                            &format!("{prefix}{nm}"),
                            font_semibold(11.3),
                            palette.text_muted,
                            popup_w - 28.0,
                        );
                        let (tr_r, _) = ui.allocate_exact_size(
                            egui::vec2(popup_w - 16.0, g.size().y + 4.0),
                            egui::Sense::hover(),
                        );
                        ui.painter().galley(
                            egui::pos2(tr_r.left() + 4.0, tr_r.center().y - g.size().y * 0.5),
                            g,
                            palette.text_muted,
                        );
                    } else {
                        ui.label(
                            RichText::new(tr(
                                lang,
                                "Сначала выберите файл или папку",
                                "Select a file or folder first",
                            ))
                            .font(font_regular(11.2))
                            .color(palette.text_muted),
                        );
                    }

                    ui.add_space(4.0);
                    let sep_w = ui.available_width();
                    let (sr, _) = ui.allocate_exact_size(egui::vec2(sep_w, 1.0), egui::Sense::hover());
                    ui.painter().line_segment(
                        [sr.left_center(), sr.right_center()],
                        Stroke::new(1.0_f32, palette.border_subtle),
                    );
                    ui.add_space(4.0);

                    let menu_item = |ui: &mut egui::Ui,
                                     icon_txt: &str,
                                     title: &str,
                                     sub: &str,
                                     enabled: bool|
                     -> bool {
                        let (r, resp) = ui.allocate_exact_size(
                            egui::vec2(ui.available_width(), 42.0),
                            if enabled {
                                egui::Sense::click()
                            } else {
                                egui::Sense::hover()
                            },
                        );
                        let resp = if enabled {
                            resp.on_hover_cursor(egui::CursorIcon::PointingHand)
                        } else {
                            resp
                        };
                        if enabled && resp.hovered() {
                            ui.painter()
                                .rect_filled(r, CornerRadius::same(7), palette.bg_row_hover);
                        }
                        let fg = if enabled {
                            if resp.hovered() {
                                palette.accent_hover
                            } else {
                                palette.text_primary
                            }
                        } else {
                            palette.text_muted
                        };
                        ui.painter().text(
                            egui::pos2(r.left() + 14.0, r.center().y),
                            egui::Align2::CENTER_CENTER,
                            icon_txt,
                            font_semibold(14.0),
                            fg,
                        );
                        let tg = layout_single_line_ellipsis(
                            ui.painter(),
                            title,
                            font_semibold(12.2),
                            fg,
                            r.width() - 36.0,
                        );
                        let sg = layout_single_line_ellipsis(
                            ui.painter(),
                            sub,
                            font_regular(10.4),
                            palette.text_muted,
                            r.width() - 36.0,
                        );
                        ui.painter().galley(
                            egui::pos2(r.left() + 30.0, r.top() + 6.0),
                            tg,
                            fg,
                        );
                        ui.painter().galley(
                            egui::pos2(r.left() + 30.0, r.top() + 23.0),
                            sg,
                            palette.text_muted,
                        );
                        enabled && resp.clicked()
                    };

                    let virus_sub = if !has_selection {
                        tr(lang, "Нужен выбранный файл", "Requires a selected file")
                    } else if is_file {
                        tr(
                            lang,
                            "Defender • Подпись • SHA-256 • CIRCL",
                            "Defender • Signature • SHA-256 • CIRCL",
                        )
                    } else {
                        tr(lang, "Доступно только для файлов", "Available for files only")
                    };
                    if menu_item(
                        ui,
                        "🛡",
                        tr(lang, "Проверить на вирусы", "Scan for viruses"),
                        virus_sub,
                        is_file,
                    ) {
                        chosen = Some(LookupKind::VirusCheck);
                    }

                    ui.add_space(2.0);
                    if menu_item(
                        ui,
                        "🌐",
                        tr(lang, "Поиск в интернете", "Search online"),
                        tr(lang, "Wikipedia • DuckDuckGo • метаданные", "Wikipedia • DuckDuckGo • metadata"),
                        has_selection,
                    ) {
                        chosen = Some(LookupKind::WebSearch);
                    }
                });
        });

    if let Some(kind) = chosen {
        app.disk.start_lookup(kind, lang, ctx);
        return;
    }

    let esc = ctx.input(|i| i.key_pressed(egui::Key::Escape));
    let clicked_outside = ctx.input(|i| {
        i.pointer.any_click()
            && i.pointer.interact_pos().is_some_and(|p| {
                !area_resp.response.rect.contains(p) && !anchor_rect.contains(p)
            })
    });
    if esc || clicked_outside {
        app.disk.loupe_menu_open = false;
    }
}

fn signature_display(sig: &SignatureStatus, lang: Language, palette: ThemePalette) -> (String, Color32) {
    match sig {
        SignatureStatus::ValidWindowsCatalog {
            signer,
            catalog_name,
        } => {
            let who = signer.as_deref().unwrap_or("Microsoft");
            let cat = catalog_name
                .as_deref()
                .map(|c| format!(" [{c}]"))
                .unwrap_or_default();
            (
                match lang {
                    Language::Ru => format!("Подпись: каталог Windows ✓ — {who}{cat}"),
                    Language::En => format!("Signature: Windows Catalog ✓ — {who}{cat}"),
                },
                palette.success,
            )
        }
        SignatureStatus::ValidEmbedded { signer } => {
            let who = signer
                .as_deref()
                .map(|s| format!(" — {s}"))
                .unwrap_or_default();
            (
                match lang {
                    Language::Ru => format!("Подпись: встроенная ✓{who}"),
                    Language::En => format!("Signature: embedded ✓{who}"),
                },
                palette.success,
            )
        }
        SignatureStatus::Unsigned => (
            tr(lang, "Подпись: отсутствует", "Signature: unsigned").to_string(),
            palette.text_muted,
        ),
        SignatureStatus::InvalidOrUntrusted { code, signer } => {
            let who = signer
                .as_deref()
                .map(|s| format!(" — {s}"))
                .unwrap_or_default();
            (
                format!(
                    "{} ({code}){who}",
                    tr(lang, "Подпись: недействительна", "Signature: invalid")
                ),
                palette.danger,
            )
        }
        SignatureStatus::NotApplicable => (String::new(), palette.text_muted),
    }
}

/// Renders compact offline File Intelligence (basis, signature + catalog, PE metadata, masquerading,
/// dual-use notes, SHA-256, and optional user-clicked external links) inside the left sidebar.
pub fn render_sidebar_local_inspect_section(
    app: &mut TrixApp,
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    palette: ThemePalette,
) {
    let lang = app.config.language;
    let selected_path = app
        .disk
        .selected_node
        .and_then(|nid| app.disk.active_snapshot.as_ref().map(|s| s.node_path(nid)));
    let Some(ref sel_path) = selected_path else {
        return;
    };

    if app
        .disk
        .local_inspect_loading_path
        .as_ref()
        .is_some_and(|p| p.eq_ignore_ascii_case(sel_path))
    {
        ui.add_space(6.0);
        ui.label(
            RichText::new(tr(
                lang,
                "Офлайн-проверка подписи и метаданных...",
                "Checking signature and metadata offline...",
            ))
            .font(font_regular(10.8))
            .color(palette.text_muted),
        );
        return;
    }

    let Some(insp) = app
        .disk
        .active_local_inspect
        .clone()
        .filter(|i| i.path.eq_ignore_ascii_case(sel_path))
    else {
        return;
    };
    if insp.is_dir {
        return;
    }

    let mut copy_hash: Option<String> = None;
    let mut open_url: Option<String> = None;
    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);

    ui.add_space(8.0);
    let sep_w = ui.available_width();
    let (sr, _) = ui.allocate_exact_size(egui::vec2(sep_w, 1.0), egui::Sense::hover());
    ui.painter().line_segment(
        [sr.left_center(), sr.right_center()],
        Stroke::new(1.0_f32, palette.border_subtle),
    );
    ui.add_space(6.0);

    ui.label(
        RichText::new(if let Some(ref k) = insp.kb {
            format!(
                "{}: {} ({})",
                tr(lang, "Основа", "Basis"),
                insp.identity_basis.label(lang),
                k.source_label
            )
        } else {
            format!(
                "{}: {}",
                tr(lang, "Основа", "Basis"),
                insp.identity_basis.label(lang)
            )
        })
        .font(font_semibold(10.6))
        .color(palette.text_muted),
    );

    if let Some(ref hk) = insp.hash_kb {
        let hk_purpose = match lang {
            Language::Ru => hk.purpose_ru.as_str(),
            Language::En => hk.purpose_en.as_str(),
        };
        ui.add_space(3.0);
        ui.label(
            RichText::new(format!("SHA-256 KB [{}]: {hk_purpose}", hk.source))
                .font(font_regular(10.8))
            .color(if hk.is_known_threat {
                palette.danger
            } else {
                palette.accent_hover
            }),
        );
    }

    let (sig_s, sig_col) = signature_display(&insp.signature, lang, palette);
    if !sig_s.is_empty() {
        ui.add_space(3.0);
        ui.label(RichText::new(sig_s).font(font_regular(10.8)).color(sig_col));
    }

    if let Some(ref pe) = insp.pe_meta {
        let mut lines = Vec::new();
        if let Some(ref d) = pe.description {
            lines.push(d.clone());
        }
        if let Some(ref prod) = pe.product {
            lines.push(format!("{}: {prod}", tr(lang, "Продукт", "Product")));
        }
        if let Some(ref orig) = pe.original_name {
            lines.push(format!("OriginalFilename: {orig}"));
        }
        if let Some(ref c) = pe.company {
            lines.push(format!("{}: {c}", tr(lang, "Издатель", "Publisher")));
        }
        if let Some(ref v) = pe.version {
            lines.push(format!("{}: {v}", tr(lang, "Версия", "Version")));
        }
        if !lines.is_empty() {
            ui.add_space(3.0);
            ui.label(
                RichText::new(lines.join("\n"))
                    .font(font_regular(10.6))
                    .color(palette.text_secondary),
            );
        }
    }

    ui.add_space(3.0);
    ui.label(
        RichText::new(if insp.is_in_system_dir {
            tr(
                lang,
                "Расположение: системный каталог Windows",
                "Location: Windows system directory",
            )
        } else {
            tr(
                lang,
                "Расположение: вне системных каталогов Windows",
                "Location: outside Windows system directories",
            )
        })
        .font(font_regular(10.5))
        .color(palette.text_muted),
    );

    if let Some(ref masq) = insp.masquerading_warning {
        ui.add_space(4.0);
        ui.label(
            RichText::new(masq)
                .font(font_semibold(10.7))
                .color(palette.warning),
        );
    }

    if let Some(ref dual) = insp.dual_use_note {
        ui.add_space(4.0);
        ui.label(
            RichText::new(dual)
                .font(font_regular(10.6))
                .color(palette.warning),
        );
    }

    ui.add_space(4.0);
    ui.label(
        RichText::new(&insp.verdict_summary)
            .font(font_regular(10.6))
            .color(palette.text_secondary),
    );

    if let Some(ref h) = insp.sha256 {
        ui.add_space(5.0);
        let short = if h.len() > 20 {
            format!("SHA-256: {}…{}", &h[..10], &h[h.len() - 8..])
        } else {
            format!("SHA-256: {h}")
        };
        ui.label(
            RichText::new(short)
                .font(font_regular(10.2))
                .color(palette.text_muted),
        )
        .on_hover_text(h);
        ui.add_space(3.0);
        if styled_btn(
            ui,
            tr(lang, "Копировать SHA-256", "Copy SHA-256"),
            ui.available_width(),
            24.0,
            palette.bg_elevated,
            palette.border,
            palette.text_primary,
            10.6,
            true,
        )
        .clicked()
        {
            copy_hash = Some(h.clone());
        }
    } else if insp.sha256_skipped_large {
        ui.add_space(4.0);
        ui.label(
            RichText::new(tr(
                lang,
                "SHA-256 пропущен (>64 МБ) для скорости",
                "SHA-256 skipped (>64 MB) for speed",
            ))
            .font(font_regular(10.2))
            .color(palette.text_muted),
        );
    }

    // Optional user-clicked browser links (never opened automatically)
    let mut link_btns: Vec<(&str, &String)> = Vec::new();
    if let Some(ref u) = insp.virustotal_url {
        link_btns.push(("VirusTotal ↗", u));
    }
    if let Some(ref u) = insp.winbindex_url {
        link_btns.push(("Winbindex ↗", u));
    }
    if let Some(ref u) = insp.lolbas_url {
        link_btns.push(("LOLBAS ↗", u));
    }
    if let Some(ref u) = insp.malwarebazaar_url {
        link_btns.push(("MalwareBazaar ↗", u));
    }
    if !link_btns.is_empty() {
        ui.add_space(5.0);
        ui.horizontal_wrapped(|ui| {
            for (lbl, url) in link_btns {
                if styled_btn(
                    ui,
                    lbl,
                    0.0,
                    22.0,
                    palette.bg_elevated,
                    palette.border_subtle,
                    palette.text_secondary,
                    10.2,
                    true,
                )
                .clicked()
                {
                    open_url = Some(url.clone());
                }
            }
        });
    }

    if let Some(h) = copy_hash {
        ctx.copy_text(h);
        app.push_toast(
            true,
            tr(lang, "SHA-256 скопирован в буфер.", "SHA-256 copied to clipboard.").to_string(),
        );
    }
    if let Some(u) = open_url {
        let _ = open_https_url(&u);
    }
}

/// Renders the pinned virus-check or web-lookup result card inside the left sidebar info panel.
pub fn render_sidebar_lookup_panel(
    app: &mut TrixApp,
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    palette: ThemePalette,
) {
    let lang = app.config.language;
    let Some(st) = app.disk.lookup_state.clone() else {
        return;
    };

    let mut do_close = false;
    let mut do_cancel = false;
    let mut copy_hash: Option<String> = None;
    let mut open_url: Option<String> = None;
    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);

    // Header row: title + close '×'
    ui.horizontal(|ui| {
        let header = match st.kind {
            LookupKind::VirusCheck => tr(lang, "Проверка на вирусы", "Virus check"),
            LookupKind::WebSearch => tr(lang, "Поиск в интернете", "Web lookup"),
        };
        ui.label(
            RichText::new(header)
                .font(font_semibold(13.0))
                .color(palette.accent_hover),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let x_resp = ui
                .add_sized(
                    [20.0, 20.0],
                    egui::Button::new(
                        RichText::new("×")
                            .font(font_semibold(14.5))
                            .color(palette.text_muted),
                    )
                    .frame(false),
                )
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .on_hover_text(tr(lang, "Закрыть", "Close"));
            if x_resp.clicked() {
                do_close = true;
            }
        });
    });

    ui.label(
        RichText::new(format!(
            "{}{}",
            if st.is_dir { "📁 " } else { "📄 " },
            st.target_name
        ))
        .font(font_semibold(11.8))
        .color(palette.text_primary),
    )
    .on_hover_text(&st.target_path);
    ui.add_space(6.0);

    if st.is_running {
        let bar_w = ui.available_width();
        let (bar_r, _) = ui.allocate_exact_size(egui::vec2(bar_w, 6.0), egui::Sense::hover());
        ui.painter()
            .rect_filled(bar_r, CornerRadius::same(3), palette.bg_elevated);
        let t = ctx.input(|i| i.time);
        let cycle = (t * 0.85).fract() as f32;
        let seg_w = bar_w * 0.38;
        let bx = bar_r.left() - seg_w + (bar_w + seg_w) * cycle;
        let seg = Rect::from_min_size(egui::pos2(bx, bar_r.top()), egui::vec2(seg_w, bar_r.height()))
            .intersect(bar_r);
        if seg.width() > 1.5 {
            ui.painter()
                .rect_filled(seg, CornerRadius::same(3), palette.accent);
        }
        ui.add_space(6.0);
        let el_s = st.started_at.elapsed().as_secs_f32();
        ui.label(
            RichText::new(format!("{} ({el_s:.1}s)", st.status_text))
                .font(font_regular(11.5))
                .color(palette.text_secondary),
        );
        ui.add_space(8.0);
        if styled_btn(
            ui,
            tr(lang, "Отмена", "Cancel"),
            90.0,
            26.0,
            palette.bg_elevated,
            palette.border,
            palette.text_primary,
            11.4,
            true,
        )
        .clicked()
        {
            do_cancel = true;
        }
    } else if let Some(ref res) = st.result {
        let ds_col = match res.deletion_safety {
            DeletionSafety::SafeToDelete => palette.success,
            DeletionSafety::Caution | DeletionSafety::NotRecommended => palette.warning,
            DeletionSafety::Blocked => palette.danger,
        };
        let cv_col = match res.cyber_verdict {
            CyberVerdict::KnownLegitimate => palette.success,
            CyberVerdict::NoThreatsFound => palette.accent_hover,
            CyberVerdict::InsufficientData => palette.text_muted,
            CyberVerdict::Suspicious => palette.warning,
            CyberVerdict::KnownThreat => palette.danger,
        };
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            let (d_r, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
            icons::paint_risk_dot(ui.painter(), d_r.center(), ds_col);
            ui.add(
                egui::Label::new(
                    RichText::new(format!(
                        "{}: {}",
                        tr(lang, "Удаление", "Deletion"),
                        res.deletion_safety.label(lang)
                    ))
                    .font(font_semibold(11.1))
                    .color(ds_col),
                )
                .wrap(),
            );
        });
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            let (d_r, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
            icons::paint_risk_dot(ui.painter(), d_r.center(), cv_col);
            ui.add(
                egui::Label::new(
                    RichText::new(format!(
                        "{}: {}",
                        tr(lang, "Безопасность", "Security"),
                        res.cyber_verdict.label(lang)
                    ))
                    .font(font_semibold(11.1))
                    .color(cv_col),
                )
                .wrap(),
            );
        });
        ui.label(
            RichText::new(format!(
                "{}: {} • {}",
                tr(lang, "Основа", "Basis"),
                res.identity_basis.label(lang),
                if res.is_in_system_dir {
                    tr(lang, "системная папка", "system folder")
                } else {
                    tr(lang, "обычная папка", "non-system folder")
                }
            ))
            .font(font_regular(10.4))
            .color(palette.text_muted),
        );
        ui.add_space(4.0);
        ui.label(
            RichText::new(&res.verdict_title)
                .font(font_semibold(12.2))
                .color(palette.text_primary),
        );
        ui.label(
            RichText::new(&res.verdict_summary)
                .font(font_regular(11.2))
                .color(palette.text_secondary),
        );
        if let Some(ref masq) = res.masquerading_warning {
            ui.add_space(4.0);
            ui.label(
                RichText::new(masq)
                    .font(font_semibold(10.8))
                    .color(palette.warning),
            );
        }
        if let Some(ref dual) = res.dual_use_note {
            ui.add_space(4.0);
            ui.label(
                RichText::new(dual)
                    .font(font_regular(10.6))
                    .color(palette.warning),
            );
        }

        // Web snippet (Wikipedia / DuckDuckGo)
        if let Some(ref sn) = res.web_snippet {
            ui.add_space(8.0);
            egui::Frame::new()
                .fill(palette.bg_elevated)
                .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                .corner_radius(CornerRadius::same(7))
                .inner_margin(Margin::same(8))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(&sn.summary)
                            .font(font_regular(11.3))
                            .color(palette.text_primary),
                    );
                });
        } else if let Some(ref err) = res.web_error {
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!("⚠ {err}"))
                    .font(font_regular(10.8))
                    .color(palette.warning),
            );
        }

        // Windows Defender verdict
        if let Some(ref def) = res.defender {
            ui.add_space(8.0);
            let (lbl, col) = match def {
                DefenderVerdict::Clean => (
                    tr(lang, "Defender: угроз не найдено", "Defender: no threats found").to_string(),
                    palette.success,
                ),
                DefenderVerdict::ThreatDetected(t) => (format!("Defender: {t}"), palette.danger),
                DefenderVerdict::Unavailable(msg) => {
                    (format!("Defender: {msg}"), palette.text_muted)
                }
            };
            ui.label(RichText::new(lbl).font(font_semibold(11.2)).color(col));
        }

        // CIRCL Hashlookup result (explicitly attributed CC-BY; informational, never proof of safety)
        if let Some(ref c) = res.circl {
            ui.add_space(4.0);
            let (txt, col) = if let Some(ref err) = c.error {
                (format!("CIRCL (CC-BY): {err}"), palette.text_muted)
            } else if let Some(ref mal) = c.known_malicious {
                (format!("CIRCL (CC-BY): {} ({mal})", tr(lang, "угроза", "threat")), palette.danger)
            } else if c.found {
                let mut parts = Vec::new();
                if let Some(ref p) = c.product {
                    parts.push(p.clone());
                } else if let Some(ref fnm) = c.file_name {
                    parts.push(fnm.clone());
                }
                if let Some(ref src) = c.source {
                    parts.push(src.clone());
                }
                if let Some(t) = c.trust {
                    parts.push(format!("{} {t}%", tr(lang, "доверие", "trust")));
                }
                let joined = if parts.is_empty() {
                    tr(lang, "хэш есть в справочнике", "hash listed").to_string()
                } else {
                    parts.join(" • ")
                };
                (
                    format!(
                        "CIRCL (CC-BY): {joined} ({})",
                        tr(lang, "не гарантия безопасности", "not a safety guarantee")
                    ),
                    palette.text_secondary,
                )
            } else {
                (
                    tr(
                        lang,
                        "CIRCL (CC-BY): хэш не найден",
                        "CIRCL (CC-BY): hash not listed",
                    )
                    .to_string(),
                    palette.text_muted,
                )
            };
            ui.label(RichText::new(txt).font(font_regular(10.8)).color(col));
        }

        // PE metadata & Digital signature
        if !res.is_dir {
            let (sig_s, sig_col) = signature_display(&res.signature, lang, palette);
            if !sig_s.is_empty() {
                ui.add_space(4.0);
                ui.label(RichText::new(sig_s).font(font_regular(11.0)).color(sig_col));
            }
            if let Some(ref pe) = res.pe_meta {
                ui.add_space(4.0);
                let mut lines = Vec::new();
                if let Some(ref d) = pe.description {
                    lines.push(d.clone());
                }
                if let Some(ref prod) = pe.product {
                    lines.push(format!("{}: {prod}", tr(lang, "Продукт", "Product")));
                }
                if let Some(ref orig) = pe.original_name {
                    lines.push(format!("OriginalFilename: {orig}"));
                }
                if let Some(ref c) = pe.company {
                    lines.push(format!("{}: {c}", tr(lang, "Издатель", "Publisher")));
                }
                if let Some(ref v) = pe.version {
                    lines.push(format!("{}: {v}", tr(lang, "Версия", "Version")));
                }
                if !lines.is_empty() {
                    ui.label(
                        RichText::new(lines.join("\n"))
                            .font(font_regular(10.8))
                            .color(palette.text_secondary),
                    );
                }
            }
        }

        // Offline KB summary
        if let Some(ref kb_s) = res.kb_summary {
            ui.add_space(8.0);
            ui.label(
                RichText::new(kb_s)
                    .font(font_regular(11.1))
                    .color(palette.text_secondary),
            );
        }
        if let Some(ref adv) = res.kb_advice {
            ui.add_space(4.0);
            ui.label(
                RichText::new(adv)
                    .font(font_regular(10.8))
                    .color(match res.risk {
                        RiskLevel::Danger => palette.danger,
                        RiskLevel::Caution => palette.warning,
                        RiskLevel::Safe => palette.text_muted,
                    }),
            );
        }

        // SHA-256 preview + copy
        if let Some(ref h) = res.sha256 {
            ui.add_space(8.0);
            let short = if h.len() > 20 {
                format!("SHA-256: {}…{}", &h[..10], &h[h.len() - 8..])
            } else {
                format!("SHA-256: {h}")
            };
            ui.label(
                RichText::new(short)
                    .font(font_regular(10.4))
                    .color(palette.text_muted),
            )
            .on_hover_text(h);
            ui.add_space(4.0);
            if styled_btn(
                ui,
                tr(lang, "Копировать SHA-256", "Copy SHA-256"),
                ui.available_width(),
                26.0,
                palette.bg_elevated,
                palette.border,
                palette.text_primary,
                11.0,
                true,
            )
            .clicked()
            {
                copy_hash = Some(h.clone());
            }
        }

        // External action buttons (strictly https://)
        ui.add_space(8.0);
        if let Some(ref vt) = res.virustotal_url {
            if styled_btn(
                ui,
                tr(lang, "Отчёт VirusTotal ↗", "VirusTotal report ↗"),
                ui.available_width(),
                26.0,
                palette.accent,
                palette.accent,
                Color32::WHITE,
                11.2,
                true,
            )
            .clicked()
            {
                open_url = Some(vt.clone());
            }
            ui.add_space(4.0);
        }
        if let Some(ref sn) = res.web_snippet {
            if sn.source_url.starts_with("https://") {
                if styled_btn(
                    ui,
                    tr(lang, "Открыть источник ↗", "Open source ↗"),
                    ui.available_width(),
                    26.0,
                    palette.accent,
                    palette.accent,
                    Color32::WHITE,
                    11.2,
                    true,
                )
                .clicked()
                {
                    open_url = Some(sn.source_url.clone());
                }
                ui.add_space(4.0);
            }
        }
        if styled_btn(
            ui,
            tr(lang, "Поиск в браузере ↗", "Search in browser ↗"),
            ui.available_width(),
            26.0,
            palette.bg_elevated,
            palette.border,
            palette.text_primary,
            11.0,
            true,
        )
        .clicked()
        {
            open_url = Some(res.browser_search_url.clone());
        }
        let mut ext_links: Vec<(&str, &String)> = Vec::new();
        if let Some(ref u) = res.winbindex_url {
            ext_links.push(("Winbindex ↗", u));
        }
        if let Some(ref u) = res.lolbas_url {
            ext_links.push(("LOLBAS ↗", u));
        }
        if let Some(ref u) = res.malwarebazaar_url {
            ext_links.push(("MalwareBazaar ↗", u));
        }
        if !ext_links.is_empty() {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                for (lbl, url) in ext_links {
                    if styled_btn(
                        ui,
                        lbl,
                        0.0,
                        22.0,
                        palette.bg_elevated,
                        palette.border_subtle,
                        palette.text_secondary,
                        10.2,
                        true,
                    )
                    .clicked()
                    {
                        open_url = Some(url.clone());
                    }
                }
            });
        }
    }

    if do_close {
        app.disk.close_lookup();
    } else if do_cancel {
        app.disk.cancel_lookup();
    }
    if let Some(h) = copy_hash {
        ctx.copy_text(h);
        app.push_toast(
            true,
            tr(lang, "SHA-256 скопирован в буфер.", "SHA-256 copied to clipboard.").to_string(),
        );
    }
    if let Some(url) = open_url {
        let _ = open_https_url(&url);
    }
}

/// Crisp fixed-width custom right-click menu matching the app's theme (never collapses to 1-char column!).
fn render_context_menu(app: &mut TrixApp, ctx: &egui::Context, palette: ThemePalette) {
    let Some(menu_st) = app.disk.context_menu.clone() else {
        return;
    };
    let lang = app.config.language;
    let size_unit = app.config.disk_settings.size_unit;
    let Some(snap) = app.disk.active_snapshot.clone() else {
        app.disk.context_menu = None;
        return;
    };
    let Some(node) = snap.nodes.get(menu_st.node_id as usize) else {
        app.disk.context_menu = None;
        return;
    };

    let node_id = menu_st.node_id;
    let is_dir = node.is_dir();
    let parent_id = node.parent;
    let cur_root = app.disk.current_root_node;
    let path_s = snap.node_path(node_id);
    let path_buf = PathBuf::from(&path_s);
    let has_clip_files = clipboard_has_files();
    let can_zoom_in = if is_dir {
        node_id != cur_root
    } else {
        parent_id != NO_NODE && parent_id != cur_root
    };
    let can_zoom_out = cur_root != 0;
    let zoom_target_id = if is_dir { node_id } else { parent_id };
    let is_root_node = node_id == 0;
    let show_map = app.config.disk_settings.show_treemap;
    let show_alloc = app.disk.size_mode == SizeMode::Physical;
    let show_free = app.config.disk_settings.show_free_space_on_map;
    let show_labels = app.config.disk_settings.show_map_labels;

    let menu_w = 296.0_f32;
    let est_h = 468.0_f32;
    let screen = ctx.screen_rect();
    let px = menu_st.pos[0].clamp(screen.left() + 8.0, (screen.right() - menu_w - 8.0).max(screen.left() + 8.0));
    let py = if menu_st.pos[1] + est_h > screen.bottom() - 8.0 {
        (menu_st.pos[1] - est_h).max(screen.top() + 8.0)
    } else {
        menu_st.pos[1].max(screen.top() + 8.0)
    };

    #[derive(Clone)]
    enum CtxAction {
        Explorer,
        Cmd,
        CopyFiles,
        CutFiles,
        PasteFiles,
        CopyPath,
        CopyInfo,
        ExportCsv,
        SmartUninstall,
        DeleteRecycle,
        DeletePermanent,
        VirusCheck,
        WebSearch,
        ZoomInMap,
        ZoomOutMap,
        ToggleShowMap,
        ToggleAllocSize,
        ToggleFreeSpace,
        ToggleLabels,
    }
    let mut action: Option<CtxAction> = None;

    let area_resp = egui::Area::new(egui::Id::new("disk_rich_context_menu"))
        .order(egui::Order::Foreground)
        .fixed_pos(egui::pos2(px, py))
        .show(ctx, |ui| {
            egui::Frame::new()
                .fill(palette.bg_elevated)
                .stroke(Stroke::new(1.0_f32, palette.border))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(6))
                .show(ui, |ui| {
                    let iw = menu_w - 12.0;
                    ui.set_min_width(iw);
                    ui.set_max_width(iw);

                    let sep = |ui: &mut egui::Ui| {
                        ui.add_space(3.0);
                        let (sr, _) = ui.allocate_exact_size(egui::vec2(iw, 1.0), egui::Sense::hover());
                        ui.painter().line_segment(
                            [sr.left_center(), sr.right_center()],
                            Stroke::new(1.0_f32, palette.border_subtle),
                        );
                        ui.add_space(3.0);
                    };

                    let row = |ui: &mut egui::Ui,
                               lead: &str,
                               label: &str,
                               shortcut: &str,
                               tint: Option<Color32>,
                               enabled: bool|
                     -> bool {
                        let (r, resp) = ui.allocate_exact_size(
                            egui::vec2(iw, 24.0),
                            if enabled {
                                egui::Sense::click()
                            } else {
                                egui::Sense::hover()
                            },
                        );
                        let resp = if enabled {
                            resp.on_hover_cursor(egui::CursorIcon::PointingHand)
                        } else {
                            resp
                        };
                        if enabled && resp.hovered() {
                            ui.painter()
                                .rect_filled(r, CornerRadius::same(5), palette.bg_row_hover);
                        }
                        let fg = if !enabled {
                            palette.text_muted
                        } else if let Some(t) = tint {
                            t
                        } else if resp.hovered() {
                            palette.text_primary
                        } else {
                            palette.text_secondary
                        };
                        if !lead.is_empty() {
                            ui.painter().text(
                                egui::pos2(r.left() + 12.0, r.center().y),
                                egui::Align2::CENTER_CENTER,
                                lead,
                                font_semibold(11.5),
                                fg,
                            );
                        }
                        let sc_w = if shortcut.is_empty() {
                            0.0
                        } else {
                            let sg = layout_single_line_ellipsis(
                                ui.painter(),
                                shortcut,
                                font_regular(10.0),
                                palette.text_muted,
                                76.0,
                            );
                            let w = sg.size().x;
                            ui.painter().galley(
                                egui::pos2(r.right() - 8.0 - w, r.center().y - sg.size().y * 0.5),
                                sg,
                                palette.text_muted,
                            );
                            w + 14.0
                        };
                        let lg = layout_single_line_ellipsis(
                            ui.painter(),
                            label,
                            if tint.is_some() {
                                font_semibold(11.6)
                            } else {
                                font_regular(11.6)
                            },
                            fg,
                            (r.width() - 30.0 - sc_w).max(60.0),
                        );
                        ui.painter().galley(
                            egui::pos2(r.left() + 24.0, r.center().y - lg.size().y * 0.5),
                            lg,
                            fg,
                        );
                        enabled && resp.clicked()
                    };

                    if row(
                        ui,
                        "📁",
                        tr(lang, "Показать в Проводнике", "Show in File Explorer"),
                        "",
                        None,
                        true,
                    ) {
                        action = Some(CtxAction::Explorer);
                    }
                    if row(
                        ui,
                        ">_",
                        tr(lang, "Открыть командную строку здесь", "Open Command Prompt here"),
                        "",
                        None,
                        true,
                    ) {
                        action = Some(CtxAction::Cmd);
                    }
                    sep(ui);
                    if row(ui, "", tr(lang, "Копировать", "Copy"), "Ctrl+C", None, !is_root_node) {
                        action = Some(CtxAction::CopyFiles);
                    }
                    if row(ui, "", tr(lang, "Вырезать", "Cut"), "Ctrl+X", None, !is_root_node) {
                        action = Some(CtxAction::CutFiles);
                    }
                    if row(
                        ui,
                        "",
                        tr(lang, "Вставить сюда", "Paste here"),
                        "Ctrl+V",
                        None,
                        has_clip_files,
                    ) {
                        action = Some(CtxAction::PasteFiles);
                    }
                    if row(
                        ui,
                        "",
                        tr(lang, "Копировать путь", "Copy path"),
                        "Ctrl+Alt+C",
                        None,
                        true,
                    ) {
                        action = Some(CtxAction::CopyPath);
                    }
                    if row(
                        ui,
                        "",
                        tr(lang, "Копировать сведения о файле", "Copy item details"),
                        "",
                        None,
                        true,
                    ) {
                        action = Some(CtxAction::CopyInfo);
                    }
                    if row(
                        ui,
                        "",
                        tr(lang, "Экспортировать ветку в .CSV...", "Export branch to .CSV..."),
                        "",
                        None,
                        true,
                    ) {
                        action = Some(CtxAction::ExportCsv);
                    }
                    sep(ui);
                    if row(
                        ui,
                        "⚡",
                        tr(lang, "Умное удаление (программа + следы)...", "Smart Uninstall (+ traces)..."),
                        "",
                        Some(palette.accent_hover),
                        !is_root_node,
                    ) {
                        action = Some(CtxAction::SmartUninstall);
                    }
                    if row(
                        ui,
                        "🗑",
                        tr(lang, "Удалить в Корзину", "Move to Recycle Bin"),
                        "Del",
                        None,
                        !is_root_node,
                    ) {
                        action = Some(CtxAction::DeleteRecycle);
                    }
                    if row(
                        ui,
                        "✖",
                        tr(lang, "Удалить безвозвратно", "Delete permanently"),
                        "Shift+Del",
                        Some(palette.danger),
                        !is_root_node,
                    ) {
                        action = Some(CtxAction::DeletePermanent);
                    }
                    if row(
                        ui,
                        "🛡",
                        tr(lang, "Проверить на вирусы", "Scan for viruses"),
                        "",
                        None,
                        !is_dir,
                    ) {
                        action = Some(CtxAction::VirusCheck);
                    }
                    if row(
                        ui,
                        "🌐",
                        tr(lang, "Поиск в интернете", "Search online"),
                        "",
                        None,
                        true,
                    ) {
                        action = Some(CtxAction::WebSearch);
                    }
                    sep(ui);
                    if row(
                        ui,
                        "⊕",
                        tr(lang, "Увеличить графическую карту", "Zoom in treemap"),
                        "Enter",
                        None,
                        can_zoom_in,
                    ) {
                        action = Some(CtxAction::ZoomInMap);
                    }
                    if row(
                        ui,
                        "⊖",
                        tr(lang, "Уменьшить графическую карту", "Zoom out treemap"),
                        "Alt+↑",
                        None,
                        can_zoom_out,
                    ) {
                        action = Some(CtxAction::ZoomOutMap);
                    }
                    sep(ui);
                    if row(
                        ui,
                        if show_map { "✓" } else { "" },
                        tr(lang, "Показывать графическую карту", "Show treemap"),
                        "F9",
                        None,
                        true,
                    ) {
                        action = Some(CtxAction::ToggleShowMap);
                    }
                    if row(
                        ui,
                        if show_alloc { "✓" } else { "" },
                        tr(lang, "Показывать размер на диске", "Show allocated size"),
                        "",
                        None,
                        true,
                    ) {
                        action = Some(CtxAction::ToggleAllocSize);
                    }
                    if row(
                        ui,
                        if show_free { "✓" } else { "" },
                        tr(lang, "Показывать свободное место", "Show free space"),
                        "",
                        None,
                        true,
                    ) {
                        action = Some(CtxAction::ToggleFreeSpace);
                    }
                    if row(
                        ui,
                        if show_labels { "✓" } else { "" },
                        tr(lang, "Показывать имена папок и файлов", "Show names on map"),
                        "Ctrl+Alt+F",
                        None,
                        true,
                    ) {
                        action = Some(CtxAction::ToggleLabels);
                    }
                });
        });

    if let Some(act) = action {
        app.disk.context_menu = None;
        match act {
            CtxAction::Explorer => {
                if let Err(e) = show_in_explorer(&path_buf, is_dir) {
                    app.push_toast(false, e);
                }
            }
            CtxAction::Cmd => {
                if let Err(e) = open_cmd_in_dir(&path_buf) {
                    app.push_toast(false, e);
                }
            }
            CtxAction::CopyFiles => match set_clipboard_files(&[path_buf], ClipboardFileOp::Copy) {
                Ok(()) => app.push_toast(
                    true,
                    tr(lang, "Скопировано в буфер обмена.", "Copied to clipboard.").to_string(),
                ),
                Err(e) => app.push_toast(false, e),
            },
            CtxAction::CutFiles => match set_clipboard_files(&[path_buf], ClipboardFileOp::Cut) {
                Ok(()) => app.push_toast(
                    true,
                    tr(lang, "Вырезано в буфер обмена.", "Cut to clipboard.").to_string(),
                ),
                Err(e) => app.push_toast(false, e),
            },
            CtxAction::PasteFiles => {
                let dest = if is_dir {
                    path_buf
                } else {
                    path_buf.parent().map(PathBuf::from).unwrap_or(path_buf)
                };
                app.disk.start_paste_into_dir(dest, ctx);
            }
            CtxAction::CopyPath => {
                ctx.copy_text(path_s);
                app.push_toast(
                    true,
                    tr(lang, "Путь скопирован в буфер обмена.", "Path copied to clipboard.")
                        .to_string(),
                );
            }
            CtxAction::CopyInfo => {
                let details = format_node_details_clipboard(&snap, node_id, size_unit, lang);
                ctx.copy_text(details);
                app.push_toast(
                    true,
                    tr(lang, "Сведения скопированы в буфер.", "Item details copied.").to_string(),
                );
            }
            CtxAction::ExportCsv => app.disk.request_export_csv(node_id, lang, ctx),
            CtxAction::SmartUninstall => {
                if let Some((ok, msg)) = app.disk.start_smart_uninstall_analysis(node_id, lang, ctx)
                {
                    app.push_toast(ok, msg);
                }
            }
            CtxAction::DeleteRecycle => {
                if let Some((ok, msg)) = app.disk.request_delete_node(node_id, false, lang, ctx) {
                    app.push_toast(ok, msg);
                }
            }
            CtxAction::DeletePermanent => {
                if let Some((ok, msg)) = app.disk.request_delete_node(node_id, true, lang, ctx) {
                    app.push_toast(ok, msg);
                }
            }
            CtxAction::VirusCheck => {
                app.disk.selected_node = Some(node_id);
                app.disk.start_lookup(LookupKind::VirusCheck, lang, ctx);
            }
            CtxAction::WebSearch => {
                app.disk.selected_node = Some(node_id);
                app.disk.start_lookup(LookupKind::WebSearch, lang, ctx);
            }
            CtxAction::ZoomInMap => {
                if can_zoom_in {
                    app.disk.drill_down(zoom_target_id, app.config.reduced_motion);
                }
            }
            CtxAction::ZoomOutMap => app.disk.navigate_up(app.config.reduced_motion),
            CtxAction::ToggleShowMap => {
                app.config.disk_settings.show_treemap = !app.config.disk_settings.show_treemap;
                if let Err(err) = app.config.save() {
                    app.push_toast(false, err);
                }
            }
            CtxAction::ToggleAllocSize => {
                app.disk.size_mode = if app.disk.size_mode == SizeMode::Physical {
                    SizeMode::Logical
                } else {
                    SizeMode::Physical
                };
                app.disk.last_render_key = None;
            }
            CtxAction::ToggleFreeSpace => {
                app.config.disk_settings.show_free_space_on_map =
                    !app.config.disk_settings.show_free_space_on_map;
                app.disk.last_render_key = None;
                if let Err(err) = app.config.save() {
                    app.push_toast(false, err);
                }
            }
            CtxAction::ToggleLabels => {
                app.config.disk_settings.show_map_labels = !app.config.disk_settings.show_map_labels;
                app.disk.last_render_key = None;
                if let Err(err) = app.config.save() {
                    app.push_toast(false, err);
                }
            }
        }
        return;
    }

    let esc = ctx.input(|i| i.key_pressed(egui::Key::Escape));
    let outside = ctx.input(|i| {
        i.pointer.primary_clicked()
            && i.pointer
                .interact_pos()
                .is_some_and(|p| !area_resp.response.rect.contains(p))
    });
    if esc || outside {
        app.disk.context_menu = None;
    }
}

fn render_delete_confirm_modal(app: &mut TrixApp, ctx: &egui::Context, palette: ThemePalette) {
    let Some(pd) = app.disk.pending_delete.clone() else {
        return;
    };
    let lang = app.config.language;
    let size_unit = app.config.disk_settings.size_unit;
    let screen = ctx.screen_rect();
    let (win_w, _) = fit_modal_size(screen, 500.0, 320.0, 280.0, 180.0);

    let mut confirm = false;
    let mut cancel = false;
    let title = if pd.permanent {
        tr(lang, "Безвозвратное удаление", "Permanent deletion")
    } else {
        tr(lang, "Подтверждение удаления", "Confirm deletion")
    };

    egui::Window::new(title)
        .collapsible(false)
        .resizable(false)
        .max_width(win_w)
        .constrain_to(screen.shrink(12.0))
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .fixed_size(egui::vec2(win_w, 0.0))
        .frame(
            egui::Frame::new()
                .fill(palette.bg_card)
                .stroke(Stroke::new(
                    1.0_f32,
                    if pd.permanent {
                        palette.danger
                    } else {
                        palette.border
                    },
                ))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::same(18)),
        )
        .show(ctx, |ui| {
            ui.set_max_width((win_w - 36.0).max(220.0));
            ui.label(
                RichText::new(format!(
                    "{}{}",
                    if pd.is_dir { "📁 " } else { "📄 " },
                    pd.name
                ))
                .font(font_semibold(13.5))
                .color(palette.text_primary),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "{} • {}",
                    format_size_unit(pd.size_bytes, size_unit, lang),
                    pd.path
                ))
                .font(font_regular(11.2))
                .color(palette.text_muted),
            );
            if pd.permanent {
                ui.add_space(8.0);
                ui.label(
                    RichText::new(tr(
                        lang,
                        "Файл или папка будут удалены минуя Корзину — восстановление невозможно!",
                        "This bypasses the Recycle Bin and cannot be undone!",
                    ))
                    .font(font_semibold(11.8))
                    .color(palette.danger),
                );
            }
            if let Some(ref w) = pd.warning {
                ui.add_space(6.0);
                ui.label(
                    RichText::new(w)
                        .font(font_regular(11.4))
                        .color(palette.warning),
                );
            }
            ui.add_space(14.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if styled_btn(
                    ui,
                    if pd.permanent {
                        tr(lang, "Удалить навсегда", "Delete permanently")
                    } else {
                        tr(lang, "В Корзину", "Move to Recycle Bin")
                    },
                    148.0,
                    30.0,
                    if pd.permanent {
                        palette.danger
                    } else {
                        palette.accent
                    },
                    if pd.permanent {
                        palette.danger
                    } else {
                        palette.accent
                    },
                    Color32::WHITE,
                    12.0,
                    true,
                )
                .clicked()
                {
                    confirm = true;
                }
                if styled_btn(
                    ui,
                    tr(lang, "Отмена", "Cancel"),
                    96.0,
                    30.0,
                    palette.bg_elevated,
                    palette.border,
                    palette.text_primary,
                    12.0,
                    true,
                )
                .clicked()
                {
                    cancel = true;
                }
            });
        });

    if confirm {
        app.disk.confirm_pending_delete(ctx);
    } else if cancel || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        app.disk.pending_delete = None;
    }
}

fn render_smart_uninstall_modal(app: &mut TrixApp, ctx: &egui::Context, palette: ThemePalette) {
    if app.disk.smart_modal.is_none() {
        return;
    }
    let lang = app.config.language;
    let size_unit = app.config.disk_settings.size_unit;
    let screen = ctx.screen_rect();
    let (win_w, win_h) = fit_modal_size(screen, 820.0, 620.0, 300.0, 260.0);

    let mut close_req = false;
    let mut exec_req = false;
    let mut is_open = true;

    let Some(ref mut st) = app.disk.smart_modal else {
        return;
    };

    egui::Window::new(tr(
        lang,
        "Умное удаление (программа + все следы)",
        "Smart Uninstall (app + all traces)",
    ))
    .open(&mut is_open)
    .collapsible(false)
    .resizable(false)
    .max_width(win_w)
    .constrain_to(screen.shrink(12.0))
    .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
    .fixed_size(egui::vec2(win_w, win_h))
    .frame(
        egui::Frame::new()
            .fill(palette.bg_card)
            .stroke(Stroke::new(1.0_f32, palette.border))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(16)),
    )
    .show(ctx, |ui| {
        if st.is_analyzing || st.is_executing {
            ui.add_space(24.0);
            ui.label(
                RichText::new(if st.is_analyzing {
                    tr(lang, "Глубокий поиск следов...", "Scanning all system traces...")
                } else {
                    tr(lang, "Выполнение удаления...", "Removing selected items...")
                })
                .font(font_semibold(14.5))
                .color(palette.accent_hover),
            );
            ui.add_space(10.0);
            let bw = ui.available_width();
            let (br, _) = ui.allocate_exact_size(egui::vec2(bw, 8.0), egui::Sense::hover());
            ui.painter()
                .rect_filled(br, CornerRadius::same(4), palette.bg_elevated);
            let cyc = (ctx.input(|i| i.time) * 0.8).fract() as f32;
            let sw = bw * 0.35;
            let bx = br.left() - sw + (bw + sw) * cyc;
            let seg = Rect::from_min_size(egui::pos2(bx, br.top()), egui::vec2(sw, 8.0))
                .intersect(br);
            ui.painter()
                .rect_filled(seg, CornerRadius::same(4), palette.accent);
            ui.add_space(10.0);
            ui.label(
                RichText::new(&st.status_text)
                    .font(font_regular(12.0))
                    .color(palette.text_secondary),
            );
            return;
        }

        if let Some(ref err) = st.error {
            ui.label(
                RichText::new(err)
                    .font(font_semibold(12.5))
                    .color(palette.danger),
            );
            ui.add_space(12.0);
            if styled_btn(
                ui,
                tr(lang, "Закрыть", "Close"),
                96.0,
                30.0,
                palette.bg_elevated,
                palette.border,
                palette.text_primary,
                12.0,
                true,
            )
            .clicked()
            {
                close_req = true;
            }
            return;
        }

        if let Some(ref rep) = st.exec_report {
            ui.label(
                RichText::new(tr(lang, "Умное удаление завершено", "Smart Uninstall complete"))
                    .font(font_bold(16.0))
                    .color(palette.success),
            );
            ui.add_space(10.0);
            let summary = match lang {
                Language::Ru => format!(
                    "Официальный деинсталлятор: {}\nЗавершено процессов: {}\nФайлов/папок в Корзину: {}\nКлючей/значений реестра удалено (с бэкапом): {}\nСлужб удалено: {} • Задач удалено: {}\nВ очередь на перезагрузку: {} • Пропущено: {}\nОсвобождено: {}",
                    if rep.official_ran { "да" } else { "нет" },
                    rep.procs_terminated,
                    rep.cleanup.files_recycled,
                    rep.cleanup.reg_deleted,
                    rep.cleanup.services_removed,
                    rep.cleanup.tasks_removed,
                    rep.cleanup.reboot_scheduled,
                    rep.cleanup.skipped,
                    format_size_unit(rep.cleanup.freed_bytes, size_unit, lang)
                ),
                Language::En => format!(
                    "Official uninstaller ran: {}\nProcesses stopped: {}\nFiles/folders recycled: {}\nRegistry entries removed (backed up): {}\nServices removed: {} • Tasks removed: {}\nScheduled on reboot: {} • Skipped: {}\nFreed: {}",
                    if rep.official_ran { "yes" } else { "no" },
                    rep.procs_terminated,
                    rep.cleanup.files_recycled,
                    rep.cleanup.reg_deleted,
                    rep.cleanup.services_removed,
                    rep.cleanup.tasks_removed,
                    rep.cleanup.reboot_scheduled,
                    rep.cleanup.skipped,
                    format_size_unit(rep.cleanup.freed_bytes, size_unit, lang)
                ),
            };
            ui.label(
                RichText::new(summary)
                    .font(font_regular(12.2))
                    .color(palette.text_primary),
            );
            ui.add_space(16.0);
            if styled_btn(
                ui,
                tr(lang, "Закрыть", "Close"),
                110.0,
                30.0,
                palette.accent,
                palette.accent,
                Color32::WHITE,
                12.2,
                true,
            )
            .clicked()
            {
                close_req = true;
            }
            return;
        }

        let Some(ref plan) = st.plan else {
            return;
        };

        // Header info
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(&plan.display_name)
                    .font(font_bold(16.0))
                    .color(palette.text_primary),
            );
            ui.label(
                RichText::new(format!("• {}", plan.kind.label(lang)))
                    .font(font_semibold(11.8))
                    .color(palette.accent_hover),
            );
            if !plan.version.is_empty() {
                ui.label(
                    RichText::new(format!("v{}", plan.version))
                        .font(font_regular(11.4))
                        .color(palette.text_muted),
                );
            }
        });
        let sub_meta = format!(
            "{}{} • {}: {} • {}: {} • {}: {} • ~{}",
            if plan.publisher.is_empty() {
                String::new()
            } else {
                format!("{} • ", plan.publisher)
            },
            plan.root_dir.display(),
            tr(lang, "Диск", "Disk"),
            plan.disk_count,
            tr(lang, "Реестр", "Registry"),
            plan.registry_count,
            tr(lang, "Службы/задачи", "Svc/Tasks"),
            plan.service_task_count,
            format_size_unit(plan.total_bytes, size_unit, lang)
        );
        ui.label(
            RichText::new(sub_meta)
                .font(font_regular(11.0))
                .color(palette.text_muted),
        );

        if !plan.running_procs.is_empty() {
            ui.add_space(6.0);
            let plist: Vec<String> = plan
                .running_procs
                .iter()
                .take(4)
                .map(|p| format!("{} ({})", p.name, p.pid))
                .collect();
            ui.horizontal(|ui| {
                ui.checkbox(
                    &mut st.kill_procs,
                    RichText::new(format!(
                        "{}: {}",
                        tr(lang, "Завершить запущенные процессы", "Stop running processes"),
                        plist.join(", ")
                    ))
                    .font(font_semibold(11.2))
                    .color(palette.warning),
                );
            });
        }

        // Removal mode selector pills
        ui.add_space(8.0);
        let has_official = plan.matched_app.is_some() || plan.local_uninstaller.is_some();
        ui.horizontal(|ui| {
            if has_official {
                if styled_pill_toggle(
                    ui,
                    tr(lang, "Деинсталлятор + хвосты", "Uninstaller + traces"),
                    st.mode == SmartRemovalMode::OfficialThenTraces,
                    158.0,
                    26.0,
                    palette,
                )
                .clicked()
                {
                    st.mode = SmartRemovalMode::OfficialThenTraces;
                }
            }
            if styled_pill_toggle(
                ui,
                tr(lang, "Полное + все следы", "Full + all traces"),
                st.mode == SmartRemovalMode::ForceFullWithTraces,
                148.0,
                26.0,
                palette,
            )
            .clicked()
            {
                st.mode = SmartRemovalMode::ForceFullWithTraces;
            }
            if styled_pill_toggle(
                ui,
                tr(lang, "Только хвосты", "Traces only"),
                st.mode == SmartRemovalMode::TracesOnly,
                118.0,
                26.0,
                palette,
            )
            .clicked()
            {
                st.mode = SmartRemovalMode::TracesOnly;
            }
        });

        // Filter tabs + quick select
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            for (idx, lbl) in [
                (0u8, tr(lang, "Все", "All")),
                (1u8, tr(lang, "Файлы", "Files")),
                (2u8, tr(lang, "Реестр", "Registry")),
                (3u8, tr(lang, "Службы/задачи", "Svc/Tasks")),
            ] {
                if styled_pill_toggle(ui, lbl, st.filter_tab == idx, 64.0, 24.0, palette).clicked() {
                    st.filter_tab = idx;
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if styled_btn(
                    ui,
                    tr(lang, "Снять", "Clear"),
                    62.0,
                    24.0,
                    palette.bg_elevated,
                    palette.border,
                    palette.text_secondary,
                    10.8,
                    true,
                )
                .clicked()
                {
                    st.checked_ids.clear();
                }
                if styled_btn(
                    ui,
                    tr(lang, "Все", "All"),
                    50.0,
                    24.0,
                    palette.bg_elevated,
                    palette.border,
                    palette.text_secondary,
                    10.8,
                    true,
                )
                .clicked()
                {
                    st.checked_ids = plan.items.iter().map(|i| i.id.clone()).collect();
                }
                if styled_btn(
                    ui,
                    tr(lang, "Высокая", "High"),
                    72.0,
                    24.0,
                    palette.bg_elevated,
                    palette.border,
                    palette.text_secondary,
                    10.8,
                    true,
                )
                .clicked()
                {
                    st.checked_ids = plan
                        .items
                        .iter()
                        .filter(|i| i.confidence == TraceConfidence::High)
                        .map(|i| i.id.clone())
                        .collect();
                }
            });
        });

        ui.add_space(6.0);
        let list_h = (ui.available_height() - 48.0).max(120.0);
        let filtered: Vec<&crate::uninstaller::traces::TraceItem> = plan
            .items
            .iter()
            .filter(|it| match st.filter_tab {
                1 => matches!(it.kind, TraceKind::Folder | TraceKind::File | TraceKind::Shortcut),
                2 => it.is_registry(),
                3 => matches!(it.kind, TraceKind::Service | TraceKind::ScheduledTask),
                _ => true,
            })
            .collect();

        egui::Frame::new()
            .fill(palette.bg_canvas)
            .stroke(Stroke::new(1.0_f32, palette.border_subtle))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(6))
            .show(ui, |ui| {
                let lw = ui.available_width();
                egui::ScrollArea::vertical()
                    .id_salt("smart_uninstall_items")
                    .max_height(list_h)
                    .show_rows(ui, 36.0, filtered.len(), |ui, range| {
                        for idx in range {
                            let it = filtered[idx];
                            let disabled = st.mode == SmartRemovalMode::TracesOnly
                                && it.id == "SMART_PRIMARY";
                            let mut checked = !disabled && st.checked_ids.contains(&it.id);
                            let (rr, resp) = ui.allocate_exact_size(
                                egui::vec2(lw, 34.0),
                                if disabled {
                                    egui::Sense::hover()
                                } else {
                                    egui::Sense::click()
                                },
                            );
                            if !disabled && resp.hovered() {
                                ui.painter().rect_filled(
                                    rr,
                                    CornerRadius::same(5),
                                    palette.bg_row_hover,
                                );
                            }
                            let cb_r = Rect::from_center_size(
                                egui::pos2(rr.left() + 14.0, rr.center().y),
                                egui::vec2(16.0, 16.0),
                            );
                            icons::paint_checkbox(
                                ui.painter(),
                                cb_r.center(),
                                checked,
                                !disabled,
                                if resp.hovered() && !disabled { 1.0 } else { 0.0 },
                                palette,
                            );
                            let conf_col = match it.confidence {
                                TraceConfidence::High => palette.success,
                                TraceConfidence::Medium => palette.warning,
                                TraceConfidence::Low => palette.text_muted,
                            };
                            icons::paint_risk_dot(
                                ui.painter(),
                                egui::pos2(rr.left() + 34.0, rr.top() + 11.0),
                                conf_col,
                            );
                            let sz_txt = if it.size_bytes > 0 {
                                format_size_unit(it.size_bytes, size_unit, lang)
                            } else {
                                String::new()
                            };
                            let sz_w = if sz_txt.is_empty() { 0.0 } else { 72.0 };
                            let path_g = layout_single_line_ellipsis(
                                ui.painter(),
                                &it.path,
                                font_semibold(11.1),
                                if disabled {
                                    palette.text_muted
                                } else {
                                    palette.text_primary
                                },
                                (rr.width() - 52.0 - sz_w).max(80.0),
                            );
                            let rsn_g = layout_single_line_ellipsis(
                                ui.painter(),
                                &format!("{} • {}", it.confidence.label(lang), it.reason(lang)),
                                font_regular(10.0),
                                palette.text_muted,
                                (rr.width() - 52.0 - sz_w).max(80.0),
                            );
                            ui.painter().galley(
                                egui::pos2(rr.left() + 44.0, rr.top() + 3.0),
                                path_g,
                                palette.text_primary,
                            );
                            ui.painter().galley(
                                egui::pos2(rr.left() + 44.0, rr.top() + 19.0),
                                rsn_g,
                                palette.text_muted,
                            );
                            if !sz_txt.is_empty() {
                                ui.painter().text(
                                    egui::pos2(rr.right() - 8.0, rr.center().y),
                                    egui::Align2::RIGHT_CENTER,
                                    sz_txt,
                                    font_regular(10.8),
                                    palette.text_secondary,
                                );
                            }
                            let resp = resp.on_hover_text(&it.path);
                            if !disabled && resp.clicked() {
                                checked = !checked;
                                if checked {
                                    st.checked_ids.insert(it.id.clone());
                                } else {
                                    st.checked_ids.remove(&it.id);
                                }
                            }
                        }
                    });
            });

        ui.add_space(10.0);
        let sel_count = st
            .checked_ids
            .iter()
            .filter(|id| !(st.mode == SmartRemovalMode::TracesOnly && id.as_str() == "SMART_PRIMARY"))
            .count();
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(match lang {
                    Language::Ru => format!("Отмечено элементов: {sel_count} (файлы → в Корзину, реестр → с бэкапом)"),
                    Language::En => format!("Selected items: {sel_count} (files → Recycle Bin, registry backed up)"),
                })
                .font(font_regular(11.0))
                .color(palette.text_muted),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if styled_btn(
                    ui,
                    tr(lang, "Выполнить удаление", "Run Smart Uninstall"),
                    166.0,
                    30.0,
                    if sel_count > 0 {
                        palette.danger
                    } else {
                        palette.bg_elevated
                    },
                    if sel_count > 0 {
                        palette.danger
                    } else {
                        palette.border
                    },
                    Color32::WHITE,
                    12.0,
                    sel_count > 0,
                )
                .clicked()
                {
                    exec_req = true;
                }
                if styled_btn(
                    ui,
                    tr(lang, "Закрыть", "Close"),
                    96.0,
                    30.0,
                    palette.bg_elevated,
                    palette.border,
                    palette.text_primary,
                    12.0,
                    true,
                )
                .clicked()
                {
                    close_req = true;
                }
            });
        });
    });

    if exec_req {
        app.disk.execute_smart_uninstall_modal(lang, ctx);
    } else if close_req || !is_open {
        app.disk.smart_modal = None;
    }
}
