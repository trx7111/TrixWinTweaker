use std::path::PathBuf;
use std::sync::Arc;

use eframe::egui::{self, Color32, CornerRadius, Margin, Rect, RichText, Stroke, StrokeKind};

use crate::i18n::{format_bytes_lang, tr, Language};
use crate::theme::{font_bold, font_regular, font_semibold, lerp_color, ThemePalette};
use crate::tweaks::cleanup::open_folder_in_explorer;
use crate::tweaks::{
    CleanupPreset, CleanupSection, RiskLevel, Tweak, TweakCategory, TweakMetadata, TweakStatus,
};
use crate::ui::{icons, layout_single_line_ellipsis, HoverInfo, TrixApp};

const PURPLE_ALL_SELECT: Color32 = Color32::from_rgb(155, 89, 255);

fn matches_query(
    query: &str,
    name_ru: &str,
    name_en: &str,
    desc_ru: &str,
    desc_en: &str,
    extra: &str,
) -> bool {
    if query.is_empty() {
        return true;
    }
    name_ru.to_lowercase().contains(query)
        || name_en.to_lowercase().contains(query)
        || desc_ru.to_lowercase().contains(query)
        || desc_en.to_lowercase().contains(query)
        || extra.to_lowercase().contains(query)
}

fn paint_row_bg(
    painter: &egui::Painter,
    rect: Rect,
    hover_t: f32,
    selected: bool,
    palette: ThemePalette,
) {
    let base = if selected {
        palette.bg_row_selected
    } else {
        Color32::TRANSPARENT
    };
    let fill = lerp_color(base, palette.bg_row_hover, hover_t);
    if fill.a() > 0 {
        painter.rect_filled(rect, CornerRadius::same(7), fill);
    }
}

fn paint_hairline_divider(ui: &mut egui::Ui, palette: ThemePalette) {
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter().line_segment(
        [
            egui::pos2(rect.left() + 10.0, rect.center().y),
            egui::pos2(rect.right() - 10.0, rect.center().y),
        ],
        Stroke::new(1.0_f32, palette.border_subtle),
    );
}

fn is_meta_visible(app: &TrixApp, meta: &TweakMetadata, query: &str) -> bool {
    if meta.hide_when_unavailable {
        match app.statuses.get(meta.id) {
            None | Some(TweakStatus::Unavailable(_)) => return false,
            _ => {}
        }
    }
    let p = meta
        .folder_path
        .as_ref()
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_default();
    matches_query(
        query,
        meta.name,
        meta.name_en,
        meta.description,
        meta.description_en,
        &p,
    )
}

fn risk_sort_rank(risk: RiskLevel) -> u8 {
    match risk {
        RiskLevel::Safe => 0,
        RiskLevel::Caution => 1,
        RiskLevel::Danger => 2,
    }
}

fn cleanable_sort_bytes_and_count(app: &TrixApp, id: &'static str) -> (u64, usize) {
    match app.statuses.get(id) {
        Some(TweakStatus::Cleanable { bytes, files }) => (*bytes, *files),
        Some(TweakStatus::ShortcutsCleanable { bytes, count, .. })
        | Some(TweakStatus::RegistryCleanable { bytes, count, .. }) => (*bytes, *count),
        Some(TweakStatus::SystemAction(_)) => (0, 1),
        _ => (0, 0),
    }
}

fn sort_section_ids(app: &TrixApp, ids: &mut [&'static str]) {
    let order_pos: std::collections::HashMap<&'static str, usize> = app
        .ordered_tweak_ids()
        .iter()
        .copied()
        .enumerate()
        .map(|(i, id)| (id, i))
        .collect();
    ids.sort_by_key(|&id| {
        let (bytes, count) = cleanable_sort_bytes_and_count(app, id);
        let risk = app
            .meta_cache
            .get(id)
            .map(|m| risk_sort_rank(m.risk))
            .unwrap_or(9);
        let pos = order_pos.get(id).copied().unwrap_or(usize::MAX);
        (
            std::cmp::Reverse(bytes),
            std::cmp::Reverse(count),
            risk,
            pos,
        )
    });
}

fn render_preset_pills(
    app: &mut TrixApp,
    ui: &mut egui::Ui,
    rect: Rect,
    palette: ThemePalette,
    lang: Language,
    next_hovered: &mut Option<HoverInfo>,
) {
    let r = CornerRadius::same(8);
    ui.painter().rect_filled(rect, r, palette.bg_card);
    ui.painter().rect_stroke(
        rect,
        r,
        Stroke::new(1.0_f32, palette.border),
        StrokeKind::Inside,
    );

    let presets = [
        (
            CleanupPreset::Safe,
            tr(lang, "Безопасный", "Safe"),
            palette.accent,
        ),
        (
            CleanupPreset::Standard,
            tr(lang, "Стандартный", "Standard"),
            palette.accent,
        ),
        (
            CleanupPreset::Aggressive,
            tr(lang, "Агрессивный", "Aggressive"),
            PURPLE_ALL_SELECT,
        ),
    ];

    let can_click = !app.is_applying;
    let inner = rect.shrink(2.0);
    let seg_w = inner.width() / 3.0;
    for (idx, (preset, label, active_col)) in presets.iter().enumerate() {
        let seg_rect = Rect::from_min_max(
            egui::pos2(inner.left() + seg_w * idx as f32, inner.top()),
            egui::pos2(
                if idx == 2 {
                    inner.right()
                } else {
                    inner.left() + seg_w * (idx + 1) as f32
                },
                inner.bottom(),
            ),
        );
        let is_active = app.active_cleanup_preset == Some(*preset);
        let resp = ui.interact(
            seg_rect,
            ui.make_persistent_id(("cleanup_preset_btn", idx)),
            if can_click {
                egui::Sense::click()
            } else {
                egui::Sense::hover()
            },
        );
        let resp = if can_click {
            resp.on_hover_cursor(egui::CursorIcon::PointingHand)
        } else {
            resp
        };
        let hov_t = ui.ctx().animate_bool_with_time(
            ui.make_persistent_id(("cleanup_preset_hov", idx)),
            can_click && resp.hovered(),
            0.10,
        );
        if is_active {
            ui.painter()
                .rect_filled(seg_rect, CornerRadius::same(6), *active_col);
        } else if hov_t > 0.01 {
            ui.painter().rect_filled(
                seg_rect,
                CornerRadius::same(6),
                lerp_color(Color32::TRANSPARENT, palette.bg_row_hover, hov_t),
            );
        }
        let text_col = if is_active {
            if *preset == CleanupPreset::Aggressive {
                Color32::WHITE
            } else {
                palette.accent_fg()
            }
        } else if can_click {
            lerp_color(palette.text_secondary, palette.text_primary, hov_t)
        } else {
            palette.text_muted
        };
        let galley = layout_single_line_ellipsis(
            ui.painter(),
            label,
            font_semibold(12.0),
            text_col,
            seg_rect.width() - 8.0,
        );
        ui.painter().galley(
            egui::pos2(
                seg_rect.center().x - galley.size().x * 0.5,
                seg_rect.center().y - galley.size().y * 0.5,
            ),
            galley,
            text_col,
        );

        if resp.hovered() {
            let est_bytes = app.cleanup_preset_bytes(*preset);
            let est_s = format_bytes_lang(est_bytes, lang);
            let (title, desc, warn, risk) = match preset {
                CleanupPreset::Safe => (
                    tr(lang, "Пресет: Безопасный", "Preset: Safe"),
                    tr(
                        lang,
                        "Отмечает проверенный базовый набор (Temp, кэш обновлений, шейдеры, базовые кэши браузеров и программ, DNS). Без риска для входов, проектов и системы.",
                        "Selects the proven baseline set (Temp, update cache, shaders, basic browser/app caches, DNS). Zero risk to logins, projects, or Windows.",
                    ),
                    None,
                    RiskLevel::Safe,
                ),
                CleanupPreset::Standard => (
                    tr(lang, "Пресет: Стандартный", "Preset: Standard"),
                    tr(
                        lang,
                        "Включает всё из «Безопасного» плюс глубокие безопасные цели Winapp2 и Winsys (ServiceProfiles Temp, NVIDIA App ota-artifacts, Developer Tools, CentBrowser, мультимедиа, Adobe, игры и логи).",
                        "Includes everything in Safe plus deep safe Winapp2/Winsys targets (ServiceProfiles Temp, NVIDIA App ota-artifacts, Developer Tools, CentBrowser, multimedia, Adobe, games, and logs).",
                    ),
                    Some(tr(
                        lang,
                        "Опасные и осторожные пункты (Package Cache, точки восстановления, Корзина, веса ИИ-моделей) НЕ выбираются.",
                        "Caution and high-risk items (Package Cache, Restore Points, Recycle Bin, AI weights) are NOT selected.",
                    )),
                    RiskLevel::Safe,
                ),
                CleanupPreset::Aggressive => (
                    tr(lang, "Пресет: Агрессивный", "Preset: Aggressive"),
                    tr(
                        lang,
                        "Отмечает ВСЕ доступные пункты чистки, включая осторожные (Корзина, Prefetch, WinSxS, реестр, кэш ИИ-моделей) и высокий риск (Package Cache, Windows.old, точки восстановления).",
                        "Selects ALL available cleanup items including caution (Recycle Bin, Prefetch, WinSxS, registry, AI weights) and high-risk items (Package Cache, Windows.old, Restore Points).",
                    ),
                    Some(tr(
                        lang,
                        "Перед применением красных пунктов обязательно появится окно подтверждения.",
                        "High-risk items always ask for confirmation before running.",
                    )),
                    RiskLevel::Danger,
                ),
            };
            let detail = match lang {
                Language::Ru => format!("Оценка по текущему скану: ~{est_s}"),
                Language::En => format!("Estimated from current scan: ~{est_s}"),
            };
            *next_hovered = Some(HoverInfo {
                title: title.to_string(),
                description: desc.to_string(),
                warning: warn.map(str::to_string),
                risk,
                detail: Some(detail),
            });
        }
        if can_click && resp.clicked() {
            app.apply_cleanup_preset(*preset);
        }
    }
}

fn section_bytes(app: &TrixApp, ids: &[&'static str]) -> u64 {
    ids.iter()
        .filter_map(|id| match app.statuses.get(id) {
            Some(TweakStatus::Cleanable { bytes, .. })
            | Some(TweakStatus::ShortcutsCleanable { bytes, .. }) => Some(*bytes),
            _ => None,
        })
        .sum()
}

fn hover_info_for_tweak(
    meta: &TweakMetadata,
    status: Option<&TweakStatus>,
    lang: Language,
    extra_action: Option<&str>,
) -> HoverInfo {
    let mut detail_parts: Vec<String> = Vec::new();
    if let Some(action) = extra_action {
        detail_parts.push(action.to_string());
    }
    match status {
        Some(TweakStatus::Cleanable { bytes, files }) if *files > 0 || *bytes > 0 => {
            let size_s = format_bytes_lang(*bytes, lang);
            let line = if *files > 0 {
                match lang {
                    Language::Ru => format!("Найдено: {size_s} ({files} шт.)"),
                    Language::En => format!("Found: {size_s} ({files} items)"),
                }
            } else {
                match lang {
                    Language::Ru => format!("Найдено: {size_s}"),
                    Language::En => format!("Found: {size_s}"),
                }
            };
            detail_parts.push(line);
        }
        Some(TweakStatus::RegistryCleanable {
            bytes,
            count,
            samples,
        })
        | Some(TweakStatus::ShortcutsCleanable {
            bytes,
            count,
            samples,
        }) => {
            if *count > 0 {
                let size_s = format_bytes_lang(*bytes, lang);
                let line = match lang {
                    Language::Ru => format!("Найдено: {count} шт. (~{size_s})"),
                    Language::En => format!("Found: {count} entries (~{size_s})"),
                };
                detail_parts.push(line);
                if !samples.is_empty() {
                    let hdr = tr(lang, "Примеры:", "Examples:");
                    let mut sample_block = String::from(hdr);
                    for s in samples {
                        sample_block.push_str("\n• ");
                        sample_block.push_str(s);
                    }
                    detail_parts.push(sample_block);
                }
            }
        }
        _ => {}
    }
    if let Some(ref p) = meta.folder_path {
        let s = p.to_string_lossy();
        if !s.starts_with("shell:") && !s.is_empty() {
            detail_parts.push(s.into_owned());
        }
    }

    HoverInfo {
        title: meta.localized_name(lang).to_string(),
        description: meta.localized_description(lang).to_string(),
        warning: meta.localized_warning(lang).map(str::to_string),
        risk: meta.risk,
        detail: if detail_parts.is_empty() {
            None
        } else {
            Some(detail_parts.join("\n\n"))
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn render_cleanup_section_card(
    app: &mut TrixApp,
    ui: &mut egui::Ui,
    palette: ThemePalette,
    lang: Language,
    section_id: &str,
    title: &str,
    empty_note: &str,
    show_count_in_title: bool,
    is_open: &mut bool,
    all_section_ids: &[&'static str],
    visible_ids: &[&'static str],
    open_folder_target: &mut Option<PathBuf>,
    quick_clean_target: &mut Option<&'static str>,
    inspect_reg_target: &mut Option<&'static str>,
    next_hovered: &mut Option<HoverInfo>,
) {
    let total_section_bytes = section_bytes(app, visible_ids);

    egui::Frame::new()
        .fill(palette.bg_card)
        .stroke(Stroke::new(1.0_f32, palette.border_subtle))
        .corner_radius(CornerRadius::same(11))
        .inner_margin(Margin::symmetric(14, 12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());

            let safe_ids: Vec<&'static str> = all_section_ids
                .iter()
                .copied()
                .filter(|id| {
                    let Some(m) = app.meta_cache.get(id) else {
                        return false;
                    };
                    m.safe_for_select_all
                        && !matches!(app.statuses.get(id), Some(TweakStatus::Unavailable(_)))
                        && !(m.hide_when_unavailable && !app.statuses.contains_key(id))
                })
                .collect();

            let all_selectable_ids: Vec<&'static str> = all_section_ids
                .iter()
                .copied()
                .filter(|id| {
                    let Some(m) = app.meta_cache.get(id) else {
                        return false;
                    };
                    !matches!(app.statuses.get(id), Some(TweakStatus::Unavailable(_)))
                        && !(m.hide_when_unavailable && !app.statuses.contains_key(id))
                })
                .collect();

            let is_purple = !all_selectable_ids.is_empty()
                && all_selectable_ids.len() > safe_ids.len()
                && all_selectable_ids.iter().all(|id| app.selected.contains(id));
            let is_blue = !is_purple
                && !safe_ids.is_empty()
                && safe_ids.iter().all(|id| app.selected.contains(id));

            // Collapsible card header
            let hdr_w = ui.available_width();
            let (hdr_rect, _) =
                ui.allocate_exact_size(egui::vec2(hdr_w, 28.0), egui::Sense::hover());

            let sa_text = tr(lang, "Выбрать всё", "Select all");
            let sa_galley = ui.painter().layout_no_wrap(
                sa_text.to_owned(),
                font_regular(12.5),
                palette.text_secondary,
            );
            let sa_w = sa_galley.size().x + 30.0;
            let sa_rect = Rect::from_min_max(
                egui::pos2(hdr_rect.right() - sa_w, hdr_rect.top()),
                hdr_rect.max,
            );
            let toggle_rect = Rect::from_min_max(
                hdr_rect.min,
                egui::pos2(sa_rect.left() - 10.0, hdr_rect.max.y),
            );

            let toggle_resp = ui
                .interact(
                    toggle_rect,
                    ui.make_persistent_id(("sec_toggle", section_id)),
                    egui::Sense::click(),
                )
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            if toggle_resp.clicked() {
                *is_open = !*is_open;
            }

            icons::paint_chevron(
                ui.painter(),
                egui::pos2(toggle_rect.left() + 8.0, toggle_rect.center().y),
                *is_open,
                palette.text_muted,
            );

            let count_part = if show_count_in_title && !visible_ids.is_empty() {
                format!(" ({})", visible_ids.len())
            } else {
                String::new()
            };
            let title_full = format!("{title}{count_part}");
            let title_galley = ui.painter().layout_no_wrap(
                title_full,
                font_semibold(13.5),
                palette.text_primary,
            );
            let title_w = title_galley.size().x;
            ui.painter().galley(
                egui::pos2(
                    toggle_rect.left() + 24.0,
                    toggle_rect.center().y - title_galley.size().y * 0.5,
                ),
                title_galley,
                palette.text_primary,
            );

            if total_section_bytes > 0 {
                let bytes_label = format_bytes_lang(total_section_bytes, lang);
                ui.painter().text(
                    egui::pos2(toggle_rect.left() + 24.0 + title_w + 10.0, toggle_rect.center().y),
                    egui::Align2::LEFT_CENTER,
                    bytes_label,
                    font_semibold(12.0),
                    palette.accent_hover,
                );
            }

            // Select All square checkbox (LMB: safe -> blue; RMB: all incl. caution/danger -> purple!)
            let select_all_enabled = !app.is_applying && !all_selectable_ids.is_empty();
            let sa_resp = ui.interact(
                sa_rect,
                ui.make_persistent_id(("sec_sa", section_id)),
                if select_all_enabled {
                    egui::Sense::click()
                } else {
                    egui::Sense::hover()
                },
            );
            let sa_hov_t = ui.ctx().animate_bool_with_time(
                ui.make_persistent_id(("sec_sa_hov", section_id)),
                sa_resp.hovered(),
                0.10,
            );
            icons::paint_checkbox_colored(
                ui.painter(),
                egui::pos2(sa_rect.right() - 10.0, sa_rect.center().y),
                is_blue || is_purple,
                select_all_enabled,
                sa_hov_t,
                palette,
                if is_purple {
                    Some(PURPLE_ALL_SELECT)
                } else {
                    None
                },
            );
            let sa_label_col = if select_all_enabled {
                lerp_color(palette.text_secondary, palette.text_primary, sa_hov_t)
            } else {
                palette.text_muted
            };
            ui.painter().galley(
                egui::pos2(
                    sa_rect.left() + 2.0,
                    sa_rect.center().y - sa_galley.size().y * 0.5,
                ),
                sa_galley,
                sa_label_col,
            );
            let sa_resp = if select_all_enabled {
                sa_resp.on_hover_cursor(egui::CursorIcon::PointingHand)
            } else {
                sa_resp
            };
            if sa_resp.hovered() {
                *next_hovered = Some(HoverInfo {
                    title: tr(lang, "Выбрать все пункты", "Select all items").to_string(),
                    description: tr(
                        lang,
                        "ЛКМ — отметить только безопасные пункты (голубая галочка).\nПКМ — отметить абсолютно все пункты раздела, включая осторожные и опасные (фиолетовая галочка).",
                        "Left-click — select only safe items (blue checkmark).\nRight-click — select ALL items in this section, including caution and high-risk ones (purple checkmark).",
                    )
                    .to_string(),
                    warning: Some(
                        tr(
                            lang,
                            "Перед применением красных пунктов всё равно откроется окно подтверждения.",
                            "High-risk items still ask for confirmation before applying.",
                        )
                        .to_string(),
                    ),
                    risk: if is_purple {
                        RiskLevel::Danger
                    } else {
                        RiskLevel::Safe
                    },
                    detail: None,
                });
            }
            if select_all_enabled && sa_resp.secondary_clicked() {
                app.active_cleanup_preset = None;
                if is_purple {
                    for id in all_selectable_ids {
                        app.selected.remove(id);
                    }
                } else {
                    for id in all_selectable_ids {
                        app.selected.insert(id);
                    }
                }
            } else if select_all_enabled && sa_resp.clicked() {
                app.active_cleanup_preset = None;
                if is_purple || is_blue {
                    for id in all_selectable_ids {
                        app.selected.remove(id);
                    }
                } else {
                    for id in safe_ids {
                        app.selected.insert(id);
                    }
                }
            }

            if !*is_open {
                return;
            }

            ui.add_space(6.0);
            paint_hairline_divider(ui, palette);
            ui.add_space(4.0);

            if visible_ids.is_empty() {
                ui.add_space(6.0);
                ui.label(
                    RichText::new(empty_note)
                        .font(font_regular(12.5))
                        .color(palette.text_muted),
                );
                return;
            }

            for (idx, &id) in visible_ids.iter().enumerate() {
                render_cleanup_row(
                    app,
                    ui,
                    palette,
                    lang,
                    id,
                    open_folder_target,
                    quick_clean_target,
                    inspect_reg_target,
                    next_hovered,
                );
                if idx + 1 < visible_ids.len() {
                    paint_hairline_divider(ui, palette);
                }
            }
        });
}

#[allow(clippy::too_many_arguments)]
fn render_cleanup_row(
    app: &mut TrixApp,
    ui: &mut egui::Ui,
    palette: ThemePalette,
    lang: Language,
    id: &'static str,
    open_folder_target: &mut Option<PathBuf>,
    quick_clean_target: &mut Option<&'static str>,
    inspect_reg_target: &mut Option<&'static str>,
    next_hovered: &mut Option<HoverInfo>,
) {
    let Some(meta) = app.cached_meta(id).cloned() else {
        return;
    };
    let status = app.statuses.get(id).cloned();
    let is_unavailable = matches!(status, Some(TweakStatus::Unavailable(_)));
    let can_toggle = !is_unavailable && !app.is_applying;
    let is_checked = app.selected.contains(id);
    let folder_path_buf = meta.folder_path.clone();
    let folder_str = folder_path_buf
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();

    let display_sub = if folder_str == "shell:RecycleBinFolder" {
        tr(
            lang,
            "Корзина на всех локальных дисках",
            "Recycle Bin across all local drives",
        )
        .to_string()
    } else if id == "cleanup_winsxs_dism" {
        tr(
            lang,
            "Официальный обработчик Очистки диска (Update Cleanup / WinSxS)",
            "Official Disk Cleanup handler (Update Cleanup / WinSxS)",
        )
        .to_string()
    } else if id == "cleanup_driver_packages" {
        tr(
            lang,
            "Устаревшие пакеты драйверов (Очистка диска Windows)",
            "Superseded device driver packages (Windows Disk Cleanup)",
        )
        .to_string()
    } else if id == "cleanup_language_packs" {
        tr(
            lang,
            "Файлы языковых ресурсов (Очистка диска Windows)",
            "Unused language resource files (Windows Disk Cleanup)",
        )
        .to_string()
    } else if id == "cleanup_windows_misc_caches" {
        tr(
            lang,
            "ChkDsk, Active Setup, диагностика и синхронизация (cleanmgr)",
            "ChkDsk, Active Setup, diagnostics & sync (cleanmgr)",
        )
        .to_string()
    } else if id == "cleanup_windows_old" && folder_str.is_empty() {
        tr(
            lang,
            "Windows.old / $WINDOWS.~BT / ESD (Очистка диска Windows)",
            "Windows.old / $WINDOWS.~BT / ESD (Windows Disk Cleanup)",
        )
        .to_string()
    } else if id == "cleanup_dns_cache" {
        tr(
            lang,
            "Сброс системного DNS-кэша (ipconfig /flushdns)",
            "Flush system DNS resolver cache (ipconfig /flushdns)",
        )
        .to_string()
    } else if id == "cleanup_event_logs" {
        tr(
            lang,
            "Очистка журналов событий (wevtutil)",
            "Clear Windows event logs (wevtutil)",
        )
        .to_string()
    } else if id == "cleanup_restore_points" {
        tr(
            lang,
            "Теневые копии системного диска (vssadmin)",
            "System drive Volume Shadow Copies (vssadmin)",
        )
        .to_string()
    } else if id == "cleanup_broken_shortcuts" {
        tr(
            lang,
            "Рабочий стол, меню «Пуск», Recent, SendTo (.lnk)",
            "Desktop, Start Menu, Recent, SendTo (.lnk)",
        )
        .to_string()
    } else if id == "reg_invalid_paths_user" {
        tr(
            lang,
            "HKCU: App Paths, Run / RunOnce, Uninstall",
            "HKCU: App Paths, Run / RunOnce, Uninstall",
        )
        .to_string()
    } else if id == "reg_deep_paths_cache" {
        tr(
            lang,
            "HKCU: MuiCache, AppCompatFlags (Store / Layers)",
            "HKCU: MuiCache, AppCompatFlags (Store / Layers)",
        )
        .to_string()
    } else if id == "reg_invalid_objects" {
        tr(
            lang,
            "HKCU / HKLM: FeatureUsage, SharedDLLs, MRU, OpenWith, Software",
            "HKCU / HKLM: FeatureUsage, SharedDLLs, MRU, OpenWith, Software",
        )
        .to_string()
    } else if id == "reg_invalid_paths_all_users" {
        tr(
            lang,
            "HKLM: App Paths, Run / RunOnce, Uninstall (64/32-bit)",
            "HKLM: App Paths, Run / RunOnce, Uninstall (64/32-bit)",
        )
        .to_string()
    } else if id == "reg_firewall_rules" {
        tr(
            lang,
            "HKLM\\SYSTEM\\CurrentControlSet: FirewallRules",
            "HKLM\\SYSTEM\\CurrentControlSet: FirewallRules",
        )
        .to_string()
    } else if id == "reg_invalid_com_activex" {
        tr(
            lang,
            "HKCR\\CLSID: InprocServer32 / LocalServer32",
            "HKCR\\CLSID: InprocServer32 / LocalServer32",
        )
        .to_string()
    } else if id == "reg_invalid_doc_types" {
        tr(
            lang,
            "HKCR: ассоциации файлов (shell\\open\\command)",
            "HKCR: file associations (shell\\open\\command)",
        )
        .to_string()
    } else if id == "reg_explorer_app_mru" {
        tr(
            lang,
            "HKCU: RunMRU, TypedPaths, WordWheelQuery, 7-Zip, WinRAR, Direct3D, RegEdit",
            "HKCU: RunMRU, TypedPaths, WordWheelQuery, 7-Zip, WinRAR, Direct3D, RegEdit",
        )
        .to_string()
    } else if id == "reg_fonts_sounds_shellex" {
        tr(
            lang,
            "HKLM/HKCU: Fonts, AppEvents (.wav), ShellEx ContextMenuHandlers",
            "HKLM/HKCU: Fonts, AppEvents (.wav), ShellEx ContextMenuHandlers",
        )
        .to_string()
    } else if id == "winapp_vs_packages" {
        tr(
            lang,
            "C:\\ProgramData\\Microsoft\\VisualStudio\\Packages",
            "C:\\ProgramData\\Microsoft\\VisualStudio\\Packages",
        )
        .to_string()
    } else if id == "winapp_windows_storage_extra" {
        tr(
            lang,
            "Winsys: System32\\LogFiles, USOShared, Diagnosis, FontCache, VolumeCaches",
            "Winsys: System32\\LogFiles, USOShared, Diagnosis, FontCache, VolumeCaches",
        )
        .to_string()
    } else if id == "winapp_windows_webcache" {
        tr(
            lang,
            "Windows WebCache, CryptnetUrlCache, Edge WebView2",
            "Windows WebCache, CryptnetUrlCache, Edge WebView2",
        )
        .to_string()
    } else if id == "winapp_dev_tools" {
        tr(
            lang,
            "Gradle, npm/Yarn/pnpm, Cargo, pip/uv, NuGet, VS, JetBrains, Go",
            "Gradle, npm/Yarn/pnpm, Cargo, pip/uv, NuGet, VS, JetBrains, Go",
        )
        .to_string()
    } else if id == "winapp_nvidia_amd_drivers" {
        tr(
            lang,
            "NVIDIA App (ota-artifacts), Downloader, C:\\AMD, Intel",
            "NVIDIA App (ota-artifacts), Downloader, C:\\AMD, Intel",
        )
        .to_string()
    } else if id == "winapp_multimedia" {
        tr(
            lang,
            "CapCut Cache/CEF, OBS, VLC, Topaz, DaVinci, Movavi, WMP",
            "CapCut Cache/CEF, OBS, VLC, Topaz, DaVinci, Movavi, WMP",
        )
        .to_string()
    } else if id == "winapp_adobe" {
        tr(
            lang,
            "Media Cache, Peak Files, CameraRaw, Photoshop / UXP Logs",
            "Media Cache, Peak Files, CameraRaw, Photoshop / UXP Logs",
        )
        .to_string()
    } else if id == "winapp_games_extra" {
        tr(
            lang,
            "Steam extra, EA, Ubisoft, GOG, Riot, Rockstar, Overwolf, UE",
            "Steam extra, EA, Ubisoft, GOG, Riot, Rockstar, Overwolf, UE",
        )
        .to_string()
    } else if id == "winapp_utilities" {
        tr(
            lang,
            "Discord packages, UWP TempState, OneDrive, Office, Telegram, CEF",
            "Discord packages, UWP TempState, OneDrive, Office, Telegram, CEF",
        )
        .to_string()
    } else if id == "winapp_ai_models_cache" {
        tr(
            lang,
            "~/.cache/clip, ~/.cache/torch (codex-runtimes защищён)",
            "~/.cache/clip, ~/.cache/torch (codex-runtimes excluded)",
        )
        .to_string()
    } else {
        folder_str.clone()
    };

    let has_folder_btn = folder_path_buf.is_some();
    let has_inspect_btn = !is_unavailable;

    let row_w = ui.available_width();
    let row_h = 56.0;
    let (row_rect, _) = ui.allocate_exact_size(egui::vec2(row_w, row_h), egui::Sense::hover());

    // Right-aligned zones: [size badge] [folder icon?] [list/inspect icon?] [quick-clean icon] [checkbox]
    let cb_zone_w = 34.0;
    let cb_center = egui::pos2(row_rect.right() - 17.0, row_rect.center().y);
    let icon_sz = 28.0;
    let icon_gap = 6.0;

    let clean_btn_rect = Rect::from_min_size(
        egui::pos2(
            row_rect.right() - cb_zone_w - icon_sz - 4.0,
            row_rect.center().y - icon_sz * 0.5,
        ),
        egui::vec2(icon_sz, icon_sz),
    );

    let mut cursor_x = clean_btn_rect.left();
    let inspect_btn_rect = if has_inspect_btn {
        let r = Rect::from_min_size(
            egui::pos2(
                cursor_x - icon_gap - icon_sz,
                row_rect.center().y - icon_sz * 0.5,
            ),
            egui::vec2(icon_sz, icon_sz),
        );
        cursor_x = r.left();
        Some(r)
    } else {
        None
    };

    let folder_btn_rect = if has_folder_btn {
        let r = Rect::from_min_size(
            egui::pos2(
                cursor_x - icon_gap - icon_sz,
                row_rect.center().y - icon_sz * 0.5,
            ),
            egui::vec2(icon_sz, icon_sz),
        );
        cursor_x = r.left();
        Some(r)
    } else {
        None
    };
    let actions_left_x = cursor_x;

    let left_click_rect = Rect::from_min_max(
        row_rect.min,
        egui::pos2(actions_left_x - 6.0, row_rect.max.y),
    );
    let right_click_rect = Rect::from_min_max(
        egui::pos2(row_rect.right() - cb_zone_w, row_rect.min.y),
        row_rect.max,
    );

    let row_sense = if can_toggle {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    let left_resp = ui.interact(
        left_click_rect,
        ui.make_persistent_id(("row_left", id)),
        row_sense,
    );
    let right_resp = ui.interact(
        right_click_rect,
        ui.make_persistent_id(("row_right", id)),
        row_sense,
    );

    // Icon button interactions (registered before painting hover background so whole row lifts smoothly)
    let folder_resp = folder_btn_rect.map(|r| {
        let resp = ui.interact(
            r,
            ui.make_persistent_id(("row_folder_btn", id)),
            if !is_unavailable {
                egui::Sense::click()
            } else {
                egui::Sense::hover()
            },
        );
        if !is_unavailable {
            resp.on_hover_cursor(egui::CursorIcon::PointingHand)
        } else {
            resp
        }
    });

    let inspect_resp = inspect_btn_rect.map(|r| {
        ui.interact(
            r,
            ui.make_persistent_id(("row_inspect_btn", id)),
            egui::Sense::click(),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand)
    });

    let clean_resp = ui.interact(
        clean_btn_rect,
        ui.make_persistent_id(("row_clean_btn", id)),
        if can_toggle {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    let clean_resp = if can_toggle {
        clean_resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        clean_resp
    };

    let any_hovered = left_resp.hovered()
        || right_resp.hovered()
        || clean_resp.hovered()
        || folder_resp.as_ref().map(|r| r.hovered()).unwrap_or(false)
        || inspect_resp.as_ref().map(|r| r.hovered()).unwrap_or(false);

    let row_hov_t = ui
        .ctx()
        .animate_bool_with_time(ui.make_persistent_id(("row_hov_anim", id)), any_hovered, 0.10);
    paint_row_bg(ui.painter(), row_rect, row_hov_t, is_checked, palette);

    // Size / status badge (clean & uncluttered — exact count is in left info panel!)
    let (badge_text, badge_color) = match status.as_ref() {
        None => (
            if app.is_scanning {
                tr(lang, "Скан...", "Scan...").to_string()
            } else {
                "—".to_string()
            },
            palette.text_muted,
        ),
        Some(TweakStatus::Cleanable { bytes: 0, files: 0 }) => {
            if id == "cleanup_restore_points" {
                (
                    tr(lang, "Нет точек", "No points").to_string(),
                    palette.text_muted,
                )
            } else {
                (tr(lang, "Пусто", "Empty").to_string(), palette.text_muted)
            }
        }
        Some(TweakStatus::Cleanable { bytes, files }) => {
            if id == "cleanup_restore_points" {
                let size = format_bytes_lang(*bytes, lang);
                let unit = tr(lang, "точ.", "pts");
                (format!("{size} ({files} {unit})"), palette.danger)
            } else {
                (format_bytes_lang(*bytes, lang), palette.text_primary)
            }
        }
        Some(TweakStatus::ShortcutsCleanable { count: 0, .. }) => {
            (tr(lang, "Чисто", "Clean").to_string(), palette.text_muted)
        }
        Some(TweakStatus::ShortcutsCleanable { bytes, count, .. }) => {
            let size = format_bytes_lang(*bytes, lang);
            let unit = tr(lang, "шт.", "items");
            let active_count = app
                .broken_shortcuts_cache
                .iter()
                .filter(|s| !app.excluded_shortcut_keys.contains(&s.unique_key()))
                .count();
            if active_count < *count {
                (
                    format!("{active_count}/{count} {unit} • {size}"),
                    palette.text_primary,
                )
            } else {
                (format!("{count} {unit} • {size}"), palette.text_primary)
            }
        }
        Some(TweakStatus::RegistryCleanable { count: 0, .. }) => {
            (tr(lang, "Чисто", "Clean").to_string(), palette.text_muted)
        }
        Some(TweakStatus::RegistryCleanable { bytes, count, .. }) => {
            let size = format_bytes_lang(*bytes, lang);
            let unit = tr(lang, "шт.", "items");
            let active_count = app
                .reg_targets_cache
                .get(id)
                .map(|list| {
                    list.iter()
                        .filter(|t| !app.excluded_reg_keys.contains(&t.unique_key()))
                        .count()
                })
                .unwrap_or(*count);
            let col = if meta.risk == RiskLevel::Danger {
                palette.danger
            } else {
                palette.text_primary
            };
            if active_count < *count {
                (format!("{active_count}/{count} {unit} • {size}"), col)
            } else {
                (format!("{count} {unit} • {size}"), col)
            }
        }
        Some(TweakStatus::SystemAction("DISM")) => (
            tr(lang, "~1–3 мин.", "~1–3 min").to_string(),
            palette.accent_hover,
        ),
        Some(TweakStatus::SystemAction("DNS")) => (
            tr(lang, "Мгновенно", "Instant").to_string(),
            palette.accent_hover,
        ),
        Some(TweakStatus::SystemAction("EventLogs")) => {
            ("Event Viewer".to_string(), palette.accent_hover)
        }
        Some(TweakStatus::SystemAction(label)) => ((*label).to_string(), palette.accent_hover),
        Some(TweakStatus::Unavailable(reason)) => (reason.clone(), palette.text_muted),
        Some(TweakStatus::Applied) => (tr(lang, "Готово", "Done").to_string(), palette.success),
        Some(TweakStatus::NotApplied) => ("—".to_string(), palette.text_muted),
    };

    let badge_right_x = actions_left_x - 14.0;
    let badge_galley = ui
        .painter()
        .layout_no_wrap(badge_text, font_semibold(12.0), badge_color);
    let badge_left_x = badge_right_x - badge_galley.size().x;
    ui.painter().galley(
        egui::pos2(
            badge_left_x,
            row_rect.center().y - badge_galley.size().y * 0.5,
        ),
        badge_galley,
        badge_color,
    );

    // Title (Semibold 13.5) + neat colored risk dot + path subtitle (Regular 11.5)
    let text_left_x = row_rect.left() + 12.0;
    let max_text_w = (badge_left_x - text_left_x - 16.0).max(60.0);
    let has_dot = meta.risk != RiskLevel::Safe;
    let title_max_w = if has_dot {
        (max_text_w - 20.0).max(40.0)
    } else {
        max_text_w
    };

    let title_color = if is_unavailable {
        palette.text_muted
    } else {
        palette.text_primary
    };
    let title_galley = layout_single_line_ellipsis(
        ui.painter(),
        meta.localized_name(lang),
        font_semibold(13.5),
        title_color,
        title_max_w,
    );
    let title_size = title_galley.size();
    let title_pos = egui::pos2(text_left_x, row_rect.top() + 9.0);
    ui.painter().galley(title_pos, title_galley, title_color);

    if has_dot {
        let dot_color = match meta.risk {
            RiskLevel::Danger => palette.danger,
            RiskLevel::Caution => palette.warning,
            RiskLevel::Safe => palette.success,
        };
        let dot_center = egui::pos2(
            title_pos.x + title_size.x + 12.0,
            title_pos.y + title_size.y * 0.5 + 0.5,
        );
        icons::paint_risk_dot(ui.painter(), dot_center, dot_color);
    }

    let sub_galley = layout_single_line_ellipsis(
        ui.painter(),
        &display_sub,
        font_regular(11.5),
        palette.text_muted,
        max_text_w,
    );
    ui.painter().galley(
        egui::pos2(text_left_x, row_rect.top() + 31.0),
        sub_galley,
        palette.text_muted,
    );

    // Paint Folder icon button
    if let (Some(f_rect), Some(f_resp)) = (folder_btn_rect, folder_resp) {
        let f_hov_t = ui.ctx().animate_bool_with_time(
            ui.make_persistent_id(("f_btn_hov", id)),
            !is_unavailable && f_resp.hovered(),
            0.10,
        );
        let f_bg = lerp_color(palette.bg_elevated, palette.bg_card, 1.0 - f_hov_t);
        if f_hov_t > 0.01 || any_hovered {
            let alpha = ((0.45 + 0.55 * f_hov_t) * 255.0) as u8;
            ui.painter().rect_filled(
                f_rect,
                CornerRadius::same(6),
                Color32::from_rgba_unmultiplied(f_bg.r(), f_bg.g(), f_bg.b(), alpha),
            );
            ui.painter().rect_stroke(
                f_rect,
                CornerRadius::same(6),
                Stroke::new(
                    1.0_f32,
                    lerp_color(palette.border_subtle, palette.accent, f_hov_t),
                ),
                StrokeKind::Inside,
            );
        }
        let icon_col = if is_unavailable {
            palette.text_muted
        } else {
            lerp_color(palette.text_secondary, palette.accent_hover, f_hov_t)
        };
        icons::paint_folder_icon(ui.painter(), f_rect.center(), 14.0, icon_col);

        if f_resp.hovered() {
            let hint = if folder_str == "shell:RecycleBinFolder" {
                tr(lang, "Действие: открыть Корзину", "Action: open Recycle Bin")
            } else {
                tr(
                    lang,
                    "Действие: открыть папку в Проводнике",
                    "Action: open folder in Explorer",
                )
            };
            *next_hovered = Some(hover_info_for_tweak(&meta, status.as_ref(), lang, Some(hint)));
        }
        if !is_unavailable && f_resp.clicked() {
            *open_folder_target = folder_path_buf;
        }
    }

    // Paint Registry List/Inspect icon button
    if let (Some(i_rect), Some(i_resp)) = (inspect_btn_rect, inspect_resp) {
        let i_hov_t = ui.ctx().animate_bool_with_time(
            ui.make_persistent_id(("i_btn_hov", id)),
            i_resp.hovered(),
            0.10,
        );
        if i_hov_t > 0.01 || any_hovered {
            let i_bg = lerp_color(palette.bg_elevated, palette.bg_row_hover, i_hov_t);
            let alpha = ((0.45 + 0.55 * i_hov_t) * 255.0) as u8;
            ui.painter().rect_filled(
                i_rect,
                CornerRadius::same(6),
                Color32::from_rgba_unmultiplied(i_bg.r(), i_bg.g(), i_bg.b(), alpha),
            );
            ui.painter().rect_stroke(
                i_rect,
                CornerRadius::same(6),
                Stroke::new(
                    1.0_f32,
                    lerp_color(palette.border_subtle, palette.accent, i_hov_t),
                ),
                StrokeKind::Inside,
            );
        }
        let icon_col = lerp_color(palette.text_secondary, palette.accent_hover, i_hov_t);
        icons::paint_list_icon(ui.painter(), i_rect.center(), 14.0, icon_col);

        if i_resp.hovered() {
            let hint = tr(
                lang,
                "Действие: посмотреть список найденных файлов/записей и настроить исключения",
                "Action: inspect detected files/entries and configure exclusions",
            );
            *next_hovered = Some(hover_info_for_tweak(&meta, status.as_ref(), lang, Some(hint)));
        }
        if i_resp.clicked() {
            *inspect_reg_target = Some(id);
        }
    }

    // Paint Quick-Clean icon button
    let c_hov_t = ui.ctx().animate_bool_with_time(
        ui.make_persistent_id(("c_btn_hov", id)),
        can_toggle && clean_resp.hovered(),
        0.10,
    );
    if c_hov_t > 0.01 || any_hovered {
        let c_bg = if c_hov_t > 0.01 {
            Color32::from_rgba_unmultiplied(
                palette.accent.r(),
                palette.accent.g(),
                palette.accent.b(),
                (c_hov_t * 44.0) as u8,
            )
        } else {
            Color32::from_rgba_unmultiplied(
                palette.bg_elevated.r(),
                palette.bg_elevated.g(),
                palette.bg_elevated.b(),
                110,
            )
        };
        ui.painter()
            .rect_filled(clean_btn_rect, CornerRadius::same(6), c_bg);
        ui.painter().rect_stroke(
            clean_btn_rect,
            CornerRadius::same(6),
            Stroke::new(
                1.0_f32,
                lerp_color(palette.border_subtle, palette.accent, c_hov_t),
            ),
            StrokeKind::Inside,
        );
    }
    let clean_icon_col = if !can_toggle {
        palette.text_muted
    } else {
        lerp_color(palette.text_secondary, palette.accent_hover, c_hov_t)
    };
    icons::paint_clean_icon(ui.painter(), clean_btn_rect.center(), 14.0, clean_icon_col);

    if clean_resp.hovered() {
        let hint = tr(
            lang,
            "Действие: сразу применить только этот пункт",
            "Action: apply only this item right now",
        );
        *next_hovered = Some(hover_info_for_tweak(&meta, status.as_ref(), lang, Some(hint)));
    }
    if can_toggle && clean_resp.clicked() {
        *quick_clean_target = Some(id);
    }

    // Paint Checkbox
    icons::paint_checkbox(
        ui.painter(),
        cb_center,
        is_checked,
        can_toggle,
        row_hov_t,
        palette,
    );

    // Row click toggles checkbox; row hover populates left sidebar info panel
    let left_resp = if can_toggle {
        left_resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        left_resp
    };
    let right_resp = if can_toggle {
        right_resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        right_resp
    };

    if (left_resp.hovered() || right_resp.hovered()) && next_hovered.is_none() {
        *next_hovered = Some(hover_info_for_tweak(&meta, status.as_ref(), lang, None));
    }

    if can_toggle && (left_resp.clicked() || right_resp.clicked()) {
        app.active_cleanup_preset = None;
        if is_checked {
            app.selected.remove(id);
        } else {
            app.selected.insert(id);
        }
    }
}

pub fn render(
    app: &mut TrixApp,
    ui: &mut egui::Ui,
    palette: ThemePalette,
    next_hovered: &mut Option<HoverInfo>,
) {
    let lang = app.config.language;
    let query = app.search_query.trim().to_lowercase();

    // Partition tweak IDs by section using cached metadata (ZERO disk I/O per frame!)
    let mut system_all: Vec<&'static str> = Vec::new();
    let mut internet_all: Vec<&'static str> = Vec::new();
    let mut apps_all: Vec<&'static str> = Vec::new();
    let mut registry_all: Vec<&'static str> = Vec::new();
    let mut disk_all: Vec<(&'static str, Arc<dyn Tweak>)> = Vec::new();

    for &id in app.ordered_tweak_ids() {
        let Some(meta) = app.meta_cache.get(id) else {
            continue;
        };
        if meta.category != TweakCategory::Cleanup {
            continue;
        }
        match meta.section {
            CleanupSection::System => system_all.push(id),
            CleanupSection::Internet => internet_all.push(id),
            CleanupSection::AppsAndBrowsers => apps_all.push(id),
            CleanupSection::Registry => registry_all.push(id),
            CleanupSection::DiskOptimization => {
                if let Some(tw) = app.tweak_by_id(id) {
                    disk_all.push((id, tw));
                }
            }
        }
    }

    // Scan totals across all detected cleanable items
    let mut total_found_bytes: u64 = 0;
    let mut safe_found_bytes: u64 = 0;
    let mut standard_found_bytes: u64 = 0;
    let mut detected_apps_count: usize = 0;
    let mut detected_internet_count: usize = 0;
    let mut total_registry_count: usize = 0;
    for (id, meta) in &app.meta_cache {
        if meta.category != TweakCategory::Cleanup {
            continue;
        }
        match app.statuses.get(id) {
            Some(TweakStatus::Cleanable { bytes, .. }) => {
                total_found_bytes = total_found_bytes.saturating_add(*bytes);
                if meta.min_preset == CleanupPreset::Safe {
                    safe_found_bytes = safe_found_bytes.saturating_add(*bytes);
                }
                if matches!(meta.min_preset, CleanupPreset::Safe | CleanupPreset::Standard) {
                    standard_found_bytes = standard_found_bytes.saturating_add(*bytes);
                }
                if meta.section == CleanupSection::AppsAndBrowsers {
                    detected_apps_count += 1;
                }
                if meta.section == CleanupSection::Internet {
                    detected_internet_count += 1;
                }
            }
            Some(TweakStatus::ShortcutsCleanable { bytes, .. }) => {
                total_found_bytes = total_found_bytes.saturating_add(*bytes);
            }
            Some(TweakStatus::RegistryCleanable { bytes, count, .. }) => {
                total_found_bytes = total_found_bytes.saturating_add(*bytes);
                total_registry_count = total_registry_count.saturating_add(*count);
            }
            _ => {}
        }
    }

    let selected_tweak_count = app.selected.len();
    let selected_drive_count = app.selected_drives.len();
    let total_selected = selected_tweak_count + selected_drive_count;
    let selected_bytes: u64 = app
        .selected
        .iter()
        .filter_map(|id| match app.statuses.get(id) {
            Some(TweakStatus::Cleanable { bytes, .. })
            | Some(TweakStatus::ShortcutsCleanable { bytes, .. })
            | Some(TweakStatus::RegistryCleanable { bytes, .. }) => Some(*bytes),
            _ => None,
        })
        .sum();

    let mut trigger_rescan = false;

    // Clean Page Header: Title left + Preset segmented control + Scan button right (responsive wrap!)
    let avail_w = ui.available_width();
    let wrap_presets = avail_w < 540.0;
    let (hdr_rect, _) =
        ui.allocate_exact_size(egui::vec2(avail_w, 36.0), egui::Sense::hover());

    let scan_btn_w = if app.scan_progress.is_some() {
        164.0
    } else {
        96.0
    };
    let scan_btn_h = 30.0;
    let scan_btn_rect = Rect::from_min_size(
        egui::pos2(
            hdr_rect.right() - scan_btn_w,
            hdr_rect.center().y - scan_btn_h * 0.5,
        ),
        egui::vec2(scan_btn_w, scan_btn_h),
    );

    let preset_total_w = 294.0_f32.min((scan_btn_rect.left() - hdr_rect.left() - 120.0).max(240.0));

    ui.painter().text(
        egui::pos2(hdr_rect.left(), hdr_rect.center().y),
        egui::Align2::LEFT_CENTER,
        TweakCategory::Cleanup.title_for(lang),
        font_bold(26.0),
        palette.text_primary,
    );

    if !wrap_presets {
        let preset_rect = Rect::from_min_size(
            egui::pos2(
                scan_btn_rect.left() - 8.0 - preset_total_w,
                hdr_rect.center().y - scan_btn_h * 0.5,
            ),
            egui::vec2(preset_total_w, scan_btn_h),
        );
        render_preset_pills(app, ui, preset_rect, palette, lang, next_hovered);
    }

    // Scan button (fills with animated progress + sheen during scan, matching Apply button!)
    let can_scan = !app.is_scanning && !app.is_applying;
    if let Some(progress) = app.scan_progress.clone() {
        let target_frac = progress.fraction().max(0.08_f32);
        let smooth_frac = ui.ctx().animate_value_with_time(
            ui.make_persistent_id("scan_btn_progress"),
            target_frac,
            0.16,
        );
        let r = CornerRadius::same(8);
        ui.painter()
            .rect_filled(scan_btn_rect, r, palette.bg_elevated);

        let fill_w = (scan_btn_rect.width() * smooth_frac).clamp(8.0, scan_btn_rect.width());
        let fill_rect = Rect::from_min_size(
            scan_btn_rect.min,
            egui::vec2(fill_w, scan_btn_rect.height()),
        );
        ui.painter().rect_filled(fill_rect, r, palette.accent);

        let t = ui.ctx().input(|i| i.time);
        let cycle = (t * 0.90).fract() as f32;
        let sheen_w = (fill_w * 0.35).clamp(22.0, 62.0);
        let sheen_x = fill_rect.left() - sheen_w + (fill_w + sheen_w) * cycle;
        let sheen_rect = Rect::from_min_size(
            egui::pos2(sheen_x, fill_rect.top()),
            egui::vec2(sheen_w, fill_rect.height()),
        )
        .intersect(fill_rect);
        if sheen_rect.width() > 2.0 {
            ui.painter().rect_filled(
                sheen_rect,
                r,
                Color32::from_rgba_unmultiplied(255, 255, 255, 52),
            );
        }

        ui.painter().rect_stroke(
            scan_btn_rect,
            r,
            Stroke::new(1.0_f32, palette.accent_hover),
            StrokeKind::Inside,
        );

        let pct = progress.percent();
        let scan_label = format!(
            "{pct}% • {}",
            tr(lang, "Сканирую...", "Scanning...")
        );
        let scan_fg = palette.accent_fg();
        let label_galley = layout_single_line_ellipsis(
            ui.painter(),
            &scan_label,
            font_semibold(12.0),
            scan_fg,
            scan_btn_rect.width() - 14.0,
        );
        ui.painter().galley(
            egui::pos2(
                scan_btn_rect.center().x - label_galley.size().x * 0.5,
                scan_btn_rect.center().y - label_galley.size().y * 0.5,
            ),
            label_galley,
            scan_fg,
        );

        let scan_hov = ui.interact(
            scan_btn_rect,
            ui.make_persistent_id("hdr_smart_scan_btn"),
            egui::Sense::hover(),
        );
        if scan_hov.hovered() {
            let detail = match lang {
                Language::Ru => format!(
                    "Проверено {} из {}: {}",
                    progress.completed, progress.total, progress.current_label
                ),
                Language::En => format!(
                    "Checked {} of {}: {}",
                    progress.completed, progress.total, progress.current_label
                ),
            };
            *next_hovered = Some(HoverInfo {
                title: tr(lang, "Идёт сканирование", "Scanning in Progress").to_string(),
                description: tr(
                    lang,
                    "Программа анализирует системные папки, Winapp2/Winsys, интернет-кэши, программы, ярлыки и реестр.",
                    "Analyzing system folders, Winapp2/Winsys rules, browser caches, apps, shortcuts, and registry entries.",
                )
                .to_string(),
                warning: None,
                risk: RiskLevel::Safe,
                detail: Some(detail),
            });
        }
    } else {
        let _ = ui.ctx().animate_value_with_time(
            ui.make_persistent_id("scan_btn_progress"),
            0.0_f32,
            0.01,
        );
        let scan_resp = ui.interact(
            scan_btn_rect,
            ui.make_persistent_id("hdr_smart_scan_btn"),
            if can_scan {
                egui::Sense::click()
            } else {
                egui::Sense::hover()
            },
        );
        let scan_resp = if can_scan {
            scan_resp.on_hover_cursor(egui::CursorIcon::PointingHand)
        } else {
            scan_resp
        };
        let scan_hov_t = ui.ctx().animate_bool_with_time(
            ui.make_persistent_id("scan_btn_hov"),
            can_scan && scan_resp.hovered(),
            0.12,
        );
        let scan_bg = lerp_color(palette.bg_card, palette.bg_row_hover, scan_hov_t);
        let scan_border = lerp_color(palette.border, palette.accent, scan_hov_t);
        ui.painter()
            .rect_filled(scan_btn_rect, CornerRadius::same(8), scan_bg);
        ui.painter().rect_stroke(
            scan_btn_rect,
            CornerRadius::same(8),
            Stroke::new(1.0_f32, scan_border),
            StrokeKind::Inside,
        );
        let scan_col = if can_scan {
            lerp_color(palette.text_primary, palette.accent_hover, scan_hov_t * 0.6)
        } else {
            palette.text_muted
        };
        let scan_lbl = tr(lang, "Скан", "Scan");
        let scan_galley = ui
            .painter()
            .layout_no_wrap(scan_lbl.to_owned(), font_semibold(12.5), scan_col);
        let group_w = 14.0 + 7.0 + scan_galley.size().x;
        let group_left = scan_btn_rect.center().x - group_w * 0.5;
        icons::paint_refresh_icon(
            ui.painter(),
            egui::pos2(group_left + 7.0, scan_btn_rect.center().y),
            13.5,
            scan_col,
        );
        ui.painter().galley(
            egui::pos2(
                group_left + 21.0,
                scan_btn_rect.center().y - scan_galley.size().y * 0.5,
            ),
            scan_galley,
            scan_col,
        );
        if scan_resp.hovered() {
            *next_hovered = Some(HoverInfo {
                title: tr(lang, "Скан", "Scan").to_string(),
                description: tr(
                    lang,
                    "Заново сканирует систему, базы Winapp2/Winsys, браузеры, игры, программы, реестр и локальные диски.",
                    "Rescans system folders, Winapp2/Winsys rules, browsers, games, apps, registry, and local drives.",
                )
                .to_string(),
                warning: None,
                risk: RiskLevel::Safe,
                detail: None,
            });
        }
        if can_scan && scan_resp.clicked() {
            trigger_rescan = true;
        }
    }

    if wrap_presets {
        ui.add_space(6.0);
        let (pr_rect, _) = ui.allocate_exact_size(
            egui::vec2(ui.available_width().min(320.0), scan_btn_h),
            egui::Sense::hover(),
        );
        render_preset_pills(app, ui, pr_rect, palette, lang, next_hovered);
    }

    ui.add_space(4.0);

    // Clean subtitle line right below header (guaranteed single-line ellipsis, never touches buttons!)
    let subtitle_text = if app.is_scanning {
        tr(
            lang,
            "Анализ системы, Winapp2/Winsys, браузеров и установленных программ...",
            "Analyzing system, Winapp2/Winsys, browsers, and installed apps...",
        )
        .to_string()
    } else {
        let total_s = format_bytes_lang(total_found_bytes, lang);
        let safe_s = format_bytes_lang(safe_found_bytes, lang);
        let std_s = format_bytes_lang(standard_found_bytes, lang);
        let mut s = match lang {
            Language::Ru => format!(
                "Найдено {total_s} • безопасно: {safe_s} • стандарт: {std_s} • сеть: {detected_internet_count} • программ: {detected_apps_count}"
            ),
            Language::En => format!(
                "Found {total_s} • safe: {safe_s} • standard: {std_s} • internet: {detected_internet_count} • apps: {detected_apps_count}"
            ),
        };
        if total_registry_count > 0 {
            match lang {
                Language::Ru => s.push_str(&format!(" • реестр: {total_registry_count} шт.")),
                Language::En => s.push_str(&format!(" • registry: {total_registry_count}")),
            }
        }
        if total_selected > 0 {
            let sel_s = if selected_bytes > 0 {
                format!(
                    " ({}, ~{})",
                    total_selected,
                    format_bytes_lang(selected_bytes, lang)
                )
            } else {
                format!(" ({total_selected})")
            };
            s.push_str(&format!(
                "  •  {}{sel_s}",
                tr(lang, "Выбрано", "Selected")
            ));
        }
        s
    };

    let (sub_rect, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 20.0), egui::Sense::hover());
    let sub_galley = layout_single_line_ellipsis(
        ui.painter(),
        &subtitle_text,
        font_regular(13.0),
        palette.text_secondary,
        sub_rect.width(),
    );
    ui.painter().galley(
        egui::pos2(sub_rect.left(), sub_rect.center().y - sub_galley.size().y * 0.5),
        sub_galley,
        palette.text_secondary,
    );

    ui.add_space(14.0);

    // Filter and deterministically sort visible items strictly by size descending
    let mut visible_system: Vec<&'static str> = system_all
        .iter()
        .copied()
        .filter(|id| {
            app.meta_cache
                .get(id)
                .map(|m| is_meta_visible(app, m, &query))
                .unwrap_or(false)
        })
        .collect();
    sort_section_ids(app, &mut visible_system);

    let mut visible_internet: Vec<&'static str> = internet_all
        .iter()
        .copied()
        .filter(|id| {
            app.meta_cache
                .get(id)
                .map(|m| is_meta_visible(app, m, &query))
                .unwrap_or(false)
        })
        .collect();
    sort_section_ids(app, &mut visible_internet);

    let mut visible_apps: Vec<&'static str> = apps_all
        .iter()
        .copied()
        .filter(|id| {
            app.meta_cache
                .get(id)
                .map(|m| is_meta_visible(app, m, &query))
                .unwrap_or(false)
        })
        .collect();
    sort_section_ids(app, &mut visible_apps);

    let mut visible_registry: Vec<&'static str> = registry_all
        .iter()
        .copied()
        .filter(|id| {
            app.meta_cache
                .get(id)
                .map(|m| is_meta_visible(app, m, &query))
                .unwrap_or(false)
        })
        .collect();
    sort_section_ids(app, &mut visible_registry);

    let mut open_folder_target: Option<PathBuf> = None;
    let mut quick_clean_target: Option<&'static str> = None;
    let mut inspect_reg_target: Option<&'static str> = None;
    let mut revert_target: Option<Arc<dyn Tweak>> = None;
    let mut trigger_restore_backup = false;

    egui::ScrollArea::vertical()
        .id_salt("cleanup_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            // Card 1: System & Windows
            let mut sys_open = app.system_card_open;
            render_cleanup_section_card(
                app,
                ui,
                palette,
                lang,
                "system",
                tr(lang, "Система и Windows", "System & Windows"),
                tr(
                    lang,
                    "Ничего не найдено по вашему запросу.",
                    "No matching items found.",
                ),
                false,
                &mut sys_open,
                &system_all,
                &visible_system,
                &mut open_folder_target,
                &mut quick_clean_target,
                &mut inspect_reg_target,
                next_hovered,
            );
            app.system_card_open = sys_open;

            ui.add_space(14.0);

            // Card 2: Internet & Browsers
            let mut net_open = app.internet_card_open;
            let net_empty_note = if app.is_scanning {
                tr(
                    lang,
                    "Поиск браузеров и сетевых кэшей...",
                    "Detecting browsers and network caches...",
                )
            } else if !query.is_empty() {
                tr(
                    lang,
                    "Ничего не найдено по вашему запросу.",
                    "No matching items found.",
                )
            } else {
                tr(
                    lang,
                    "Поддерживаемые браузеры и интернет-кэши не найдены.",
                    "No supported browsers or internet caches found.",
                )
            };
            render_cleanup_section_card(
                app,
                ui,
                palette,
                lang,
                "internet",
                tr(lang, "Интернет", "Internet"),
                net_empty_note,
                true,
                &mut net_open,
                &internet_all,
                &visible_internet,
                &mut open_folder_target,
                &mut quick_clean_target,
                &mut inspect_reg_target,
                next_hovered,
            );
            app.internet_card_open = net_open;

            ui.add_space(14.0);

            // Card 3: Apps & Games (renamed from Smart App & Browser Scan)
            let mut apps_open = app.apps_card_open;
            let apps_empty_note = if app.is_scanning {
                tr(
                    lang,
                    "Поиск установленных программ, игр и утилит...",
                    "Detecting installed apps, games, and utilities...",
                )
            } else if !query.is_empty() {
                tr(
                    lang,
                    "Ничего не найдено по вашему запросу.",
                    "No matching items found.",
                )
            } else {
                tr(
                    lang,
                    "Установленные поддерживаемые программы и игры с кэшем не найдены.",
                    "No supported installed apps or games with cache found.",
                )
            };
            render_cleanup_section_card(
                app,
                ui,
                palette,
                lang,
                "apps",
                tr(lang, "Приложения и игры", "Apps & Games"),
                apps_empty_note,
                true,
                &mut apps_open,
                &apps_all,
                &visible_apps,
                &mut open_folder_target,
                &mut quick_clean_target,
                &mut inspect_reg_target,
                next_hovered,
            );
            app.apps_card_open = apps_open;

            ui.add_space(14.0);

            // Card 3: Registry Cleanup (with built-in single-slot Restore Backup button!)
            if !visible_registry.is_empty() || query.is_empty() {
                let reg_total_count: usize = visible_registry
                    .iter()
                    .filter_map(|id| match app.statuses.get(id) {
                        Some(TweakStatus::RegistryCleanable { count, .. }) => Some(*count),
                        _ => None,
                    })
                    .sum();
                let reg_total_bytes: u64 = visible_registry
                    .iter()
                    .filter_map(|id| match app.statuses.get(id) {
                        Some(TweakStatus::RegistryCleanable { bytes, .. }) => Some(*bytes),
                        _ => None,
                    })
                    .sum();
                let backup_snapshot = app.reg_backup.clone();

                egui::Frame::new()
                    .fill(palette.bg_card)
                    .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                    .corner_radius(CornerRadius::same(11))
                    .inner_margin(Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());

                        let hdr_w = ui.available_width();
                        let (hdr_rect, _) = ui.allocate_exact_size(
                            egui::vec2(hdr_w, 28.0),
                            egui::Sense::hover(),
                        );

                        let sa_text = tr(lang, "Выбрать всё", "Select all");
                        let sa_galley = ui.painter().layout_no_wrap(
                            sa_text.to_owned(),
                            font_regular(12.5),
                            palette.text_secondary,
                        );
                        let sa_w = sa_galley.size().x + 30.0;
                        let sa_rect = Rect::from_min_max(
                            egui::pos2(hdr_rect.right() - sa_w, hdr_rect.top()),
                            hdr_rect.max,
                        );

                        let restore_btn_rect = if backup_snapshot.is_some() {
                            Some(Rect::from_min_size(
                                egui::pos2(sa_rect.left() - 12.0 - 134.0, hdr_rect.top() + 1.0),
                                egui::vec2(134.0, 26.0),
                            ))
                        } else {
                            None
                        };

                        let left_stop = restore_btn_rect
                            .map(|rb| rb.left())
                            .unwrap_or(sa_rect.left());
                        let toggle_rect = Rect::from_min_max(
                            hdr_rect.min,
                            egui::pos2(left_stop - 10.0, hdr_rect.max.y),
                        );

                        let reg_caution_ids: Vec<&'static str> = registry_all
                            .iter()
                            .copied()
                            .filter(|id| {
                                app.meta_cache
                                    .get(id)
                                    .map(|m| m.risk != RiskLevel::Danger)
                                    .unwrap_or(false)
                            })
                            .collect();
                        let reg_all_ids: Vec<&'static str> = registry_all.clone();
                        let reg_is_purple = !reg_all_ids.is_empty()
                            && reg_all_ids.len() > reg_caution_ids.len()
                            && reg_all_ids.iter().all(|id| app.selected.contains(id));
                        let reg_is_blue = !reg_is_purple
                            && !reg_caution_ids.is_empty()
                            && reg_caution_ids.iter().all(|id| app.selected.contains(id));
                        let reg_sa_enabled = !app.is_applying && !reg_all_ids.is_empty();
                        let reg_sa_resp = ui.interact(
                            sa_rect,
                            ui.make_persistent_id("sec_sa_registry"),
                            if reg_sa_enabled {
                                egui::Sense::click()
                            } else {
                                egui::Sense::hover()
                            },
                        );
                        let reg_sa_hov_t = ui.ctx().animate_bool_with_time(
                            ui.make_persistent_id("sec_sa_hov_registry"),
                            reg_sa_resp.hovered(),
                            0.10,
                        );
                        icons::paint_checkbox_colored(
                            ui.painter(),
                            egui::pos2(sa_rect.right() - 10.0, sa_rect.center().y),
                            reg_is_blue || reg_is_purple,
                            reg_sa_enabled,
                            reg_sa_hov_t,
                            palette,
                            if reg_is_purple {
                                Some(PURPLE_ALL_SELECT)
                            } else {
                                None
                            },
                        );
                        let reg_sa_col = if reg_sa_enabled {
                            lerp_color(palette.text_secondary, palette.text_primary, reg_sa_hov_t)
                        } else {
                            palette.text_muted
                        };
                        ui.painter().galley(
                            egui::pos2(
                                sa_rect.left() + 2.0,
                                sa_rect.center().y - sa_galley.size().y * 0.5,
                            ),
                            sa_galley,
                            reg_sa_col,
                        );
                        let reg_sa_resp = if reg_sa_enabled {
                            reg_sa_resp.on_hover_cursor(egui::CursorIcon::PointingHand)
                        } else {
                            reg_sa_resp
                        };
                        if reg_sa_resp.hovered() {
                            *next_hovered = Some(HoverInfo {
                                title: tr(lang, "Выбрать разделы реестра", "Select registry sections")
                                    .to_string(),
                                description: tr(
                                    lang,
                                    "ЛКМ — отметить разделы без красного риска (голубая галочка).\nПКМ — отметить все разделы реестра, включая COM/ActiveX и типы документов (фиолетовая галочка).",
                                    "Left-click — select non-danger sections (blue checkmark).\nRight-click — select ALL registry sections including COM/ActiveX and document types (purple checkmark).",
                                )
                                .to_string(),
                                warning: Some(
                                    tr(
                                        lang,
                                        "Перед очисткой автоматически сохраняется встроенный бэкап реестра.",
                                        "A built-in registry backup is saved automatically before cleanup.",
                                    )
                                    .to_string(),
                                ),
                                risk: if reg_is_purple {
                                    RiskLevel::Danger
                                } else {
                                    RiskLevel::Caution
                                },
                                detail: None,
                            });
                        }
                        if reg_sa_enabled && reg_sa_resp.secondary_clicked() {
                            app.active_cleanup_preset = None;
                            if reg_is_purple {
                                for id in reg_all_ids {
                                    app.selected.remove(id);
                                }
                            } else {
                                for id in reg_all_ids {
                                    app.selected.insert(id);
                                }
                            }
                        } else if reg_sa_enabled && reg_sa_resp.clicked() {
                            app.active_cleanup_preset = None;
                            if reg_is_purple || reg_is_blue {
                                for id in reg_all_ids {
                                    app.selected.remove(id);
                                }
                            } else {
                                for id in reg_caution_ids {
                                    app.selected.insert(id);
                                }
                            }
                        }

                        let toggle_resp = ui
                            .interact(
                                toggle_rect,
                                ui.make_persistent_id("sec_toggle_registry"),
                                egui::Sense::click(),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand);
                        if toggle_resp.clicked() {
                            app.registry_card_open = !app.registry_card_open;
                        }

                        icons::paint_chevron(
                            ui.painter(),
                            egui::pos2(toggle_rect.left() + 8.0, toggle_rect.center().y),
                            app.registry_card_open,
                            palette.text_muted,
                        );

                        let title_text = tr(lang, "Реестр", "Registry");
                        let title_galley = ui.painter().layout_no_wrap(
                            title_text.to_owned(),
                            font_semibold(13.5),
                            palette.text_primary,
                        );
                        let title_w = title_galley.size().x;
                        ui.painter().galley(
                            egui::pos2(
                                toggle_rect.left() + 24.0,
                                toggle_rect.center().y - title_galley.size().y * 0.5,
                            ),
                            title_galley,
                            palette.text_primary,
                        );

                        if reg_total_count > 0 {
                            let badge = format!(
                                "{reg_total_count} {} • {}",
                                tr(lang, "шт.", "items"),
                                format_bytes_lang(reg_total_bytes, lang)
                            );
                            ui.painter().text(
                                egui::pos2(
                                    toggle_rect.left() + 24.0 + title_w + 10.0,
                                    toggle_rect.center().y,
                                ),
                                egui::Align2::LEFT_CENTER,
                                badge,
                                font_semibold(12.0),
                                palette.accent_hover,
                            );
                        }

                        // Built-in single-slot Restore Backup button
                        if let (Some(rb_rect), Some(ref b_info)) =
                            (restore_btn_rect, &backup_snapshot)
                        {
                            let can_restore = !app.is_applying;
                            let rb_resp = ui.interact(
                                rb_rect,
                                ui.make_persistent_id("reg_restore_backup_btn"),
                                if can_restore {
                                    egui::Sense::click()
                                } else {
                                    egui::Sense::hover()
                                },
                            );
                            let rb_resp = if can_restore {
                                rb_resp.on_hover_cursor(egui::CursorIcon::PointingHand)
                            } else {
                                rb_resp
                            };
                            let rb_hov_t = ui.ctx().animate_bool_with_time(
                                ui.make_persistent_id("reg_restore_hov"),
                                can_restore && rb_resp.hovered(),
                                0.10,
                            );
                            let rb_bg =
                                lerp_color(palette.bg_elevated, palette.bg_row_hover, rb_hov_t);
                            let rb_border =
                                lerp_color(palette.border, palette.accent, rb_hov_t);
                            ui.painter()
                                .rect_filled(rb_rect, CornerRadius::same(7), rb_bg);
                            ui.painter().rect_stroke(
                                rb_rect,
                                CornerRadius::same(7),
                                Stroke::new(1.0_f32, rb_border),
                                StrokeKind::Inside,
                            );
                            let rb_col = if can_restore {
                                lerp_color(
                                    palette.text_secondary,
                                    palette.accent_hover,
                                    rb_hov_t,
                                )
                            } else {
                                palette.text_muted
                            };
                            icons::paint_undo_icon(
                                ui.painter(),
                                egui::pos2(rb_rect.left() + 14.0, rb_rect.center().y),
                                13.0,
                                rb_col,
                            );
                            ui.painter().text(
                                egui::pos2(rb_rect.left() + 26.0, rb_rect.center().y),
                                egui::Align2::LEFT_CENTER,
                                tr(lang, "Откатить бэкап", "Restore backup"),
                                font_semibold(11.5),
                                rb_col,
                            );
                            if rb_resp.hovered() {
                                let detail = match lang {
                                    Language::Ru => format!(
                                        "Последний бэкап: {}\nСохранено записей: {}",
                                        b_info.timestamp, b_info.entry_count
                                    ),
                                    Language::En => format!(
                                        "Last backup: {}\nSaved entries: {}",
                                        b_info.timestamp, b_info.entry_count
                                    ),
                                };
                                *next_hovered = Some(HoverInfo {
                                    title: tr(
                                        lang,
                                        "Восстановить последний бэкап реестра",
                                        "Restore Last Registry Backup",
                                    )
                                    .to_string(),
                                    description: tr(
                                        lang,
                                        "Возвращает все ключи и параметры реестра, удалённые при последней чистке. Хранится один последний снимок без создания файлов рядом с .exe.",
                                        "Restores all registry keys and values removed during the last cleanup. Keeps one built-in snapshot without creating files next to the .exe.",
                                    )
                                    .to_string(),
                                    warning: None,
                                    risk: RiskLevel::Safe,
                                    detail: Some(detail),
                                });
                            }
                            if can_restore && rb_resp.clicked() {
                                trigger_restore_backup = true;
                            }
                        }

                        if !app.registry_card_open {
                            return;
                        }

                        ui.add_space(6.0);
                        paint_hairline_divider(ui, palette);
                        ui.add_space(4.0);

                        for (idx, &id) in visible_registry.iter().enumerate() {
                            render_cleanup_row(
                                app,
                                ui,
                                palette,
                                lang,
                                id,
                                &mut open_folder_target,
                                &mut quick_clean_target,
                                &mut inspect_reg_target,
                                next_hovered,
                            );
                            if idx + 1 < visible_registry.len() {
                                paint_hairline_divider(ui, palette);
                            }
                        }
                    });

                ui.add_space(14.0);
            }

            // Card 4: Disk Optimization (TRIM + inline drive dropdown)
            let visible_disk: Vec<(&'static str, Arc<dyn Tweak>)> = disk_all
                .iter()
                .filter(|(id, _)| {
                    app.meta_cache
                        .get(id)
                        .map(|m| {
                            matches_query(
                                &query,
                                m.name,
                                m.name_en,
                                m.description,
                                m.description_en,
                                "trim ssd",
                            )
                        })
                        .unwrap_or(false)
                })
                .cloned()
                .collect();

            let show_defrag_dropdown = matches_query(
                &query,
                "Оптимизация и дефрагментация дисков",
                "Optimize & Defragment Drives",
                "Выполняет встроенную оптимизацию Windows defrag /O: для SSD запускает TRIM, для HDD — дефрагментацию.",
                "Runs Windows defrag /O: TRIM for SSDs, defragmentation for HDDs.",
                "defrag trim ssd hdd диск drive",
            );

            if !visible_disk.is_empty() || show_defrag_dropdown {
                egui::Frame::new()
                    .fill(palette.bg_card)
                    .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                    .corner_radius(CornerRadius::same(11))
                    .inner_margin(Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());

                        let (hdr_rect, hdr_resp) = ui.allocate_exact_size(
                            egui::vec2(ui.available_width(), 28.0),
                            egui::Sense::click(),
                        );
                        let hdr_resp = hdr_resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                        if hdr_resp.clicked() {
                            app.disk_card_open = !app.disk_card_open;
                        }
                        icons::paint_chevron(
                            ui.painter(),
                            egui::pos2(hdr_rect.left() + 8.0, hdr_rect.center().y),
                            app.disk_card_open,
                            palette.text_muted,
                        );
                        ui.painter().text(
                            egui::pos2(hdr_rect.left() + 24.0, hdr_rect.center().y),
                            egui::Align2::LEFT_CENTER,
                            tr(lang, "Оптимизация дисков", "Disk Optimization"),
                            font_semibold(13.5),
                            palette.text_primary,
                        );

                        if !app.disk_card_open {
                            return;
                        }

                        ui.add_space(6.0);
                        paint_hairline_divider(ui, palette);
                        ui.add_space(4.0);

                        for (id, tweak) in &visible_disk {
                            let Some(meta) = app.cached_meta(id).cloned() else {
                                continue;
                            };
                            let status = app.statuses.get(id).cloned();
                            let is_applied = matches!(status, Some(TweakStatus::Applied));
                            let is_not_applied = matches!(status, Some(TweakStatus::NotApplied));
                            let can_toggle = is_not_applied && !app.is_applying;
                            let is_checked = app.selected.contains(id);

                            let row_w = ui.available_width();
                            let row_h = 46.0;
                            let (row_rect, _) = ui.allocate_exact_size(
                                egui::vec2(row_w, row_h),
                                egui::Sense::hover(),
                            );

                            let revert_rect = if is_applied && meta.reversible {
                                Some(Rect::from_min_size(
                                    egui::pos2(
                                        row_rect.right() - 86.0,
                                        row_rect.center().y - 13.0,
                                    ),
                                    egui::vec2(78.0, 26.0),
                                ))
                            } else {
                                None
                            };

                            let interactive_rect = if let Some(rr) = revert_rect {
                                Rect::from_min_max(
                                    row_rect.min,
                                    egui::pos2(rr.left() - 6.0, row_rect.max.y),
                                )
                            } else {
                                row_rect
                            };

                            let row_resp = ui.interact(
                                interactive_rect,
                                ui.make_persistent_id(("disk_row", id)),
                                if can_toggle {
                                    egui::Sense::click()
                                } else {
                                    egui::Sense::hover()
                                },
                            );

                            let hov_t = ui.ctx().animate_bool_with_time(
                                ui.make_persistent_id(("disk_hov", id)),
                                row_resp.hovered(),
                                0.10,
                            );
                            paint_row_bg(ui.painter(), row_rect, hov_t, is_checked, palette);

                            let (status_text, status_color, reserve_right) = match status.as_ref() {
                                Some(TweakStatus::Applied) => (
                                    tr(lang, "Включён", "Enabled").to_string(),
                                    palette.success,
                                    revert_rect
                                        .map(|r| row_rect.right() - r.left() + 12.0)
                                        .unwrap_or(12.0),
                                ),
                                Some(TweakStatus::NotApplied) => (
                                    tr(lang, "Выключен", "Disabled").to_string(),
                                    palette.warning,
                                    38.0,
                                ),
                                Some(TweakStatus::Unavailable(reason)) => {
                                    (reason.clone(), palette.text_muted, 12.0)
                                }
                                _ => (
                                    tr(lang, "Проверка...", "Checking...").to_string(),
                                    palette.text_muted,
                                    12.0,
                                ),
                            };

                            let status_galley = ui.painter().layout_no_wrap(
                                status_text,
                                font_semibold(12.0),
                                status_color,
                            );
                            let status_left_x =
                                row_rect.right() - reserve_right - status_galley.size().x;
                            ui.painter().galley(
                                egui::pos2(
                                    status_left_x,
                                    row_rect.center().y - status_galley.size().y * 0.5,
                                ),
                                status_galley,
                                status_color,
                            );

                            if is_not_applied {
                                icons::paint_checkbox(
                                    ui.painter(),
                                    egui::pos2(row_rect.right() - 17.0, row_rect.center().y),
                                    is_checked,
                                    can_toggle,
                                    hov_t,
                                    palette,
                                );
                            }

                            let max_title_w =
                                (status_left_x - (row_rect.left() + 12.0) - 16.0).max(60.0);
                            let title_galley = layout_single_line_ellipsis(
                                ui.painter(),
                                meta.localized_name(lang),
                                font_semibold(13.5),
                                palette.text_primary,
                                max_title_w,
                            );
                            ui.painter().galley(
                                egui::pos2(
                                    row_rect.left() + 12.0,
                                    row_rect.center().y - title_galley.size().y * 0.5,
                                ),
                                title_galley,
                                palette.text_primary,
                            );

                            if let Some(rr) = revert_rect {
                                let btn_resp = ui
                                    .allocate_new_ui(egui::UiBuilder::new().max_rect(rr), |ui| {
                                        ui.add_enabled(
                                            !app.is_applying,
                                            egui::Button::new(
                                                RichText::new(tr(lang, "Откатить", "Revert"))
                                                    .font(font_regular(12.0)),
                                            )
                                            .min_size(rr.size()),
                                        )
                                    })
                                    .inner;
                                if btn_resp
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .clicked()
                                {
                                    revert_target = Some(tweak.clone());
                                }
                            }

                            let row_resp = if can_toggle {
                                row_resp.on_hover_cursor(egui::CursorIcon::PointingHand)
                            } else {
                                row_resp
                            };
                            if row_resp.hovered() {
                                *next_hovered =
                                    Some(hover_info_for_tweak(&meta, status.as_ref(), lang, None));
                            }
                            if can_toggle && row_resp.clicked() {
                                if is_checked {
                                    app.selected.remove(id);
                                } else {
                                    app.selected.insert(id);
                                }
                            }

                            if show_defrag_dropdown {
                                paint_hairline_divider(ui, palette);
                            }
                        }

                        if show_defrag_dropdown {
                            let row_w = ui.available_width();
                            let row_h = 46.0;
                            let (hdr_rect, hdr_resp) = ui.allocate_exact_size(
                                egui::vec2(row_w, row_h),
                                egui::Sense::click(),
                            );
                            let hov_t = ui.ctx().animate_bool_with_time(
                                ui.make_persistent_id("defrag_hdr_hov"),
                                hdr_resp.hovered(),
                                0.10,
                            );
                            paint_row_bg(
                                ui.painter(),
                                hdr_rect,
                                hov_t,
                                !app.selected_drives.is_empty(),
                                palette,
                            );

                            icons::paint_chevron(
                                ui.painter(),
                                egui::pos2(hdr_rect.right() - 16.0, hdr_rect.center().y),
                                app.drives_dropdown_open,
                                palette.text_muted,
                            );

                            let summary_text = if app.selected_drives.is_empty() {
                                tr(lang, "Выбрать диски", "Select drives").to_string()
                            } else {
                                let mut letters: Vec<char> =
                                    app.selected_drives.iter().copied().collect();
                                letters.sort_unstable();
                                let list = letters
                                    .iter()
                                    .map(|c| format!("{c}:"))
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                format!("{}: {list}", tr(lang, "Выбрано", "Selected"))
                            };
                            let summary_color = if app.selected_drives.is_empty() {
                                palette.text_muted
                            } else {
                                palette.accent_hover
                            };

                            let sum_galley = ui.painter().layout_no_wrap(
                                summary_text,
                                font_semibold(12.0),
                                summary_color,
                            );
                            let sum_left_x = hdr_rect.right() - 32.0 - sum_galley.size().x;
                            ui.painter().galley(
                                egui::pos2(
                                    sum_left_x,
                                    hdr_rect.center().y - sum_galley.size().y * 0.5,
                                ),
                                sum_galley,
                                summary_color,
                            );

                            let max_hdr_w =
                                (sum_left_x - (hdr_rect.left() + 12.0) - 16.0).max(60.0);
                            let hdr_galley = layout_single_line_ellipsis(
                                ui.painter(),
                                tr(
                                    lang,
                                    "Оптимизация и дефрагментация дисков (TRIM / Defrag)",
                                    "Optimize & Defragment Drives (TRIM / Defrag)",
                                ),
                                font_semibold(13.5),
                                palette.text_primary,
                                max_hdr_w,
                            );
                            ui.painter().galley(
                                egui::pos2(
                                    hdr_rect.left() + 12.0,
                                    hdr_rect.center().y - hdr_galley.size().y * 0.5,
                                ),
                                hdr_galley,
                                palette.text_primary,
                            );

                            let hdr_resp = hdr_resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                            if hdr_resp.hovered() {
                                *next_hovered = Some(HoverInfo {
                                    title: tr(
                                        lang,
                                        "Оптимизация дисков (TRIM / Defrag)",
                                        "Optimize Drives (TRIM / Defrag)",
                                    )
                                    .to_string(),
                                    description: tr(
                                        lang,
                                        "Раскройте список и отметьте нужные локальные диски. При применении Windows выполнит defrag /O: для SSD запускает TRIM, для HDD — дефрагментацию.",
                                        "Expand and check the local drives you want. Apply runs defrag /O: TRIM for SSDs and defragmentation for HDDs.",
                                    )
                                    .to_string(),
                                    warning: Some(
                                        tr(
                                            lang,
                                            "Безопасно. Windows сама определяет тип диска (SSD или HDD).",
                                            "Safe. Windows automatically detects SSD vs HDD.",
                                        )
                                        .to_string(),
                                    ),
                                    risk: RiskLevel::Safe,
                                    detail: None,
                                });
                            }
                            if hdr_resp.clicked() {
                                app.drives_dropdown_open = !app.drives_dropdown_open;
                            }

                            if app.drives_dropdown_open {
                                ui.add_space(6.0);
                                egui::Frame::new()
                                    .fill(palette.bg_canvas)
                                    .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                                    .corner_radius(CornerRadius::same(8))
                                    .inner_margin(Margin::symmetric(10, 8))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        if app.drives.is_empty() {
                                            ui.label(
                                                RichText::new(if app.is_scanning {
                                                    tr(
                                                        lang,
                                                        "Поиск локальных дисков...",
                                                        "Scanning local drives...",
                                                    )
                                                } else {
                                                    tr(
                                                        lang,
                                                        "Локальные диски не найдены.",
                                                        "No local drives found.",
                                                    )
                                                })
                                                .font(font_regular(12.0))
                                                .color(palette.text_muted),
                                            );
                                        } else {
                                            let drives_snapshot = app.drives.clone();
                                            for (d_idx, drive) in
                                                drives_snapshot.iter().enumerate()
                                            {
                                                let checked =
                                                    app.selected_drives.contains(&drive.letter);
                                                let can_pick = !app.is_applying;
                                                let dw = ui.available_width();
                                                let (d_rect, d_resp) = ui.allocate_exact_size(
                                                    egui::vec2(dw, 38.0),
                                                    if can_pick {
                                                        egui::Sense::click()
                                                    } else {
                                                        egui::Sense::hover()
                                                    },
                                                );
                                                let d_hov_t = ui.ctx().animate_bool_with_time(
                                                    ui.make_persistent_id(("drv_hov", drive.letter)),
                                                    d_resp.hovered(),
                                                    0.10,
                                                );
                                                paint_row_bg(
                                                    ui.painter(),
                                                    d_rect,
                                                    d_hov_t,
                                                    checked,
                                                    palette,
                                                );

                                                let free_s =
                                                    format_bytes_lang(drive.free_bytes, lang);
                                                let total_s =
                                                    format_bytes_lang(drive.total_bytes, lang);
                                                let space_info = match lang {
                                                    Language::Ru => {
                                                        format!("Свободно {free_s} из {total_s}")
                                                    }
                                                    Language::En => {
                                                        format!("{free_s} free of {total_s}")
                                                    }
                                                };
                                                let space_galley = ui.painter().layout_no_wrap(
                                                    space_info,
                                                    font_regular(11.5),
                                                    palette.text_muted,
                                                );
                                                let space_left_x =
                                                    d_rect.right() - 38.0 - space_galley.size().x;
                                                ui.painter().galley(
                                                    egui::pos2(
                                                        space_left_x,
                                                        d_rect.center().y
                                                            - space_galley.size().y * 0.5,
                                                    ),
                                                    space_galley,
                                                    palette.text_muted,
                                                );

                                                let title = match (lang, drive.label.is_empty()) {
                                                    (Language::Ru, true) => {
                                                        format!("Диск {}:", drive.letter)
                                                    }
                                                    (Language::Ru, false) => format!(
                                                        "Диск {}: ({})",
                                                        drive.letter, drive.label
                                                    ),
                                                    (Language::En, true) => {
                                                        format!("Drive {}:", drive.letter)
                                                    }
                                                    (Language::En, false) => format!(
                                                        "Drive {}: ({})",
                                                        drive.letter, drive.label
                                                    ),
                                                };
                                                let max_dt_w = (space_left_x
                                                    - (d_rect.left() + 10.0)
                                                    - 14.0)
                                                    .max(60.0);
                                                let dt_galley = layout_single_line_ellipsis(
                                                    ui.painter(),
                                                    &title,
                                                    font_semibold(13.0),
                                                    palette.text_primary,
                                                    max_dt_w,
                                                );
                                                ui.painter().galley(
                                                    egui::pos2(
                                                        d_rect.left() + 10.0,
                                                        d_rect.center().y
                                                            - dt_galley.size().y * 0.5,
                                                    ),
                                                    dt_galley,
                                                    palette.text_primary,
                                                );

                                                icons::paint_checkbox(
                                                    ui.painter(),
                                                    egui::pos2(
                                                        d_rect.right() - 17.0,
                                                        d_rect.center().y,
                                                    ),
                                                    checked,
                                                    can_pick,
                                                    d_hov_t,
                                                    palette,
                                                );

                                                let d_resp = if can_pick {
                                                    d_resp.on_hover_cursor(
                                                        egui::CursorIcon::PointingHand,
                                                    )
                                                } else {
                                                    d_resp
                                                };
                                                if can_pick && d_resp.clicked() {
                                                    if checked {
                                                        app.selected_drives.remove(&drive.letter);
                                                    } else {
                                                        app.selected_drives.insert(drive.letter);
                                                    }
                                                }

                                                if d_idx + 1 < drives_snapshot.len() {
                                                    ui.add_space(2.0);
                                                }
                                            }
                                        }
                                    });
                            }
                        }
                    });
            }

            ui.add_space(12.0);
        });

    if trigger_rescan {
        app.start_scan(ui.ctx());
    }
    if let Some(path) = open_folder_target {
        if let Err(err) = open_folder_in_explorer(&path) {
            app.push_toast(false, err);
        }
    }
    if let Some(id) = quick_clean_target {
        app.request_apply_single(id, ui.ctx());
    }
    if let Some(id) = inspect_reg_target {
        app.open_inspector(id, ui.ctx());
    }
    if let Some(tweak) = revert_target {
        app.start_revert(tweak, ui.ctx());
    }
    if trigger_restore_backup {
        app.start_restore_registry_backup(ui.ctx());
    }
}
