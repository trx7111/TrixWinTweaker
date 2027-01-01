use eframe::egui::{self, Color32, CornerRadius, Margin, Rect, RichText, Stroke, StrokeKind};

use crate::config::UI_SCALE_PRESETS;
use crate::i18n::{format_bytes_lang, tr, Language};
use crate::storage::{last_persist_error, storage_backend, StorageBackend};
use crate::theme::{
    apply_animation_pref, font_regular, font_semibold, AccentColor, ThemeId, ThemePalette,
};
use crate::ui::{fit_modal_size, layout_single_line_ellipsis, TrixApp};
use crate::updater::{open_releases_page, UpdateUiState, CURRENT_VERSION, RELEASES_PAGE_URL};

pub fn render(app: &mut TrixApp, ctx: &egui::Context, palette: ThemePalette) {
    if !app.show_settings {
        return;
    }

    let lang = app.config.language;
    let mut is_open = app.show_settings;
    let screen = ctx.screen_rect();
    let (win_w, max_body_h) = fit_modal_size(screen, 492.0, 760.0, 290.0, 220.0);
    let max_body_h = (max_body_h - 48.0).max(160.0);
    let btn_r = if palette.is_retro {
        CornerRadius::same(1)
    } else {
        CornerRadius::same(6)
    };
    let fg_on_accent = palette.accent_fg();

    egui::Window::new(tr(lang, "Настройки", "Settings"))
        .open(&mut is_open)
        .collapsible(false)
        .resizable(false)
        .max_width(win_w)
        .constrain_to(screen.shrink(12.0))
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .frame(
            egui::Frame::new()
                .fill(palette.bg_card)
                .inner_margin(Margin::same(16))
                .stroke(Stroke::new(1.0_f32, palette.border))
                .corner_radius(if palette.is_retro {
                    CornerRadius::same(2)
                } else {
                    CornerRadius::same(12)
                }),
        )
        .show(ctx, |ui| {
            let content_w = (win_w - 32.0).max(280.0);
            ui.set_width(content_w);
            egui::ScrollArea::vertical()
                .id_salt("settings_modal_scroll")
                .max_height(max_body_h)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    // 1. Compact Language switcher
                    ui.label(
                        RichText::new(tr(lang, "Язык интерфейса", "Language"))
                            .font(font_semibold(12.5))
                            .color(palette.text_primary),
                    );
                    ui.add_space(5.0);

                    let mut chosen_lang: Option<Language> = None;
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        for option in Language::ALL {
                            let active = app.config.language == option;
                            let btn = egui::Button::new(
                                RichText::new(option.label())
                                    .font(if active {
                                        font_semibold(12.0)
                                    } else {
                                        font_regular(12.0)
                                    })
                                    .color(if active {
                                        fg_on_accent
                                    } else {
                                        palette.text_primary
                                    }),
                            )
                            .fill(if active {
                                palette.accent
                            } else {
                                palette.bg_elevated
                            })
                            .stroke(Stroke::new(
                                1.0_f32,
                                if active {
                                    palette.accent
                                } else {
                                    palette.border
                                },
                            ))
                            .corner_radius(btn_r)
                            .min_size(egui::vec2(102.0, 27.0));

                            if ui
                                .add(btn)
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                chosen_lang = Some(option);
                            }
                        }
                    });
                    if let Some(new_lang) = chosen_lang {
                        if app.config.language != new_lang {
                            app.config.language = new_lang;
                            if let Err(err) = app.config.save() {
                                app.push_toast(false, err);
                            }
                        }
                    }

                    ui.add_space(11.0);

                    // 2. Compact UI Scale switcher
                    ui.label(
                        RichText::new(tr(lang, "Размер интерфейса", "Interface scale"))
                            .font(font_semibold(12.5))
                            .color(palette.text_primary),
                    );
                    ui.add_space(5.0);

                    let mut chosen_scale: Option<f32> = None;
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 5.0;
                        ui.spacing_mut().item_spacing.y = 5.0;
                        for &preset in &UI_SCALE_PRESETS {
                            let active = (app.config.ui_scale - preset).abs() < 0.01;
                            let label = format!("{}%", (preset * 100.0).round() as i32);
                            let btn = egui::Button::new(
                                RichText::new(label)
                                    .font(if active {
                                        font_semibold(11.8)
                                    } else {
                                        font_regular(11.8)
                                    })
                                    .color(if active {
                                        fg_on_accent
                                    } else {
                                        palette.text_primary
                                    }),
                            )
                            .fill(if active {
                                palette.accent
                            } else {
                                palette.bg_elevated
                            })
                            .stroke(Stroke::new(
                                1.0_f32,
                                if active {
                                    palette.accent
                                } else {
                                    palette.border
                                },
                            ))
                            .corner_radius(btn_r)
                            .min_size(egui::vec2(54.0, 26.0));

                            if ui
                                .add(btn)
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                chosen_scale = Some(preset);
                            }
                        }
                    });
                    if let Some(new_scale) = chosen_scale {
                        if (app.config.ui_scale - new_scale).abs() > 0.001 {
                            app.config.ui_scale = new_scale;
                            ctx.set_zoom_factor(new_scale);
                            if let Err(err) = app.config.save() {
                                app.push_toast(false, err);
                            }
                        }
                    }

                    ui.add_space(12.0);

                    // 3. Compact 2-column Color Theme tile grid (7 themes)
                    ui.label(
                        RichText::new(tr(lang, "Цветовая схема", "Color theme"))
                            .font(font_semibold(12.5))
                            .color(palette.text_primary),
                    );
                    ui.add_space(6.0);

                    let mut chosen_theme: Option<ThemeId> = None;
                    let cols = if content_w < 290.0 { 1usize } else { 2usize };
                    let gap = 6.0;
                    let tile_w =
                        ((content_w - gap * (cols as f32 - 1.0)) / cols as f32).max(100.0);
                    let tile_h = 28.0;

                    for chunk in ThemeId::ALL.chunks(cols) {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = gap;
                            for &theme_id in chunk {
                                let tp = theme_id.palette_with_accent(app.config.accent);
                                let active = app.config.theme == theme_id;
                                let (rect, resp) = ui.allocate_exact_size(
                                    egui::vec2(tile_w, tile_h),
                                    egui::Sense::click(),
                                );
                                let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                                let tile_r = if tp.is_retro {
                                    CornerRadius::same(1)
                                } else {
                                    CornerRadius::same(6)
                                };
                                let stroke = if active {
                                    Stroke::new(1.6_f32, palette.accent)
                                } else if resp.hovered() {
                                    Stroke::new(1.0_f32, palette.accent_hover)
                                } else {
                                    Stroke::new(1.0_f32, palette.border)
                                };
                                ui.painter().rect_filled(rect, tile_r, tp.bg_canvas);
                                ui.painter()
                                    .rect_stroke(rect, tile_r, stroke, StrokeKind::Inside);

                                let cy = rect.center().y;
                                ui.painter().circle_filled(
                                    egui::pos2(rect.left() + 13.0, cy),
                                    5.2,
                                    tp.bg_card,
                                );
                                ui.painter().circle_stroke(
                                    egui::pos2(rect.left() + 13.0, cy),
                                    5.2,
                                    Stroke::new(1.0_f32, tp.border),
                                );
                                ui.painter().circle_filled(
                                    egui::pos2(rect.left() + 24.5, cy),
                                    5.2,
                                    tp.accent,
                                );
                                let theme_lbl_g = layout_single_line_ellipsis(
                                    ui.painter(),
                                    theme_id.label_for(lang),
                                    if active {
                                        font_semibold(12.0)
                                    } else {
                                        font_regular(12.0)
                                    },
                                    tp.text_primary,
                                    (tile_w - if active { 54.0 } else { 42.0 }).max(36.0),
                                );
                                ui.painter().galley(
                                    egui::pos2(
                                        rect.left() + 36.0,
                                        cy - theme_lbl_g.size().y * 0.5,
                                    ),
                                    theme_lbl_g,
                                    tp.text_primary,
                                );
                                if active {
                                    ui.painter().circle_filled(
                                        egui::pos2(rect.right() - 11.0, cy),
                                        3.2,
                                        palette.accent,
                                    );
                                }
                                if resp.clicked() {
                                    chosen_theme = Some(theme_id);
                                }
                            }
                        });
                        ui.add_space(5.0);
                    }

                    if let Some(new_theme) = chosen_theme {
                        if app.config.theme != new_theme {
                            app.config.theme = new_theme;
                            if let Err(err) = app.config.save() {
                                app.push_toast(false, err);
                            }
                        }
                    }

                    ui.add_space(7.0);

                    // 4. Mini Accent Color Tiles (5 colors + Default reset pill)
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 7.0;
                        ui.spacing_mut().item_spacing.y = 6.0;
                        ui.label(
                            RichText::new(tr(lang, "Акцент:", "Accent:"))
                                .font(font_semibold(12.0))
                                .color(palette.text_secondary),
                        );

                        let mut chosen_accent: Option<Option<AccentColor>> = None;
                        for ac in AccentColor::ALL {
                            let c = ac.color();
                            let active = app.config.accent == Some(ac);
                            let (rect, resp) = ui.allocate_exact_size(
                                egui::vec2(26.0, 26.0),
                                egui::Sense::click(),
                            );
                            let resp = resp
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .on_hover_text(format!("{} ({})", ac.label(lang), ac.hex()));
                            let sw_r = if palette.is_retro {
                                CornerRadius::same(1)
                            } else {
                                CornerRadius::same(6)
                            };
                            ui.painter().rect_filled(rect, sw_r, c);
                            if active {
                                ui.painter().rect_stroke(
                                    rect.expand(1.5),
                                    sw_r,
                                    Stroke::new(2.0_f32, palette.text_primary),
                                    StrokeKind::Outside,
                                );
                                // Crisp contrast checkmark inside tile
                                let lum = 0.2126 * (c.r() as f32 / 255.0)
                                    + 0.7152 * (c.g() as f32 / 255.0)
                                    + 0.0722 * (c.b() as f32 / 255.0);
                                let chk_col = if lum > 0.62 {
                                    Color32::from_rgb(0x0E, 0x14, 0x18)
                                } else {
                                    Color32::WHITE
                                };
                                let p1 = egui::pos2(rect.left() + 7.5, rect.center().y + 0.5);
                                let p2 = egui::pos2(rect.left() + 11.2, rect.center().y + 4.2);
                                let p3 = egui::pos2(rect.right() - 6.8, rect.center().y - 4.0);
                                ui.painter().line_segment([p1, p2], Stroke::new(2.1_f32, chk_col));
                                ui.painter().line_segment([p2, p3], Stroke::new(2.1_f32, chk_col));
                            } else if resp.hovered() {
                                ui.painter().rect_stroke(
                                    rect,
                                    sw_r,
                                    Stroke::new(1.5_f32, palette.text_primary),
                                    StrokeKind::Inside,
                                );
                            }
                            if resp.clicked() {
                                chosen_accent = Some(Some(ac));
                            }
                        }

                        // Reset to theme's default accent
                        let is_default = app.config.accent.is_none();
                        let def_btn = egui::Button::new(
                            RichText::new(tr(lang, "Авто", "Auto"))
                                .font(if is_default {
                                    font_semibold(11.3)
                                } else {
                                    font_regular(11.3)
                                })
                                .color(if is_default {
                                    fg_on_accent
                                } else {
                                    palette.text_secondary
                                }),
                        )
                        .fill(if is_default {
                            palette.accent
                        } else {
                            palette.bg_elevated
                        })
                        .stroke(Stroke::new(
                            1.0_f32,
                            if is_default {
                                palette.accent
                            } else {
                                palette.border
                            },
                        ))
                        .corner_radius(btn_r)
                        .min_size(egui::vec2(48.0, 24.0));
                        if ui
                            .add(def_btn)
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text(tr(
                                lang,
                                "Использовать встроенный акцент текущей темы",
                                "Use the active theme's built-in accent color",
                            ))
                            .clicked()
                        {
                            chosen_accent = Some(None);
                        }

                        if let Some(new_ac) = chosen_accent {
                            if app.config.accent != new_ac {
                                app.config.accent = new_ac;
                                if let Err(err) = app.config.save() {
                                    app.push_toast(false, err);
                                }
                            }
                        }
                    });

                    ui.add_space(11.0);
                    ui.separator();
                    ui.add_space(9.0);

                    // 5. GitHub Updates section
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(tr(lang, "Обновления (GitHub)", "Updates (GitHub)"))
                                .font(font_semibold(12.5))
                                .color(palette.text_primary),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!("v{CURRENT_VERSION}"))
                                    .font(font_regular(11.5))
                                    .color(palette.text_muted),
                            );
                        });
                    });
                    ui.add_space(5.0);

                    let mut trigger_check = false;
                    let mut trigger_install = None;
                    let mut open_url: Option<String> = None;

                    match app.update_status.clone() {
                        UpdateUiState::Idle => {
                            ui.label(
                                RichText::new(tr(
                                    lang,
                                    "Нажмите «Проверить обновления», чтобы сравнить версию с GitHub Releases.",
                                    "Click Check for Updates to compare against GitHub Releases.",
                                ))
                                .font(font_regular(11.3))
                                .color(palette.text_muted),
                            );
                        }
                        UpdateUiState::Checking => {
                            ui.label(
                                RichText::new(tr(
                                    lang,
                                    "Проверка обновлений на GitHub...",
                                    "Checking GitHub Releases...",
                                ))
                                .font(font_regular(11.5))
                                .color(palette.accent_hover),
                            );
                        }
                        UpdateUiState::UpToDate { latest_tag } => {
                            let msg = match lang {
                                Language::Ru => format!("Установлена последняя версия ({latest_tag})."),
                                Language::En => format!("You are up to date ({latest_tag})."),
                            };
                            ui.label(
                                RichText::new(msg)
                                    .font(font_semibold(11.5))
                                    .color(palette.success),
                            );
                        }
                        UpdateUiState::Available(ref info) => {
                            let msg = match lang {
                                Language::Ru => format!(
                                    "Доступна новая версия: {} ({})",
                                    info.tag_name,
                                    format_bytes_lang(info.asset_size, lang)
                                ),
                                Language::En => format!(
                                    "New version available: {} ({})",
                                    info.tag_name,
                                    format_bytes_lang(info.asset_size, lang)
                                ),
                            };
                            ui.label(
                                RichText::new(msg)
                                    .font(font_semibold(11.8))
                                    .color(palette.accent_hover),
                            );
                        }
                        UpdateUiState::Downloading {
                            version,
                            downloaded,
                            total,
                        } => {
                            let frac = if total > 0 {
                                (downloaded as f32 / total as f32).clamp(0.0, 1.0)
                            } else {
                                0.25
                            };
                            let pct = (frac * 100.0).round() as i32;
                            let lbl = match lang {
                                Language::Ru => format!(
                                    "Загрузка v{version}: {pct}% ({} / {})",
                                    format_bytes_lang(downloaded, lang),
                                    format_bytes_lang(total, lang)
                                ),
                                Language::En => format!(
                                    "Downloading v{version}: {pct}% ({} / {})",
                                    format_bytes_lang(downloaded, lang),
                                    format_bytes_lang(total, lang)
                                ),
                            };
                            ui.label(
                                RichText::new(lbl)
                                    .font(font_regular(11.3))
                                    .color(palette.text_secondary),
                            );
                            ui.add_space(3.0);
                            let (bar_rect, _) = ui.allocate_exact_size(
                                egui::vec2(ui.available_width(), 6.0),
                                egui::Sense::hover(),
                            );
                            ui.painter()
                                .rect_filled(bar_rect, CornerRadius::same(3), palette.bg_elevated);
                            let fill_rect = Rect::from_min_size(
                                bar_rect.min,
                                egui::vec2((bar_rect.width() * frac).max(6.0), bar_rect.height()),
                            );
                            ui.painter()
                                .rect_filled(fill_rect, CornerRadius::same(3), palette.accent);
                        }
                        UpdateUiState::Error(err) => {
                            ui.label(
                                RichText::new(err)
                                    .font(font_regular(11.3))
                                    .color(palette.danger),
                            );
                        }
                    }

                    ui.add_space(6.0);

                    let is_busy = matches!(
                        app.update_status,
                        UpdateUiState::Checking | UpdateUiState::Downloading { .. }
                    );
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.spacing_mut().item_spacing.y = 6.0;
                        let check_btn = egui::Button::new(
                            RichText::new(tr(
                                lang,
                                "Проверить обновления",
                                "Check for updates",
                            ))
                            .font(font_semibold(11.8))
                            .color(if is_busy {
                                palette.text_muted
                            } else {
                                palette.text_primary
                            }),
                        )
                        .fill(palette.bg_elevated)
                        .stroke(Stroke::new(1.0_f32, palette.border))
                        .corner_radius(btn_r)
                        .min_size(egui::vec2(142.0, 27.0));
                        if ui
                            .add_enabled(!is_busy, check_btn)
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                        {
                            trigger_check = true;
                        }

                        if let UpdateUiState::Available(ref info) = app.update_status {
                            if info.download_url.is_some() {
                                let upd_btn = egui::Button::new(
                                    RichText::new(tr(lang, "Обновить", "Update now"))
                                        .font(font_semibold(11.8))
                                        .color(fg_on_accent),
                                )
                                .fill(palette.accent)
                                .stroke(Stroke::new(1.0_f32, palette.accent_hover))
                                .corner_radius(btn_r)
                                .min_size(egui::vec2(92.0, 27.0));
                                if ui
                                    .add(upd_btn)
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .clicked()
                                {
                                    trigger_install = Some(info.clone());
                                }
                            }
                        }

                        let gh_url = match app.update_status {
                            UpdateUiState::Available(ref info) => info.html_url.clone(),
                            _ => RELEASES_PAGE_URL.to_string(),
                        };
                        let gh_btn = egui::Button::new(
                            RichText::new("GitHub")
                                .font(font_regular(11.5))
                                .color(palette.text_secondary),
                        )
                        .fill(palette.bg_elevated)
                        .stroke(Stroke::new(1.0_f32, palette.border))
                        .corner_radius(btn_r)
                        .min_size(egui::vec2(62.0, 27.0));
                        if ui
                            .add(gh_btn)
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text(tr(
                                lang,
                                "Открыть страницу релизов на GitHub",
                                "Open GitHub Releases page",
                            ))
                            .clicked()
                        {
                            open_url = Some(gh_url);
                        }
                    });

                    ui.add_space(6.0);
                    let mut auto_upd = app.config.auto_update_on_startup;
                    let auto_resp = ui
                        .checkbox(
                            &mut auto_upd,
                            RichText::new(tr(
                                lang,
                                "Автообновление при запуске",
                                "Auto-update on startup",
                            ))
                            .font(font_regular(12.0))
                            .color(palette.text_primary),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                    if auto_resp.changed() && auto_upd != app.config.auto_update_on_startup {
                        app.config.auto_update_on_startup = auto_upd;
                        if let Err(err) = app.config.save() {
                            app.push_toast(false, err);
                        }
                    }

                    if trigger_check {
                        app.start_update_check(ctx, false);
                    }
                    if let Some(rel) = trigger_install {
                        app.start_update_install(ctx, rel);
                    }
                    if let Some(url) = open_url {
                        open_releases_page(&url);
                    }

                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(8.0);

                    // 6. Reduced motion toggle (compact)
                    let mut rm = app.config.reduced_motion;
                    let rm_resp = ui
                        .checkbox(
                            &mut rm,
                            RichText::new(tr(
                                lang,
                                "Снижение анимации",
                                "Reduced Motion",
                            ))
                            .font(font_regular(12.0))
                            .color(palette.text_primary),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(tr(
                            lang,
                            "Отключает плавные переходы, переливы кнопок и анимацию раскрытия кольца Sunburst (полезно на слабых ПК и по RDP).",
                            "Disables smooth transitions, button sheen, and Sunburst reveal animations (helpful on slower PCs or RDP).",
                        ));
                    if rm_resp.changed() && rm != app.config.reduced_motion {
                        app.config.reduced_motion = rm;
                        apply_animation_pref(ctx, rm);
                        if let Err(err) = app.config.save() {
                            app.push_toast(false, err);
                        }
                    }

                    if matches!(storage_backend(), StorageBackend::MemoryOnly) {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(tr(
                                lang,
                                "Режим только в ОЗУ: этот диск не поддерживает встроенные потоки NTFS, поэтому изменения не сохранятся после закрытия.",
                                "RAM-only mode: this volume does not support NTFS streams, so changes will not persist after closing.",
                            ))
                            .font(font_regular(10.8))
                            .color(palette.warning),
                        );
                    }
                    if let Some(err) = last_persist_error() {
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!(
                                "{}: {err}",
                                tr(lang, "Ошибка сохранения", "Save error")
                            ))
                            .font(font_regular(10.8))
                            .color(palette.danger),
                        );
                    }
                });
        });

    app.show_settings = is_open;
}
