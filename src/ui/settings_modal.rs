use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke};

use crate::config::UI_SCALE_PRESETS;
use crate::i18n::{tr, Language};
use crate::storage::{storage_backend, StorageBackend};
use crate::theme::{font_regular, font_semibold, ThemeId, ThemePalette};
use crate::ui::TrixApp;

pub fn render(app: &mut TrixApp, ctx: &egui::Context, palette: ThemePalette) {
    if !app.show_settings {
        return;
    }

    let lang = app.config.language;
    let mut is_open = app.show_settings;
    let screen = ctx.screen_rect();
    let win_w = (screen.width() - 48.0).clamp(300.0, 450.0);
    let max_body_h = (screen.height() - 108.0).clamp(180.0, 560.0);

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
                .inner_margin(Margin::same(18))
                .stroke(Stroke::new(1.0_f32, palette.border))
                .corner_radius(CornerRadius::same(12)),
        )
        .show(ctx, |ui| {
            ui.set_width((win_w - 36.0).max(260.0));
            egui::ScrollArea::vertical()
                .id_salt("settings_modal_scroll")
                .max_height(max_body_h)
                .auto_shrink([false, true])
                .show(ui, |ui| {

            // Language switcher
            ui.label(
                RichText::new(tr(lang, "Язык интерфейса", "Language"))
                    .font(font_semibold(13.5))
                    .color(palette.text_primary),
            );
            ui.add_space(8.0);

            let mut chosen_lang: Option<Language> = None;
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                for option in Language::ALL {
                    let active = app.config.language == option;
                    let btn = egui::Button::new(
                        RichText::new(option.label())
                            .font(if active {
                                font_semibold(13.0)
                            } else {
                                font_regular(13.0)
                            })
                            .color(if active {
                                Color32::WHITE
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
                    .corner_radius(CornerRadius::same(7))
                    .min_size(egui::vec2(114.0, 32.0));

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

            ui.add_space(16.0);

            // UI Scale switcher
            ui.label(
                RichText::new(tr(lang, "Размер интерфейса", "Interface scale"))
                    .font(font_semibold(13.5))
                    .color(palette.text_primary),
            );
            ui.add_space(8.0);

            let mut chosen_scale: Option<f32> = None;
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.spacing_mut().item_spacing.y = 6.0;
                for &preset in &UI_SCALE_PRESETS {
                    let active = (app.config.ui_scale - preset).abs() < 0.01;
                    let label = format!("{}%", (preset * 100.0).round() as i32);
                    let btn = egui::Button::new(
                        RichText::new(label)
                            .font(if active {
                                font_semibold(12.5)
                            } else {
                                font_regular(12.5)
                            })
                            .color(if active {
                                Color32::WHITE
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
                    .corner_radius(CornerRadius::same(7))
                    .min_size(egui::vec2(60.0, 30.0));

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

            ui.add_space(16.0);

            // Color theme switcher
            ui.label(
                RichText::new(tr(lang, "Цветовая схема", "Color theme"))
                    .font(font_semibold(13.5))
                    .color(palette.text_primary),
            );
            ui.add_space(8.0);

            let mut chosen_theme: Option<ThemeId> = None;

            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 6.0;
                for theme_id in ThemeId::ALL {
                    let tp = theme_id.palette();
                    let active = app.config.theme == theme_id;
                    let size = egui::vec2(ui.available_width(), 38.0);
                    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click());
                    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);

                    let stroke = if active {
                        Stroke::new(1.5_f32, palette.accent)
                    } else if resp.hovered() {
                        Stroke::new(1.0_f32, palette.accent_hover)
                    } else {
                        Stroke::new(1.0_f32, palette.border)
                    };

                    ui.painter()
                        .rect_filled(rect, CornerRadius::same(8), tp.bg_canvas);
                    ui.painter().rect_stroke(
                        rect,
                        CornerRadius::same(8),
                        stroke,
                        egui::StrokeKind::Inside,
                    );

                    let cy = rect.center().y;
                    ui.painter()
                        .circle_filled(egui::pos2(rect.left() + 18.0, cy), 7.0, tp.bg_card);
                    ui.painter().circle_stroke(
                        egui::pos2(rect.left() + 18.0, cy),
                        7.0,
                        Stroke::new(1.0_f32, tp.border),
                    );
                    ui.painter()
                        .circle_filled(egui::pos2(rect.left() + 34.0, cy), 7.0, tp.accent);

                    ui.painter().text(
                        egui::pos2(rect.left() + 52.0, cy),
                        egui::Align2::LEFT_CENTER,
                        theme_id.label_for(app.config.language),
                        font_semibold(13.0),
                        tp.text_primary,
                    );

                    if active {
                        ui.painter().text(
                            egui::pos2(rect.right() - 14.0, cy),
                            egui::Align2::RIGHT_CENTER,
                            tr(app.config.language, "Активна", "Active"),
                            font_semibold(11.5),
                            tp.accent_hover,
                        );
                    }

                    if resp.clicked() {
                        chosen_theme = Some(theme_id);
                    }
                }
            });

            if let Some(new_theme) = chosen_theme {
                if app.config.theme != new_theme {
                    app.config.theme = new_theme;
                    if let Err(err) = app.config.save() {
                        app.push_toast(false, err);
                    }
                }
            }

            ui.add_space(14.0);
            ui.separator();
            ui.add_space(10.0);

            ui.label(
                RichText::new(tr(app.config.language, "Портативность", "Portability"))
                    .font(font_semibold(12.5))
                    .color(palette.text_primary),
            );
            ui.add_space(4.0);
            let port_desc = match storage_backend() {
                StorageBackend::EmbeddedExeStream => tr(
                    app.config.language,
                    "100% портативный режим: один .exe без config.json и без записей в реестре. Настройки, бэкап реестра и отложенные следы хранятся прямо внутри самого .exe (встроенный поток NTFS). Удалите .exe — на ПК не останется ни одного следа.",
                    "100% portable mode: single .exe with no config.json and no registry keys. Settings, registry backup, and deferred traces are stored directly inside the .exe itself (NTFS stream). Delete the .exe and zero traces remain.",
                ),
                StorageBackend::MemoryOnly => tr(
                    app.config.language,
                    "100% без следов (режим памяти): этот диск (FAT32/exFAT или только чтение) не поддерживает встроенные потоки NTFS, поэтому настройки и бэкап хранятся в оперативной памяти до закрытия. Файлы и ключи реестра не создаются.",
                    "100% zero-trace (RAM mode): this drive (FAT32/exFAT or read-only) does not support NTFS streams, so settings and backup stay in memory until exit. Zero files or registry keys are created.",
                ),
            };
            ui.label(
                RichText::new(port_desc)
                    .font(font_regular(11.5))
                    .color(palette.text_secondary),
            );
                });
        });

    app.show_settings = is_open;
}
