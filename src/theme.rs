use eframe::egui::{self, Color32, CornerRadius, FontFamily, FontId, Stroke};
use serde::{Deserialize, Serialize};

use crate::i18n::Language;

pub fn font_regular(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

pub fn font_semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("semibold".into()))
}

pub fn font_bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("bold".into()))
}

pub fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0_f32, 1.0_f32);
    let mix = |x: u8, y: u8| -> u8 {
        ((x as f32) + ((y as f32) - (x as f32)) * t)
            .round()
            .clamp(0.0, 255.0) as u8
    };
    Color32::from_rgba_unmultiplied(
        mix(a.r(), b.r()),
        mix(a.g(), b.g()),
        mix(a.b(), b.b()),
        mix(a.a(), b.a()),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ThemeId {
    #[default]
    AdamxDark,
    MidnightPurple,
    ObsidianDark,
    EmeraldNight,
    CleanLight,
}

impl ThemeId {
    pub const ALL: [ThemeId; 5] = [
        ThemeId::AdamxDark,
        ThemeId::MidnightPurple,
        ThemeId::ObsidianDark,
        ThemeId::EmeraldNight,
        ThemeId::CleanLight,
    ];

    pub fn label_for(self, lang: Language) -> &'static str {
        match (self, lang) {
            (ThemeId::AdamxDark, Language::Ru) => "Графит (Adamx)",
            (ThemeId::AdamxDark, Language::En) => "Slate Dark (Adamx)",
            (ThemeId::MidnightPurple, Language::Ru) => "Тёмно-фиолетовая",
            (ThemeId::MidnightPurple, Language::En) => "Midnight Purple",
            (ThemeId::ObsidianDark, Language::Ru) => "Обсидиан",
            (ThemeId::ObsidianDark, Language::En) => "Obsidian Dark",
            (ThemeId::EmeraldNight, Language::Ru) => "Изумрудная ночь",
            (ThemeId::EmeraldNight, Language::En) => "Emerald Night",
            (ThemeId::CleanLight, Language::Ru) => "Светлая",
            (ThemeId::CleanLight, Language::En) => "Clean Light",
        }
    }

    pub fn palette(self) -> ThemePalette {
        match self {
            ThemeId::AdamxDark => ThemePalette {
                bg_canvas: Color32::from_rgb(0x0E, 0x13, 0x18),
                bg_sidebar: Color32::from_rgb(0x0A, 0x0E, 0x13),
                bg_card: Color32::from_rgb(0x14, 0x1A, 0x22),
                bg_elevated: Color32::from_rgb(0x19, 0x21, 0x2B),
                bg_row_hover: Color32::from_rgb(0x1A, 0x23, 0x2E),
                bg_row_selected: Color32::from_rgb(0x15, 0x24, 0x33),
                border: Color32::from_rgb(0x21, 0x2B, 0x38),
                border_subtle: Color32::from_rgb(0x1B, 0x23, 0x2E),
                accent: Color32::from_rgb(0x0E, 0xA5, 0xE9),
                accent_hover: Color32::from_rgb(0x38, 0xBD, 0xF8),
                text_primary: Color32::from_rgb(0xED, 0xF2, 0xF7),
                text_secondary: Color32::from_rgb(0x94, 0xA3, 0xB8),
                text_muted: Color32::from_rgb(0x64, 0x74, 0x8B),
                warning: Color32::from_rgb(0xF5, 0x9E, 0x0B),
                success: Color32::from_rgb(0x22, 0xC5, 0x5E),
                danger: Color32::from_rgb(0xEF, 0x44, 0x44),
                is_dark: true,
            },
            ThemeId::MidnightPurple => ThemePalette {
                bg_canvas: Color32::from_rgb(0x0E, 0x0B, 0x1D),
                bg_sidebar: Color32::from_rgb(0x0A, 0x08, 0x16),
                bg_card: Color32::from_rgb(0x14, 0x10, 0x28),
                bg_elevated: Color32::from_rgb(0x1B, 0x16, 0x34),
                bg_row_hover: Color32::from_rgb(0x1D, 0x17, 0x38),
                bg_row_selected: Color32::from_rgb(0x19, 0x1C, 0x3E),
                border: Color32::from_rgb(0x28, 0x21, 0x48),
                border_subtle: Color32::from_rgb(0x1F, 0x19, 0x3A),
                accent: Color32::from_rgb(0x3B, 0x82, 0xF6),
                accent_hover: Color32::from_rgb(0x60, 0xA5, 0xFA),
                text_primary: Color32::from_rgb(0xF2, 0xF1, 0xFA),
                text_secondary: Color32::from_rgb(0xA6, 0x9F, 0xC4),
                text_muted: Color32::from_rgb(0x73, 0x6C, 0x94),
                warning: Color32::from_rgb(0xF5, 0x9E, 0x0B),
                success: Color32::from_rgb(0x22, 0xC5, 0x5E),
                danger: Color32::from_rgb(0xEF, 0x44, 0x44),
                is_dark: true,
            },
            ThemeId::ObsidianDark => ThemePalette {
                bg_canvas: Color32::from_rgb(0x10, 0x11, 0x14),
                bg_sidebar: Color32::from_rgb(0x0C, 0x0D, 0x10),
                bg_card: Color32::from_rgb(0x16, 0x18, 0x1D),
                bg_elevated: Color32::from_rgb(0x1D, 0x20, 0x27),
                bg_row_hover: Color32::from_rgb(0x1F, 0x22, 0x2A),
                bg_row_selected: Color32::from_rgb(0x18, 0x22, 0x32),
                border: Color32::from_rgb(0x27, 0x2B, 0x34),
                border_subtle: Color32::from_rgb(0x1F, 0x22, 0x2A),
                accent: Color32::from_rgb(0x3B, 0x82, 0xF6),
                accent_hover: Color32::from_rgb(0x60, 0xA5, 0xFA),
                text_primary: Color32::from_rgb(0xF1, 0xF5, 0xF9),
                text_secondary: Color32::from_rgb(0x9C, 0xA3, 0xAF),
                text_muted: Color32::from_rgb(0x6B, 0x72, 0x80),
                warning: Color32::from_rgb(0xF5, 0x9E, 0x0B),
                success: Color32::from_rgb(0x22, 0xC5, 0x5E),
                danger: Color32::from_rgb(0xEF, 0x44, 0x44),
                is_dark: true,
            },
            ThemeId::EmeraldNight => ThemePalette {
                bg_canvas: Color32::from_rgb(0x0A, 0x13, 0x12),
                bg_sidebar: Color32::from_rgb(0x07, 0x0E, 0x0D),
                bg_card: Color32::from_rgb(0x10, 0x1D, 0x1B),
                bg_elevated: Color32::from_rgb(0x16, 0x27, 0x24),
                bg_row_hover: Color32::from_rgb(0x17, 0x2A, 0x27),
                bg_row_selected: Color32::from_rgb(0x12, 0x2D, 0x26),
                border: Color32::from_rgb(0x1E, 0x36, 0x31),
                border_subtle: Color32::from_rgb(0x17, 0x2A, 0x26),
                accent: Color32::from_rgb(0x10, 0xB9, 0x81),
                accent_hover: Color32::from_rgb(0x34, 0xD3, 0x99),
                text_primary: Color32::from_rgb(0xEC, 0xFD, 0xF5),
                text_secondary: Color32::from_rgb(0x8E, 0xB2, 0xA7),
                text_muted: Color32::from_rgb(0x5E, 0x82, 0x77),
                warning: Color32::from_rgb(0xF5, 0x9E, 0x0B),
                success: Color32::from_rgb(0x34, 0xD3, 0x99),
                danger: Color32::from_rgb(0xF8, 0x71, 0x71),
                is_dark: true,
            },
            ThemeId::CleanLight => ThemePalette {
                bg_canvas: Color32::from_rgb(0xF4, 0xF6, 0xFA),
                bg_sidebar: Color32::from_rgb(0xFB, 0xFC, 0xFE),
                bg_card: Color32::from_rgb(0xFF, 0xFF, 0xFF),
                bg_elevated: Color32::from_rgb(0xF1, 0xF5, 0xF9),
                bg_row_hover: Color32::from_rgb(0xF1, 0xF5, 0xFB),
                bg_row_selected: Color32::from_rgb(0xE8, 0xF2, 0xFE),
                border: Color32::from_rgb(0xDC, 0xE3, 0xEE),
                border_subtle: Color32::from_rgb(0xEA, 0xEF, 0xF6),
                accent: Color32::from_rgb(0x02, 0x84, 0xC7),
                accent_hover: Color32::from_rgb(0x03, 0x69, 0xA1),
                text_primary: Color32::from_rgb(0x0F, 0x17, 0x2A),
                text_secondary: Color32::from_rgb(0x47, 0x55, 0x69),
                text_muted: Color32::from_rgb(0x64, 0x74, 0x8B),
                warning: Color32::from_rgb(0xD9, 0x77, 0x06),
                success: Color32::from_rgb(0x16, 0xA3, 0x4A),
                danger: Color32::from_rgb(0xDC, 0x26, 0x26),
                is_dark: false,
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    pub bg_canvas: Color32,
    pub bg_sidebar: Color32,
    pub bg_card: Color32,
    pub bg_elevated: Color32,
    pub bg_row_hover: Color32,
    pub bg_row_selected: Color32,
    pub border: Color32,
    pub border_subtle: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub warning: Color32,
    pub success: Color32,
    pub danger: Color32,
    pub is_dark: bool,
}

impl ThemePalette {
    pub fn apply_to_ctx(&self, ctx: &egui::Context) {
        let mut visuals = if self.is_dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };

        visuals.panel_fill = self.bg_canvas;
        visuals.window_fill = self.bg_card;
        visuals.window_stroke = Stroke::new(1.0_f32, self.border);
        visuals.window_corner_radius = CornerRadius::same(12);
        visuals.menu_corner_radius = CornerRadius::same(8);
        visuals.faint_bg_color = self.bg_row_hover;
        visuals.extreme_bg_color = self.bg_canvas;
        visuals.override_text_color = Some(self.text_primary);
        visuals.hyperlink_color = self.accent_hover;
        visuals.warn_fg_color = self.warning;
        visuals.error_fg_color = self.danger;

        visuals.selection.bg_fill = self.accent;
        visuals.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);

        let r = CornerRadius::same(7);

        visuals.widgets.noninteractive.bg_fill = self.bg_card;
        visuals.widgets.noninteractive.weak_bg_fill = self.bg_card;
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, self.border_subtle);
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, self.text_primary);
        visuals.widgets.noninteractive.corner_radius = r;

        visuals.widgets.inactive.bg_fill = self.bg_elevated;
        visuals.widgets.inactive.weak_bg_fill = self.bg_elevated;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, self.border);
        visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, self.text_primary);
        visuals.widgets.inactive.corner_radius = r;

        visuals.widgets.hovered.bg_fill = self.bg_row_hover;
        visuals.widgets.hovered.weak_bg_fill = self.bg_row_hover;
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, self.accent);
        visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, self.text_primary);
        visuals.widgets.hovered.corner_radius = r;

        visuals.widgets.active.bg_fill = self.accent;
        visuals.widgets.active.weak_bg_fill = self.accent;
        visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, self.accent_hover);
        visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
        visuals.widgets.active.corner_radius = r;

        visuals.widgets.open.bg_fill = self.bg_row_hover;
        visuals.widgets.open.weak_bg_fill = self.bg_row_hover;
        visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, self.accent);
        visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, self.text_primary);
        visuals.widgets.open.corner_radius = r;

        ctx.set_visuals(visuals);
        ctx.style_mut(|style| {
            style.interaction.selectable_labels = false;
            style.interaction.tooltip_delay = 0.25;
            style.animation_time = 0.14;
            style.spacing.scroll.bar_width = 6.0;
            style.spacing.scroll.floating = true;
        });
    }
}
