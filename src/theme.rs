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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccentColor {
    Green,
    Blue,
    Orange,
    Pink,
    Mint,
}

impl AccentColor {
    pub const ALL: [AccentColor; 5] = [
        AccentColor::Green,
        AccentColor::Blue,
        AccentColor::Orange,
        AccentColor::Pink,
        AccentColor::Mint,
    ];

    pub fn color(self) -> Color32 {
        match self {
            AccentColor::Green => Color32::from_rgb(0x90, 0xD0, 0x61),
            AccentColor::Blue => Color32::from_rgb(0x58, 0x81, 0xAF),
            AccentColor::Orange => Color32::from_rgb(0xF5, 0x6D, 0x57),
            AccentColor::Pink => Color32::from_rgb(0xEE, 0x7E, 0x74),
            AccentColor::Mint => Color32::from_rgb(0x00, 0x9B, 0x95),
        }
    }

    pub fn hex(self) -> &'static str {
        match self {
            AccentColor::Green => "#90D061",
            AccentColor::Blue => "#5881AF",
            AccentColor::Orange => "#F56D57",
            AccentColor::Pink => "#EE7E74",
            AccentColor::Mint => "#009B95",
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (AccentColor::Green, Language::Ru) => "Зелёный",
            (AccentColor::Green, Language::En) => "Green",
            (AccentColor::Blue, Language::Ru) => "Синий",
            (AccentColor::Blue, Language::En) => "Blue",
            (AccentColor::Orange, Language::Ru) => "Оранжевый",
            (AccentColor::Orange, Language::En) => "Orange",
            (AccentColor::Pink, Language::Ru) => "Розовый",
            (AccentColor::Pink, Language::En) => "Pink",
            (AccentColor::Mint, Language::Ru) => "Мятный",
            (AccentColor::Mint, Language::En) => "Mint",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ThemeId {
    #[default]
    #[serde(alias = "AdamxDark")]
    Graphite,
    Amoled,
    #[serde(alias = "EmeraldNight")]
    Emerald,
    Gray,
    #[serde(alias = "ObsidianDark", alias = "MidnightPurple")]
    Obsidian,
    #[serde(alias = "CleanLight")]
    Light,
    Retro,
}

impl ThemeId {
    pub const ALL: [ThemeId; 7] = [
        ThemeId::Graphite,
        ThemeId::Amoled,
        ThemeId::Emerald,
        ThemeId::Gray,
        ThemeId::Obsidian,
        ThemeId::Light,
        ThemeId::Retro,
    ];

    pub fn label_for(self, lang: Language) -> &'static str {
        match (self, lang) {
            (ThemeId::Graphite, Language::Ru) => "Графит",
            (ThemeId::Graphite, Language::En) => "Graphite",
            (ThemeId::Amoled, _) => "Amoled",
            (ThemeId::Emerald, Language::Ru) => "Изумруд",
            (ThemeId::Emerald, Language::En) => "Emerald",
            (ThemeId::Gray, _) => "Gray",
            (ThemeId::Obsidian, Language::Ru) => "Обсидиан",
            (ThemeId::Obsidian, Language::En) => "Obsidian",
            (ThemeId::Light, Language::Ru) => "Светлая",
            (ThemeId::Light, Language::En) => "Light",
            (ThemeId::Retro, Language::Ru) => "Ретро",
            (ThemeId::Retro, Language::En) => "Retro (Win98)",
        }
    }

    pub fn palette(self) -> ThemePalette {
        match self {
            ThemeId::Graphite => ThemePalette {
                bg_canvas: Color32::from_rgb(0x11, 0x15, 0x1B),
                bg_sidebar: Color32::from_rgb(0x0D, 0x10, 0x15),
                bg_card: Color32::from_rgb(0x17, 0x1C, 0x24),
                bg_elevated: Color32::from_rgb(0x1E, 0x25, 0x2F),
                bg_row_hover: Color32::from_rgb(0x21, 0x29, 0x35),
                bg_row_selected: Color32::from_rgb(0x19, 0x28, 0x36),
                border: Color32::from_rgb(0x28, 0x32, 0x40),
                border_subtle: Color32::from_rgb(0x1F, 0x27, 0x33),
                accent: Color32::from_rgb(0x58, 0x81, 0xAF),
                accent_hover: Color32::from_rgb(0x73, 0x9C, 0xC8),
                text_primary: Color32::from_rgb(0xEC, 0xF1, 0xF6),
                text_secondary: Color32::from_rgb(0x98, 0xA6, 0xB8),
                text_muted: Color32::from_rgb(0x69, 0x78, 0x8D),
                warning: Color32::from_rgb(0xF5, 0x9E, 0x0B),
                success: Color32::from_rgb(0x22, 0xC5, 0x5E),
                danger: Color32::from_rgb(0xEF, 0x44, 0x44),
                is_dark: true,
                is_retro: false,
            },
            ThemeId::Amoled => ThemePalette {
                bg_canvas: Color32::from_rgb(0x00, 0x00, 0x00),
                bg_sidebar: Color32::from_rgb(0x03, 0x03, 0x04),
                bg_card: Color32::from_rgb(0x0A, 0x0A, 0x0C),
                bg_elevated: Color32::from_rgb(0x14, 0x14, 0x18),
                bg_row_hover: Color32::from_rgb(0x18, 0x18, 0x1E),
                bg_row_selected: Color32::from_rgb(0x10, 0x1E, 0x24),
                border: Color32::from_rgb(0x22, 0x22, 0x28),
                border_subtle: Color32::from_rgb(0x16, 0x16, 0x1B),
                accent: Color32::from_rgb(0x00, 0x9B, 0x95),
                accent_hover: Color32::from_rgb(0x28, 0xB8, 0xB2),
                text_primary: Color32::from_rgb(0xF3, 0xF4, 0xF6),
                text_secondary: Color32::from_rgb(0x9E, 0xA3, 0xAE),
                text_muted: Color32::from_rgb(0x66, 0x6B, 0x76),
                warning: Color32::from_rgb(0xF5, 0x9E, 0x0B),
                success: Color32::from_rgb(0x22, 0xC5, 0x5E),
                danger: Color32::from_rgb(0xEF, 0x44, 0x44),
                is_dark: true,
                is_retro: false,
            },
            ThemeId::Emerald => ThemePalette {
                bg_canvas: Color32::from_rgb(0x0B, 0x15, 0x13),
                bg_sidebar: Color32::from_rgb(0x08, 0x10, 0x0E),
                bg_card: Color32::from_rgb(0x11, 0x20, 0x1D),
                bg_elevated: Color32::from_rgb(0x17, 0x2B, 0x27),
                bg_row_hover: Color32::from_rgb(0x1A, 0x30, 0x2B),
                bg_row_selected: Color32::from_rgb(0x14, 0x33, 0x2A),
                border: Color32::from_rgb(0x22, 0x3D, 0x36),
                border_subtle: Color32::from_rgb(0x18, 0x2D, 0x28),
                accent: Color32::from_rgb(0x00, 0x9B, 0x95),
                accent_hover: Color32::from_rgb(0x2A, 0xBF, 0xB8),
                text_primary: Color32::from_rgb(0xEB, 0xFA, 0xF5),
                text_secondary: Color32::from_rgb(0x90, 0xB5, 0xAA),
                text_muted: Color32::from_rgb(0x5F, 0x84, 0x79),
                warning: Color32::from_rgb(0xF5, 0x9E, 0x0B),
                success: Color32::from_rgb(0x34, 0xD3, 0x99),
                danger: Color32::from_rgb(0xF8, 0x71, 0x71),
                is_dark: true,
                is_retro: false,
            },
            ThemeId::Gray => ThemePalette {
                bg_canvas: Color32::from_rgb(0x20, 0x22, 0x25),
                bg_sidebar: Color32::from_rgb(0x1B, 0x1D, 0x20),
                bg_card: Color32::from_rgb(0x28, 0x2B, 0x30),
                bg_elevated: Color32::from_rgb(0x32, 0x36, 0x3C),
                bg_row_hover: Color32::from_rgb(0x36, 0x3A, 0x41),
                bg_row_selected: Color32::from_rgb(0x2C, 0x37, 0x44),
                border: Color32::from_rgb(0x3E, 0x43, 0x4B),
                border_subtle: Color32::from_rgb(0x31, 0x35, 0x3C),
                accent: Color32::from_rgb(0x58, 0x81, 0xAF),
                accent_hover: Color32::from_rgb(0x74, 0x9D, 0xCA),
                text_primary: Color32::from_rgb(0xEE, 0xF0, 0xF3),
                text_secondary: Color32::from_rgb(0xAD, 0xB3, 0xBC),
                text_muted: Color32::from_rgb(0x7E, 0x86, 0x91),
                warning: Color32::from_rgb(0xF5, 0x9E, 0x0B),
                success: Color32::from_rgb(0x34, 0xC7, 0x59),
                danger: Color32::from_rgb(0xEF, 0x53, 0x50),
                is_dark: true,
                is_retro: false,
            },
            ThemeId::Obsidian => ThemePalette {
                bg_canvas: Color32::from_rgb(0x0D, 0x0D, 0x12),
                bg_sidebar: Color32::from_rgb(0x09, 0x09, 0x0D),
                bg_card: Color32::from_rgb(0x13, 0x14, 0x1B),
                bg_elevated: Color32::from_rgb(0x1B, 0x1C, 0x26),
                bg_row_hover: Color32::from_rgb(0x1E, 0x20, 0x2C),
                bg_row_selected: Color32::from_rgb(0x19, 0x22, 0x35),
                border: Color32::from_rgb(0x28, 0x2A, 0x38),
                border_subtle: Color32::from_rgb(0x1E, 0x20, 0x2C),
                accent: Color32::from_rgb(0xF5, 0x6D, 0x57),
                accent_hover: Color32::from_rgb(0xFA, 0x8B, 0x77),
                text_primary: Color32::from_rgb(0xF1, 0xF3, 0xF8),
                text_secondary: Color32::from_rgb(0x9E, 0xA2, 0xB4),
                text_muted: Color32::from_rgb(0x6D, 0x72, 0x86),
                warning: Color32::from_rgb(0xF5, 0x9E, 0x0B),
                success: Color32::from_rgb(0x22, 0xC5, 0x5E),
                danger: Color32::from_rgb(0xEF, 0x44, 0x44),
                is_dark: true,
                is_retro: false,
            },
            ThemeId::Light => ThemePalette {
                // Soft matte light gray — comfortable on eyes, never blinding pure white
                bg_canvas: Color32::from_rgb(0xE4, 0xE7, 0xEC),
                bg_sidebar: Color32::from_rgb(0xDC, 0xE0, 0xE7),
                bg_card: Color32::from_rgb(0xED, 0xF0, 0xF4),
                bg_elevated: Color32::from_rgb(0xDF, 0xE3, 0xEA),
                bg_row_hover: Color32::from_rgb(0xD6, 0xDC, 0xE5),
                bg_row_selected: Color32::from_rgb(0xCE, 0xDA, 0xEA),
                border: Color32::from_rgb(0xC4, 0xCB, 0xD6),
                border_subtle: Color32::from_rgb(0xD1, 0xD7, 0xE0),
                accent: Color32::from_rgb(0x58, 0x81, 0xAF),
                accent_hover: Color32::from_rgb(0x42, 0x6A, 0x96),
                text_primary: Color32::from_rgb(0x1A, 0x22, 0x30),
                text_secondary: Color32::from_rgb(0x44, 0x51, 0x64),
                text_muted: Color32::from_rgb(0x64, 0x71, 0x84),
                warning: Color32::from_rgb(0xB4, 0x53, 0x09),
                success: Color32::from_rgb(0x15, 0x80, 0x3D),
                danger: Color32::from_rgb(0xB9, 0x1C, 0x1C),
                is_dark: false,
                is_retro: false,
            },
            ThemeId::Retro => ThemePalette {
                // Classic Windows 98 battleship gray & navy palette
                bg_canvas: Color32::from_rgb(0xC0, 0xC0, 0xC0),
                bg_sidebar: Color32::from_rgb(0xB8, 0xB8, 0xB8),
                bg_card: Color32::from_rgb(0xD4, 0xD0, 0xC8),
                bg_elevated: Color32::from_rgb(0xE0, 0xDD, 0xD5),
                bg_row_hover: Color32::from_rgb(0xC8, 0xC4, 0xBC),
                bg_row_selected: Color32::from_rgb(0xB4, 0xC2, 0xD8),
                border: Color32::from_rgb(0x80, 0x80, 0x80),
                border_subtle: Color32::from_rgb(0x9A, 0x9A, 0x9A),
                accent: Color32::from_rgb(0x00, 0x00, 0x80),
                accent_hover: Color32::from_rgb(0x10, 0x84, 0xD0),
                text_primary: Color32::from_rgb(0x00, 0x00, 0x00),
                text_secondary: Color32::from_rgb(0x22, 0x22, 0x22),
                text_muted: Color32::from_rgb(0x55, 0x55, 0x55),
                warning: Color32::from_rgb(0xB8, 0x5A, 0x00),
                success: Color32::from_rgb(0x00, 0x6E, 0x00),
                danger: Color32::from_rgb(0xAA, 0x00, 0x00),
                is_dark: false,
                is_retro: true,
            },
        }
    }

    pub fn palette_with_accent(self, accent: Option<AccentColor>) -> ThemePalette {
        let mut p = self.palette();
        if let Some(ac) = accent {
            let c = ac.color();
            p.accent = c;
            p.accent_hover = if p.is_dark {
                lerp_color(c, Color32::WHITE, 0.20)
            } else {
                lerp_color(c, Color32::BLACK, 0.16)
            };
            let tint = if p.is_dark { 0.22 } else { 0.18 };
            p.bg_row_selected = lerp_color(p.bg_card, c, tint);
        }
        p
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
    pub is_retro: bool,
}

impl ThemePalette {
    /// Returns high-contrast foreground color (dark slate or white) for text rendered on `self.accent`.
    pub fn accent_fg(&self) -> Color32 {
        let r = self.accent.r() as f32 / 255.0;
        let g = self.accent.g() as f32 / 255.0;
        let b = self.accent.b() as f32 / 255.0;
        let lum = 0.2126 * r + 0.7152 * g + 0.0722 * b;
        if lum > 0.62 {
            Color32::from_rgb(0x0E, 0x14, 0x18)
        } else {
            Color32::WHITE
        }
    }

    pub fn apply_to_ctx(&self, ctx: &egui::Context) {
        let mut visuals = if self.is_dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };

        let win_r = if self.is_retro {
            CornerRadius::same(2)
        } else {
            CornerRadius::same(12)
        };
        let menu_r = if self.is_retro {
            CornerRadius::same(1)
        } else {
            CornerRadius::same(8)
        };
        let r = if self.is_retro {
            CornerRadius::same(1)
        } else {
            CornerRadius::same(7)
        };
        let fg_on_accent = self.accent_fg();

        visuals.panel_fill = self.bg_canvas;
        visuals.window_fill = self.bg_card;
        visuals.window_stroke = Stroke::new(1.0_f32, self.border);
        visuals.window_corner_radius = win_r;
        visuals.menu_corner_radius = menu_r;
        visuals.faint_bg_color = self.bg_row_hover;
        visuals.extreme_bg_color = self.bg_canvas;
        visuals.override_text_color = Some(self.text_primary);
        visuals.hyperlink_color = self.accent_hover;
        visuals.warn_fg_color = self.warning;
        visuals.error_fg_color = self.danger;

        visuals.selection.bg_fill = self.accent;
        visuals.selection.stroke = Stroke::new(1.0_f32, fg_on_accent);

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
        visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, fg_on_accent);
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

pub fn apply_animation_pref(ctx: &egui::Context, reduced_motion: bool) {
    ctx.style_mut(|style| {
        style.animation_time = if reduced_motion { 0.0 } else { 0.14 };
    });
}
