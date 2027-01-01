use serde::{Deserialize, Serialize};

use crate::i18n::{Language, SizeUnit};
use crate::theme::{AccentColor, ThemeId};

pub const UI_SCALE_MIN: f32 = 0.80;
pub const UI_SCALE_MAX: f32 = 1.50;
pub const UI_SCALE_PRESETS: [f32; 6] = [0.85, 0.9, 1.0, 1.1, 1.25, 1.4];

fn default_ui_scale() -> f32 {
    1.0_f32
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum MapColorScheme {
    #[default]
    #[serde(alias = "Vivid")]
    ClassicWiz,
    #[serde(alias = "Neon")]
    CyberNeon,
    #[serde(alias = "Pastel")]
    SoftFlat,
    SunsetMetal,
}

impl MapColorScheme {
    pub const ALL: [MapColorScheme; 4] = [
        MapColorScheme::ClassicWiz,
        MapColorScheme::CyberNeon,
        MapColorScheme::SoftFlat,
        MapColorScheme::SunsetMetal,
    ];

    #[allow(dead_code)]
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (MapColorScheme::ClassicWiz, Language::Ru) => "Классика (WizTree)",
            (MapColorScheme::ClassicWiz, Language::En) => "Classic (WizTree)",
            (MapColorScheme::CyberNeon, Language::Ru) => "Неон (Стекло)",
            (MapColorScheme::CyberNeon, Language::En) => "Neon Glass",
            (MapColorScheme::SoftFlat, Language::Ru) => "Пастель (Мягкий)",
            (MapColorScheme::SoftFlat, Language::En) => "Soft Matte",
            (MapColorScheme::SunsetMetal, Language::Ru) => "Металлик (Рельеф)",
            (MapColorScheme::SunsetMetal, Language::En) => "Metallic Bevel",
        }
    }

    pub fn short_label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (MapColorScheme::ClassicWiz, Language::Ru) => "Классика",
            (MapColorScheme::ClassicWiz, Language::En) => "Classic",
            (MapColorScheme::CyberNeon, Language::Ru) => "Неон",
            (MapColorScheme::CyberNeon, Language::En) => "Neon",
            (MapColorScheme::SoftFlat, Language::Ru) => "Пастель",
            (MapColorScheme::SoftFlat, Language::En) => "Soft",
            (MapColorScheme::SunsetMetal, Language::Ru) => "Металлик",
            (MapColorScheme::SunsetMetal, Language::En) => "Metallic",
        }
    }

    /// `[gap_rgb, accent1_rgb, accent2_rgb]` used for miniature swatch previews in Settings.
    pub fn preview_colors(self) -> [[u8; 3]; 3] {
        match self {
            MapColorScheme::ClassicWiz => [[34, 38, 44], [202, 108, 28], [32, 146, 56]],
            MapColorScheme::CyberNeon => [[8, 12, 22], [28, 224, 248], [238, 52, 206]],
            MapColorScheme::SoftFlat => [[52, 58, 68], [134, 198, 168], [198, 152, 218]],
            MapColorScheme::SunsetMetal => [[24, 21, 28], [206, 134, 52], [82, 118, 202]],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ScanPerfProfile {
    #[default]
    Auto,
    Eco,
    Balanced,
    MaxSpeed,
}

impl ScanPerfProfile {
    pub const ALL: [ScanPerfProfile; 4] = [
        ScanPerfProfile::Auto,
        ScanPerfProfile::Eco,
        ScanPerfProfile::Balanced,
        ScanPerfProfile::MaxSpeed,
    ];

    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (ScanPerfProfile::Auto, Language::Ru) => "Авто",
            (ScanPerfProfile::Auto, Language::En) => "Auto",
            (ScanPerfProfile::Eco, Language::Ru) => "Тихий",
            (ScanPerfProfile::Eco, Language::En) => "Eco",
            (ScanPerfProfile::Balanced, Language::Ru) => "Баланс",
            (ScanPerfProfile::Balanced, Language::En) => "Balanced",
            (ScanPerfProfile::MaxSpeed, Language::Ru) => "Макс.",
            (ScanPerfProfile::MaxSpeed, Language::En) => "Max",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiskAnalyzerSettings {
    #[serde(default)]
    pub size_unit: SizeUnit,
    #[serde(default = "default_true")]
    pub auto_scan_on_select: bool,
    #[serde(default = "default_true")]
    pub show_file_types: bool,
    #[serde(default = "default_true")]
    pub show_treemap: bool,
    #[serde(default)]
    pub show_free_space_on_map: bool,
    #[serde(default = "default_true")]
    pub show_map_labels: bool,
    #[serde(default)]
    pub map_color_scheme: MapColorScheme,
    #[serde(default)]
    pub scan_perf_profile: ScanPerfProfile,
}

impl Default for DiskAnalyzerSettings {
    fn default() -> Self {
        Self {
            size_unit: SizeUnit::Dynamic,
            auto_scan_on_select: true,
            show_file_types: true,
            show_treemap: true,
            show_free_space_on_map: false,
            show_map_labels: true,
            map_color_scheme: MapColorScheme::ClassicWiz,
            scan_perf_profile: ScanPerfProfile::Auto,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppConfig {
    #[serde(default)]
    pub theme: ThemeId,
    #[serde(default)]
    pub accent: Option<AccentColor>,
    #[serde(default)]
    pub language: Language,
    #[serde(default = "default_ui_scale")]
    pub ui_scale: f32,
    #[serde(default)]
    pub reduced_motion: bool,
    #[serde(default)]
    pub auto_update_on_startup: bool,
    #[serde(default)]
    pub disk_settings: DiskAnalyzerSettings,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            theme: ThemeId::Graphite,
            accent: None,
            language: Language::Ru,
            ui_scale: default_ui_scale(),
            reduced_motion: false,
            auto_update_on_startup: false,
            disk_settings: DiskAnalyzerSettings::default(),
        }
    }
}

impl AppConfig {
    pub fn load() -> Self {
        crate::storage::load_config()
    }

    pub fn save(&self) -> Result<crate::storage::PersistStatus, String> {
        crate::storage::save_config(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_round_trip_json() {
        let original = AppConfig {
            theme: ThemeId::Emerald,
            accent: Some(AccentColor::Mint),
            language: Language::En,
            ui_scale: 1.25_f32,
            reduced_motion: true,
            auto_update_on_startup: true,
            disk_settings: DiskAnalyzerSettings {
                size_unit: SizeUnit::Gigabytes,
                auto_scan_on_select: false,
                show_file_types: true,
                show_treemap: false,
                show_free_space_on_map: true,
                show_map_labels: false,
                map_color_scheme: MapColorScheme::CyberNeon,
                scan_perf_profile: ScanPerfProfile::Balanced,
            },
        };
        let json = serde_json::to_string_pretty(&original).expect("serialize");
        let parsed: AppConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(original, parsed);
    }

    #[test]
    fn config_defaults_on_empty_object() {
        let parsed: AppConfig = serde_json::from_str("{}").expect("deserialize default");
        assert_eq!(parsed.theme, ThemeId::Graphite);
        assert_eq!(parsed.accent, None);
        assert_eq!(parsed.language, Language::Ru);
        assert!((parsed.ui_scale - 1.0_f32).abs() < f32::EPSILON);
        assert!(!parsed.reduced_motion);
        assert!(!parsed.auto_update_on_startup);
        assert_eq!(parsed.disk_settings.size_unit, SizeUnit::Dynamic);
        assert!(parsed.disk_settings.auto_scan_on_select);
        assert!(parsed.disk_settings.show_file_types);
        assert!(parsed.disk_settings.show_treemap);
        assert!(!parsed.disk_settings.show_free_space_on_map);
        assert!(parsed.disk_settings.show_map_labels);
        assert_eq!(parsed.disk_settings.map_color_scheme, MapColorScheme::ClassicWiz);
        assert_eq!(parsed.disk_settings.scan_perf_profile, ScanPerfProfile::Auto);

        // Legacy ThemeId alias migration checks
        let legacy_adamx: ThemeId = serde_json::from_str("\"AdamxDark\"").expect("adamx");
        let legacy_purple: ThemeId = serde_json::from_str("\"MidnightPurple\"").expect("purple");
        let legacy_obs: ThemeId = serde_json::from_str("\"ObsidianDark\"").expect("obsidian");
        let legacy_em: ThemeId = serde_json::from_str("\"EmeraldNight\"").expect("emerald");
        let legacy_lt: ThemeId = serde_json::from_str("\"CleanLight\"").expect("light");
        assert_eq!(legacy_adamx, ThemeId::Graphite);
        assert_eq!(legacy_purple, ThemeId::Obsidian);
        assert_eq!(legacy_obs, ThemeId::Obsidian);
        assert_eq!(legacy_em, ThemeId::Emerald);
        assert_eq!(legacy_lt, ThemeId::Light);

        // Legacy serde alias migration checks
        let legacy_vivid: MapColorScheme = serde_json::from_str("\"Vivid\"").expect("vivid");
        let legacy_neon: MapColorScheme = serde_json::from_str("\"Neon\"").expect("neon");
        let legacy_pastel: MapColorScheme = serde_json::from_str("\"Pastel\"").expect("pastel");
        assert_eq!(legacy_vivid, MapColorScheme::ClassicWiz);
        assert_eq!(legacy_neon, MapColorScheme::CyberNeon);
        assert_eq!(legacy_pastel, MapColorScheme::SoftFlat);
    }
}
