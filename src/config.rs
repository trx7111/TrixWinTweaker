use serde::{Deserialize, Serialize};

use crate::i18n::Language;
use crate::theme::ThemeId;

pub const UI_SCALE_MIN: f32 = 0.80;
pub const UI_SCALE_MAX: f32 = 1.50;
pub const UI_SCALE_PRESETS: [f32; 6] = [0.85, 0.9, 1.0, 1.1, 1.25, 1.4];

fn default_ui_scale() -> f32 {
    1.0_f32
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppConfig {
    #[serde(default)]
    pub theme: ThemeId,
    #[serde(default)]
    pub language: Language,
    #[serde(default = "default_ui_scale")]
    pub ui_scale: f32,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            theme: ThemeId::AdamxDark,
            language: Language::Ru,
            ui_scale: default_ui_scale(),
        }
    }
}

impl AppConfig {
    pub fn load() -> Self {
        crate::storage::load_config()
    }

    pub fn save(&self) -> Result<(), String> {
        crate::storage::save_config(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_round_trip_json() {
        let original = AppConfig {
            theme: ThemeId::EmeraldNight,
            language: Language::En,
            ui_scale: 1.25_f32,
        };
        let json = serde_json::to_string_pretty(&original).expect("serialize");
        let parsed: AppConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(original, parsed);
    }

    #[test]
    fn config_defaults_on_empty_object() {
        let parsed: AppConfig = serde_json::from_str("{}").expect("deserialize default");
        assert_eq!(parsed.theme, ThemeId::AdamxDark);
        assert_eq!(parsed.language, Language::Ru);
        assert!((parsed.ui_scale - 1.0_f32).abs() < f32::EPSILON);
    }
}
