use std::fs;
use std::path::PathBuf;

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

pub fn config_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|dir| dir.join("config.json")))
        .unwrap_or_else(|| PathBuf::from("config.json"))
}

impl AppConfig {
    pub fn load() -> Self {
        let path = config_path();
        let Ok(content) = fs::read_to_string(&path) else {
            return Self::default();
        };
        let mut cfg: Self = serde_json::from_str(&content).unwrap_or_default();
        if !cfg.ui_scale.is_finite() {
            cfg.ui_scale = default_ui_scale();
        }
        cfg.ui_scale = cfg.ui_scale.clamp(UI_SCALE_MIN, UI_SCALE_MAX);
        cfg
    }

    pub fn save(&self) -> Result<(), String> {
        let path = config_path();
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize settings: {e}"))?;
        fs::write(&path, json)
            .map_err(|e| format!("Failed to save {}: {e}", path.display()))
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
