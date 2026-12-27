pub mod app_caches;
pub mod cleanmgr_com;
pub mod cleanup;
pub mod registry_cleanup;
pub mod shortcuts;
pub mod winapp2;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use crate::i18n::{format_bytes_lang, Language};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TweakCategory {
    Cleanup,
    Uninstaller,
    DiskAnalyzer,
}

impl TweakCategory {
    pub const ALL: [TweakCategory; 3] = [
        TweakCategory::Cleanup,
        TweakCategory::Uninstaller,
        TweakCategory::DiskAnalyzer,
    ];

    pub fn title_for(self, lang: Language) -> &'static str {
        match (self, lang) {
            (TweakCategory::Cleanup, Language::Ru) => "Чистка",
            (TweakCategory::Cleanup, Language::En) => "Cleanup",
            (TweakCategory::Uninstaller, Language::Ru) => "Удаление программ",
            (TweakCategory::Uninstaller, Language::En) => "Uninstall Apps",
            (TweakCategory::DiskAnalyzer, Language::Ru) => "Анализ диска",
            (TweakCategory::DiskAnalyzer, Language::En) => "Disk Analyzer",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskLevel {
    Safe,
    Caution,
    Danger,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupSection {
    System,
    Internet,
    AppsAndBrowsers,
    Registry,
    DiskOptimization,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupPreset {
    Safe,
    Standard,
    Aggressive,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TweakStatus {
    Applied,
    NotApplied,
    Cleanable { bytes: u64, files: usize },
    RegistryCleanable {
        bytes: u64,
        count: usize,
        samples: Vec<String>,
    },
    ShortcutsCleanable {
        bytes: u64,
        count: usize,
        samples: Vec<String>,
    },
    SystemAction(&'static str),
    Unavailable(String),
}

#[derive(Debug, Clone)]
pub struct TweakMetadata {
    pub id: &'static str,
    pub name: &'static str,
    pub name_en: &'static str,
    pub category: TweakCategory,
    pub section: CleanupSection,
    pub risk: RiskLevel,
    pub description: &'static str,
    pub description_en: &'static str,
    pub warning: Option<&'static str>,
    pub warning_en: Option<&'static str>,
    pub requires: &'static [&'static str],
    #[allow(dead_code)]
    pub conflicts_with: &'static [&'static str],
    pub folder_path: Option<PathBuf>,
    pub safe_for_select_all: bool,
    pub min_preset: CleanupPreset,
    pub hide_when_unavailable: bool,
    pub reversible: bool,
}

impl TweakMetadata {
    pub fn localized_name(&self, lang: Language) -> &'static str {
        match lang {
            Language::Ru => self.name,
            Language::En => self.name_en,
        }
    }

    pub fn localized_description(&self, lang: Language) -> &'static str {
        match lang {
            Language::Ru => self.description,
            Language::En => self.description_en,
        }
    }

    pub fn localized_warning(&self, lang: Language) -> Option<&'static str> {
        match lang {
            Language::Ru => self.warning,
            Language::En => self.warning_en,
        }
    }
}

#[derive(Debug, Clone)]
pub struct InspectItem {
    pub key: String,
    pub category: String,
    pub title: String,
    pub subtitle: String,
    pub bytes: u64,
    pub note: Option<String>,
    pub toggleable: bool,
}

#[derive(Debug, Clone)]
pub struct ApplyReport {
    #[allow(dead_code)]
    pub tweak_id: &'static str,
    pub tweak_name: &'static str,
    pub message: String,
    pub freed_bytes: u64,
    pub skipped_files: usize,
    pub success: bool,
}

pub trait Tweak: Send + Sync {
    fn meta(&self) -> TweakMetadata;
    fn check_status(&self) -> TweakStatus;
    fn apply(&self) -> Result<ApplyReport, String>;
    fn revert(&self) -> Result<ApplyReport, String>;

    fn inspect_items(&self) -> Vec<InspectItem> {
        Vec::new()
    }

    fn apply_with_exclusions(&self, _excluded: &HashSet<String>) -> Result<ApplyReport, String> {
        self.apply()
    }
}

pub fn all_tweaks() -> Vec<Arc<dyn Tweak>> {
    let mut list = cleanup::cleanup_tweaks();
    list.extend(shortcuts::shortcut_tweaks());
    list.extend(app_caches::app_cache_tweaks());
    list.extend(winapp2::winapp2_tweaks());
    list.extend(registry_cleanup::registry_cleanup_tweaks());
    list
}

pub fn missing_dependencies(
    selected_ids: &HashSet<&'static str>,
    all_tweaks: &[Arc<dyn Tweak>],
    statuses: &HashMap<&'static str, TweakStatus>,
    lang: Language,
) -> Vec<(&'static str, &'static str)> {
    let by_id: HashMap<&'static str, TweakMetadata> = all_tweaks
        .iter()
        .map(|t| {
            let m = t.meta();
            (m.id, m)
        })
        .collect();

    let mut visited: HashSet<&'static str> = HashSet::new();
    let mut missing: Vec<(&'static str, &'static str)> = Vec::new();
    let mut missing_set: HashSet<&'static str> = HashSet::new();
    let mut stack: Vec<&'static str> = selected_ids.iter().copied().collect();

    while let Some(id) = stack.pop() {
        if !visited.insert(id) {
            continue;
        }
        let Some(meta) = by_id.get(id) else {
            continue;
        };
        for &req_id in meta.requires {
            let already_applied = matches!(statuses.get(req_id), Some(TweakStatus::Applied));
            if !already_applied && !selected_ids.contains(req_id) && missing_set.insert(req_id) {
                let req_name = by_id
                    .get(req_id)
                    .map(|m| m.localized_name(lang))
                    .unwrap_or(req_id);
                missing.push((req_id, req_name));
            }
            stack.push(req_id);
        }
    }

    missing
}

pub fn format_bytes(bytes: u64) -> String {
    format_bytes_lang(bytes, Language::Ru)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyTweak {
        id: &'static str,
        name: &'static str,
        requires: &'static [&'static str],
    }

    impl Tweak for DummyTweak {
        fn meta(&self) -> TweakMetadata {
            TweakMetadata {
                id: self.id,
                name: self.name,
                name_en: self.name,
                category: TweakCategory::Cleanup,
                section: CleanupSection::System,
                risk: RiskLevel::Safe,
                description: "",
                description_en: "",
                warning: None,
                warning_en: None,
                requires: self.requires,
                conflicts_with: &[],
                folder_path: None,
                safe_for_select_all: true,
                min_preset: CleanupPreset::Safe,
                hide_when_unavailable: false,
                reversible: false,
            }
        }

        fn check_status(&self) -> TweakStatus {
            TweakStatus::NotApplied
        }

        fn apply(&self) -> Result<ApplyReport, String> {
            Err("not used".to_string())
        }

        fn revert(&self) -> Result<ApplyReport, String> {
            Err("not used".to_string())
        }
    }

    #[test]
    fn formats_bytes_in_russian_units() {
        assert_eq!(format_bytes(0), "0 Б");
        assert_eq!(format_bytes(512), "512 Б");
        assert_eq!(format_bytes(1536), "1.5 КБ");
        assert_eq!(format_bytes(10 * 1024 * 1024), "10.0 МБ");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.00 ГБ");
    }

    #[test]
    fn detects_missing_required_dependencies() {
        let tweaks: Vec<Arc<dyn Tweak>> = vec![
            Arc::new(DummyTweak {
                id: "base",
                name: "Базовый твик",
                requires: &[],
            }),
            Arc::new(DummyTweak {
                id: "already_on",
                name: "Уже включён",
                requires: &[],
            }),
            Arc::new(DummyTweak {
                id: "dependent",
                name: "Зависимый твик",
                requires: &["base", "already_on"],
            }),
        ];

        let mut statuses = HashMap::new();
        statuses.insert("already_on", TweakStatus::Applied);
        statuses.insert("base", TweakStatus::NotApplied);
        statuses.insert("dependent", TweakStatus::NotApplied);

        let mut selected = HashSet::new();
        selected.insert("dependent");

        let missing = missing_dependencies(&selected, &tweaks, &statuses, Language::Ru);
        assert_eq!(missing, vec![("base", "Базовый твик")]);
    }

    #[test]
    fn all_tweaks_have_unique_ids_and_valid_presets() {
        let tweaks = all_tweaks();
        let mut seen = HashSet::new();
        for t in tweaks {
            let m = t.meta();
            assert!(
                seen.insert(m.id),
                "Duplicate tweak id detected: {}",
                m.id
            );
            assert!(
                !m.name.trim().is_empty() && !m.name_en.trim().is_empty(),
                "Empty name for tweak {}",
                m.id
            );
            assert!(
                !m.description.trim().is_empty() && !m.description_en.trim().is_empty(),
                "Empty description for tweak {}",
                m.id
            );
            if matches!(m.risk, RiskLevel::Caution | RiskLevel::Danger) {
                assert_eq!(
                    m.min_preset,
                    CleanupPreset::Aggressive,
                    "Caution/Danger tweak {} must require Aggressive preset",
                    m.id
                );
            }
        }
    }
}
