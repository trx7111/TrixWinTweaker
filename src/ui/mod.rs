pub mod cleanup_tab;
pub mod disk_analyzer_tab;
pub mod icons;
pub mod settings_modal;
pub mod uninstaller_tab;

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;

use eframe::egui::text::{LayoutJob, TextFormat, TextWrapping};
use eframe::egui::{self, Color32, CornerRadius, Margin, Rect, RichText, Stroke, StrokeKind};

use crate::config::AppConfig;
use crate::disk_analyzer::{DiskAnalyzerController, ScanTarget};
use crate::i18n::{format_bytes_lang, tr, Language};
use crate::theme::{
    apply_animation_pref, font_bold, font_regular, font_semibold, lerp_color, AccentColor, ThemeId,
    ThemePalette,
};
use crate::updater::{
    check_latest_release, download_and_install_update, ReleaseInfo, UpdateCheckResult,
    UpdateUiState, CURRENT_VERSION,
};
use crate::storage::{
    cleanup_db_summaries, save_cleanup_db_pack, set_cleanup_db_enabled, CleanupDbKind,
    CleanupDbSummary, PersistStatus, StoredCleanupDb,
};
use crate::tweaks::cleanup::{is_running_as_admin, list_fixed_drives, optimize_drive, DriveInfo};
use crate::tweaks::process_locks::{snapshot_running_processes, RunningProcesses};
use crate::tweaks::winapp2_db::{
    check_db_update, download_and_install_db, import_custom_ini_file, install_staged_db,
    refresh_external_db_scan, DbUpdateCheck,
};
use crate::tweaks::registry_cleanup::{
    apply_registry_tweak_filtered, backup_registry_batch_filtered, kind_for_tweak_id,
    load_backup_summary, restore_last_backup, scan_registry_kind, BackupSummary, RegTarget,
    RestoreReport,
};
use crate::tweaks::shortcuts::{
    apply_broken_shortcuts_filtered, scan_broken_shortcuts, BrokenShortcut, BROKEN_SHORTCUTS_ID,
};
use crate::tweaks::{
    all_tweaks, missing_dependencies, should_select_for_preset, status_has_actionable_targets,
    ApplyReport, CleanupOpGroup, CleanupPreset, CleanupSection, InspectItem, RiskLevel, Tweak,
    TweakCategory, TweakMetadata, TweakStatus,
};
use crate::ui::uninstaller_tab::{AppSortCol, AppViewMode, TracesModalState};
use crate::uninstaller::{
    build_uninstall_command, detect_uninstall_cancelled, execute_trace_cleanup,
    extract_app_icon_rgba, remove_deferred_leftover, run_uninstall_command_reliable_opts,
    save_deferred_leftover, scan_app_traces, scan_installed_apps, AppTracesReport, InstalledApp,
    TraceCleanupReport, TraceItem,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoverInfo {
    pub title: String,
    pub description: String,
    pub warning: Option<String>,
    pub risk: RiskLevel,
    pub deletion_safety: Option<crate::disk_analyzer::DeletionSafety>,
    pub cyber_verdict: Option<crate::disk_analyzer::CyberVerdict>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ApplyProgress {
    pub current_step: usize,
    pub completed: usize,
    pub total: usize,
    pub current_label: String,
    pub freed_so_far: u64,
}

impl ApplyProgress {
    pub fn fraction(&self) -> f32 {
        progress_fraction(self.completed, self.total)
    }

    pub fn percent(&self) -> u32 {
        (self.fraction() * 100.0).round() as u32
    }
}

#[derive(Debug, Clone)]
pub struct ScanProgress {
    pub completed: usize,
    pub total: usize,
    pub current_label: String,
}

impl ScanProgress {
    pub fn fraction(&self) -> f32 {
        progress_fraction(self.completed, self.total)
    }

    pub fn percent(&self) -> u32 {
        (self.fraction() * 100.0).round() as u32
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectSortCol {
    Section,
    Element,
    Location,
    Size,
}

pub fn progress_fraction(completed: usize, total: usize) -> f32 {
    if total == 0 {
        return 0.0_f32;
    }
    (completed as f32 / total as f32).clamp(0.0_f32, 1.0_f32)
}

fn format_apply_summary(
    lang: Language,
    reports: &[ApplyReport],
    optimized_drives: &[char],
    errors: &[String],
) -> (bool, String) {
    let total_freed: u64 = reports.iter().map(|r| r.freed_bytes).sum();
    let total_skipped: usize = reports.iter().map(|r| r.skipped_files).sum();
    let ok_count = reports.iter().filter(|r| r.success).count();
    let freed_s = format_bytes_lang(total_freed, lang);

    let drives_summary = if optimized_drives.is_empty() {
        String::new()
    } else {
        let list = optimized_drives
            .iter()
            .map(|c| format!("{c}:"))
            .collect::<Vec<_>>()
            .join(", ");
        match lang {
            Language::Ru => format!(" Оптимизированы диски: {list}."),
            Language::En => format!(" Optimized drives: {list}."),
        }
    };

    if errors.is_empty() {
        let msg = if ok_count == 0 && !optimized_drives.is_empty() {
            format!("{}{}", tr(lang, "Успешно!", "Success!"), drives_summary)
        } else if ok_count == 1 && optimized_drives.is_empty() {
            let r = &reports[0];
            match lang {
                Language::Ru => {
                    if r.freed_bytes > 0 {
                        let mut s = format!("Успешно! Очищено {freed_s} ({}).", r.tweak_name);
                        if r.skipped_files > 0 {
                            s.push_str(&format!(" Пропущено занятых: {}.", r.skipped_files));
                        }
                        s
                    } else {
                        format!("Успешно! {} — {}.", r.tweak_name, r.message)
                    }
                }
                Language::En => {
                    if r.freed_bytes > 0 {
                        let mut s = format!("Success! Freed {freed_s} ({}).", r.tweak_name);
                        if r.skipped_files > 0 {
                            s.push_str(&format!(" Skipped locked: {}.", r.skipped_files));
                        }
                        s
                    } else {
                        format!("Success! {} completed.", r.tweak_name)
                    }
                }
            }
        } else {
            let mut base = match lang {
                Language::Ru => {
                    format!("Успешно! Очищено {freed_s} (выполнено пунктов: {ok_count}).")
                }
                Language::En => {
                    format!("Success! Freed {freed_s} (completed items: {ok_count}).")
                }
            };
            let has_reboot_scheduled = reports.iter().any(|r| r.message.contains("перезагрузке"));
            if has_reboot_scheduled {
                match lang {
                    Language::Ru => {
                        base.push_str(" Занятые системные логи удалятся при перезагрузке.")
                    }
                    Language::En => {
                        base.push_str(" Locked system logs will be removed on next reboot.")
                    }
                }
            }
            if total_skipped > 0 {
                match lang {
                    Language::Ru => {
                        base.push_str(&format!(" Пропущено занятых: {total_skipped}."))
                    }
                    Language::En => {
                        base.push_str(&format!(" Skipped locked: {total_skipped}."))
                    }
                }
            }
            base.push_str(&drives_summary);
            base
        };
        (true, msg)
    } else {
        let joined = errors.join(" | ");
        let msg = if ok_count > 0 || !optimized_drives.is_empty() {
            match lang {
                Language::Ru => format!(
                    "Выполнено: {ok_count}, очищено {freed_s}.{drives_summary} Ошибки: {joined}"
                ),
                Language::En => format!(
                    "Completed: {ok_count}, freed {freed_s}.{drives_summary} Errors: {joined}"
                ),
            }
        } else {
            format!("{}: {joined}", tr(lang, "Ошибка", "Error"))
        };
        (false, msg)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ResponsiveMetrics {
    pub sidebar_w: f32,
    pub sidebar_pad_x: i8,
    pub sidebar_pad_y: i8,
    pub content_pad_x: i8,
    pub content_pad_y: i8,
    #[allow(dead_code)]
    pub compact: bool,
}

/// Computes adaptive sidebar width, panel paddings, and compact-mode flag for any logical viewport.
pub fn compute_responsive_metrics(viewport_w: f32, viewport_h: f32) -> ResponsiveMetrics {
    let w = viewport_w.max(320.0);
    let h = viewport_h.max(240.0);
    let sidebar_w = if w < 780.0 {
        (w * 0.25).clamp(174.0, 206.0)
    } else {
        (w * 0.235).clamp(200.0, 266.0)
    };
    let sidebar_pad_x = if sidebar_w < 196.0 { 10 } else { 15 };
    let sidebar_pad_y = if h < 580.0 { 12 } else { 16 };
    let content_pad_x = if w < 840.0 {
        14
    } else if w < 1080.0 {
        20
    } else {
        26
    };
    let content_pad_y = if h < 580.0 {
        12
    } else if h < 700.0 {
        16
    } else {
        20
    };
    let compact = w < 900.0 || h < 600.0;
    ResponsiveMetrics {
        sidebar_w,
        sidebar_pad_x,
        sidebar_pad_y,
        content_pad_x,
        content_pad_y,
        compact,
    }
}

/// Clamps preferred modal size strictly inside the visible viewport with a 12pt margin on each side.
pub fn fit_modal_size(
    screen: Rect,
    pref_w: f32,
    pref_h: f32,
    min_w: f32,
    min_h: f32,
) -> (f32, f32) {
    let max_w = (screen.width() - 24.0).max(240.0);
    let max_h = (screen.height() - 24.0).max(180.0);
    let w = pref_w.min(max_w).max(min_w.min(max_w));
    let h = pref_h.min(max_h).max(min_h.min(max_h));
    (w, h)
}

pub fn layout_single_line_ellipsis(
    painter: &egui::Painter,
    text: &str,
    font_id: egui::FontId,
    color: Color32,
    max_width: f32,
) -> Arc<egui::Galley> {
    let mut job = LayoutJob::single_section(
        text.to_owned(),
        TextFormat {
            font_id,
            color,
            ..Default::default()
        },
    );
    job.wrap = TextWrapping {
        max_width: max_width.max(20.0),
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    painter.layout_job(job)
}

#[derive(Debug, Default, Clone)]
pub struct UninstallBatchStats {
    pub active: bool,
    pub fast_mode: bool,
    pub removed_apps: usize,
    pub deferred_apps: usize,
    pub cancelled_apps: usize,
    pub failed_apps: usize,
    pub reg_deleted: usize,
    pub files_recycled: usize,
    pub reboot_scheduled: usize,
    pub services_removed: usize,
    pub tasks_removed: usize,
    pub freed_bytes: u64,
    pub backup_saved: bool,
}

fn format_uninstall_batch_summary(lang: Language, stats: &UninstallBatchStats) -> (bool, String) {
    let mut parts: Vec<String> = Vec::new();
    let freed = format_bytes_lang(stats.freed_bytes, lang);

    if stats.removed_apps > 0 {
        parts.push(match lang {
            Language::Ru => format!("Удалено программ: {}", stats.removed_apps),
            Language::En => format!("Uninstalled apps: {}", stats.removed_apps),
        });
    }

    let total_cleaned = stats.reg_deleted
        + stats.files_recycled
        + stats.services_removed
        + stats.tasks_removed
        + stats.reboot_scheduled;
    if total_cleaned > 0 {
        let mut clean_s = match lang {
            Language::Ru => format!(
                "Следы очищены: реестр — {}, в Корзину — {} ({freed})",
                stats.reg_deleted, stats.files_recycled
            ),
            Language::En => format!(
                "Traces cleaned: registry — {}, recycled — {} ({freed})",
                stats.reg_deleted, stats.files_recycled
            ),
        };
        if stats.services_removed > 0 || stats.tasks_removed > 0 {
            clean_s.push_str(&match lang {
                Language::Ru => format!(
                    ", служб — {}, задач — {}",
                    stats.services_removed, stats.tasks_removed
                ),
                Language::En => format!(
                    ", services — {}, tasks — {}",
                    stats.services_removed, stats.tasks_removed
                ),
            });
        }
        if stats.reboot_scheduled > 0 {
            clean_s.push_str(&match lang {
                Language::Ru => format!(", на перезагрузку — {}", stats.reboot_scheduled),
                Language::En => format!(", scheduled on reboot — {}", stats.reboot_scheduled),
            });
        }
        parts.push(clean_s);
    }

    if stats.deferred_apps > 0 {
        parts.push(match lang {
            Language::Ru => format!("Перенесено в «Следы»: {}", stats.deferred_apps),
            Language::En => format!("Moved to 'Traces': {}", stats.deferred_apps),
        });
    }
    if stats.cancelled_apps > 0 {
        parts.push(match lang {
            Language::Ru => format!("Отменено: {}", stats.cancelled_apps),
            Language::En => format!("Cancelled: {}", stats.cancelled_apps),
        });
    }
    if stats.failed_apps > 0 {
        parts.push(match lang {
            Language::Ru => format!("Ошибок: {}", stats.failed_apps),
            Language::En => format!("Errors: {}", stats.failed_apps),
        });
    }

    let mut msg = if parts.is_empty() {
        tr(lang, "Готово.", "Done.").to_string()
    } else {
        format!("{}.", parts.join(". "))
    };
    if stats.backup_saved {
        msg.push_str(tr(
            lang,
            " Бэкап реестра сохранён.",
            " Registry backup saved.",
        ));
    }

    let ok = stats.failed_apps == 0 && (stats.removed_apps > 0 || stats.cancelled_apps == 0);
    (ok, msg)
}

pub enum WorkerEvent {
    StatusChecked {
        id: &'static str,
        meta: TweakMetadata,
        status: TweakStatus,
    },
    RegistryTargetsScanned {
        id: &'static str,
        targets: Vec<RegTarget>,
    },
    BrokenShortcutsScanned(Vec<BrokenShortcut>),
    InspectItemsLoaded {
        id: &'static str,
        items: Vec<InspectItem>,
    },
    DrivesScanned(Vec<DriveInfo>),
    RunningProcessesScanned(RunningProcesses),
    CleanupDbOpFinished {
        kind: CleanupDbKind,
        summaries: Vec<CleanupDbSummary>,
        result: Result<String, String>,
    },
    CleanupDbCheckFinished {
        kind: CleanupDbKind,
        result: Result<DbUpdateCheck, String>,
    },
    BackupUpdated(Option<BackupSummary>),
    ScanProgress(ScanProgress),
    ScanFinished,
    ApplyProgress(ApplyProgress),
    ApplyFinished {
        reports: Vec<ApplyReport>,
        optimized_drives: Vec<char>,
        errors: Vec<String>,
    },
    RevertFinished {
        tweak_name: &'static str,
        result: Result<ApplyReport, String>,
    },
    RestoreBackupFinished(Result<RestoreReport, String>),
    AppsLoaded(Vec<InstalledApp>),
    AppIconsBatch(Vec<(String, u32, u32, Vec<u8>)>),
    AppTracesLoaded {
        app_id: String,
        report: AppTracesReport,
        open_as_cleanup_plan: bool,
        open_as_quick_prompt: bool,
    },
    UninstallFinished {
        removed_ids: Vec<String>,
        traces_to_review: Option<AppTracesReport>,
        uninstalled_app: Option<InstalledApp>,
        auto_cleanup: Option<TraceCleanupReport>,
        deferred_to_traces: bool,
        cancelled: bool,
        summary_ok: bool,
        summary_msg: String,
    },
    TraceCleanupFinished {
        report: TraceCleanupReport,
    },
    UpdateChecked {
        result: Result<UpdateCheckResult, String>,
        auto_install: bool,
    },
    UpdateProgress {
        version: String,
        downloaded: u64,
        total: u64,
    },
    UpdateApplied(Result<(), String>),
}

#[derive(Debug, Clone)]
pub struct StatusToast {
    pub ok: bool,
    pub message: String,
    pub shown_at: std::time::Instant,
}

pub struct DependencyPrompt {
    pub missing: Vec<(&'static str, &'static str)>,
    pub single_target: Option<&'static str>,
}

#[derive(Debug, Default, Clone)]
pub struct CleanupGroupPreview {
    pub categories: usize,
    pub objects: usize,
    pub bytes: u64,
    pub names: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CleanupPreviewSummary {
    pub total_categories: usize,
    pub total_objects: usize,
    pub estimated_bytes: u64,
    pub temp_and_cache: CleanupGroupPreview,
    pub system_maintenance: CleanupGroupPreview,
    pub registry: CleanupGroupPreview,
    pub irreversible_names: Vec<String>,
    pub has_registry_items: bool,
    pub backup_status_text: String,
    pub consequences: Vec<(RiskLevel, String)>,
    pub has_danger: bool,
}

pub struct CleanupPreviewPrompt {
    pub summary: CleanupPreviewSummary,
    pub single_target: Option<&'static str>,
}

#[allow(clippy::too_many_arguments)]
pub fn build_cleanup_preview(
    lang: Language,
    ids: &[&'static str],
    meta_cache: &HashMap<&'static str, TweakMetadata>,
    statuses: &HashMap<&'static str, TweakStatus>,
    reg_targets_cache: &HashMap<&'static str, Vec<RegTarget>>,
    excluded_reg_keys: &HashSet<String>,
    broken_shortcuts_cache: &[BrokenShortcut],
    excluded_shortcut_keys: &HashSet<String>,
    inspect_items_cache: &HashMap<&'static str, Vec<InspectItem>>,
    excluded_file_keys: &HashSet<String>,
    drives_to_optimize: &[char],
    backend: crate::storage::StorageBackend,
) -> CleanupPreviewSummary {
    let mut temp_and_cache = CleanupGroupPreview::default();
    let mut system_maintenance = CleanupGroupPreview::default();
    let mut registry = CleanupGroupPreview::default();
    let mut irreversible_names = Vec::new();
    let mut consequences = Vec::new();
    let mut has_danger = false;
    let mut has_registry_items = false;

    for &id in ids {
        let Some(meta) = meta_cache.get(id) else {
            continue;
        };
        let localized = meta.localized_name(lang).to_string();
        let (obj_count, est_bytes) = match statuses.get(id) {
            Some(TweakStatus::RegistryCleanable { count, bytes, .. }) => {
                if let Some(targets) = reg_targets_cache.get(id) {
                    let filtered: Vec<&RegTarget> = targets
                        .iter()
                        .filter(|t| !excluded_reg_keys.contains(&t.unique_key()))
                        .collect();
                    (
                        filtered.len(),
                        filtered.iter().map(|t| t.est_bytes()).sum(),
                    )
                } else {
                    (*count, *bytes)
                }
            }
            Some(TweakStatus::ShortcutsCleanable { count, bytes, .. }) => {
                if id == BROKEN_SHORTCUTS_ID && !broken_shortcuts_cache.is_empty() {
                    let filtered: Vec<&BrokenShortcut> = broken_shortcuts_cache
                        .iter()
                        .filter(|s| !excluded_shortcut_keys.contains(&s.unique_key()))
                        .collect();
                    (filtered.len(), filtered.iter().map(|s| s.bytes).sum())
                } else {
                    (*count, *bytes)
                }
            }
            Some(TweakStatus::Cleanable { files, bytes }) => {
                if let Some(items) = inspect_items_cache.get(id) {
                    let filtered: Vec<&InspectItem> = items
                        .iter()
                        .filter(|it| !it.toggleable || !excluded_file_keys.contains(&it.key))
                        .collect();
                    (filtered.len(), filtered.iter().map(|it| it.bytes).sum())
                } else {
                    (*files, *bytes)
                }
            }
            Some(TweakStatus::SystemAction(_)) | Some(TweakStatus::NotApplied) => (1, 0),
            _ => (0, 0),
        };

        let grp = match meta.op_group() {
            CleanupOpGroup::TempAndCache => &mut temp_and_cache,
            CleanupOpGroup::SystemMaintenance => &mut system_maintenance,
            CleanupOpGroup::Registry => {
                has_registry_items = true;
                &mut registry
            }
        };
        grp.categories += 1;
        grp.objects = grp.objects.saturating_add(obj_count);
        grp.bytes = grp.bytes.saturating_add(est_bytes);
        grp.names.push(localized.clone());

        if !meta.reversible {
            irreversible_names.push(localized.clone());
        }
        if meta.risk == RiskLevel::Danger {
            has_danger = true;
        }
        if matches!(meta.risk, RiskLevel::Caution | RiskLevel::Danger) {
            if let Some(warn) = meta.localized_warning(lang) {
                consequences.push((meta.risk, format!("{localized}: {warn}")));
            } else if meta.risk == RiskLevel::Danger {
                consequences.push((
                    meta.risk,
                    format!(
                        "{localized}: {}",
                        tr(lang, "действие высокого риска.", "high-risk action.")
                    ),
                ));
            }
        }
    }

    if !drives_to_optimize.is_empty() {
        system_maintenance.categories += drives_to_optimize.len();
        system_maintenance.objects += drives_to_optimize.len();
        for &d in drives_to_optimize {
            system_maintenance.names.push(match lang {
                Language::Ru => format!("Оптимизация диска {d}:"),
                Language::En => format!("Optimize drive {d}:"),
            });
        }
    }

    let backup_status_text = if has_registry_items {
        match backend {
            crate::storage::StorageBackend::EmbeddedExeStream => tr(
                lang,
                "Перед изменением реестра автоматически сохранится встроенный бэкап (откат в 1 клик).",
                "A built-in registry backup will be saved automatically before modification (1-click rollback).",
            )
            .to_string(),
            crate::storage::StorageBackend::MemoryOnly => tr(
                lang,
                "Внимание: диск без потоков NTFS — бэкап реестра сохранится только в ОЗУ до закрытия программы.",
                "Warning: volume lacks NTFS streams — the registry backup stays in RAM only until exit.",
            )
            .to_string(),
        }
    } else {
        tr(
            lang,
            "Для временных файлов и кэшей резервная копия не создаётся — удаление безвозвратно.",
            "No backup is created for temporary files and caches — deletion is permanent.",
        )
        .to_string()
    };

    let total_categories =
        temp_and_cache.categories + system_maintenance.categories + registry.categories;
    let total_objects = temp_and_cache.objects + system_maintenance.objects + registry.objects;
    let estimated_bytes = temp_and_cache
        .bytes
        .saturating_add(system_maintenance.bytes)
        .saturating_add(registry.bytes);

    CleanupPreviewSummary {
        total_categories,
        total_objects,
        estimated_bytes,
        temp_and_cache,
        system_maintenance,
        registry,
        irreversible_names,
        has_registry_items,
        backup_status_text,
        consequences,
        has_danger,
    }
}

pub struct PostUninstallTracesPrompt {
    pub app: InstalledApp,
    pub report: AppTracesReport,
    pub queue_step: Option<(usize, usize)>,
}

#[derive(Debug, Clone)]
pub enum DbUpdateUiState {
    Unknown,
    UpToDate,
    Available {
        remote_date: String,
        remote_entries: usize,
        staged_pack: StoredCleanupDb,
    },
    Error(String),
}

pub struct TrixApp {
    pub config: AppConfig,
    applied_visual_key: Option<(ThemeId, Option<AccentColor>)>,
    app_logo_texture: Option<egui::TextureHandle>,
    pub update_status: UpdateUiState,
    pub active_category: TweakCategory,
    pub tweaks: Vec<Arc<dyn Tweak>>,
    tweak_order: Vec<&'static str>,
    tweak_map: HashMap<&'static str, Arc<dyn Tweak>>,
    pub meta_cache: HashMap<&'static str, TweakMetadata>,
    pub statuses: HashMap<&'static str, TweakStatus>,
    pub selected: HashSet<&'static str>,
    pub drives: Vec<DriveInfo>,
    pub selected_drives: HashSet<char>,
    pub drives_dropdown_open: bool,
    pub system_card_open: bool,
    pub internet_card_open: bool,
    pub apps_card_open: bool,
    pub big_savers_card_open: bool,
    pub registry_card_open: bool,
    pub disk_card_open: bool,
    pub running_processes: RunningProcesses,
    pub show_cleanup_dbs_modal: bool,
    pub cleanup_db_summaries: Vec<CleanupDbSummary>,
    pub cleanup_db_busy: HashSet<CleanupDbKind>,
    pub cleanup_db_checking: HashSet<CleanupDbKind>,
    pub cleanup_db_update_states: HashMap<CleanupDbKind, DbUpdateUiState>,
    pub cleanup_dbs_dirty: bool,
    pub active_cleanup_preset: Option<CleanupPreset>,
    pub reg_backup: Option<BackupSummary>,
    pub reg_targets_cache: HashMap<&'static str, Vec<RegTarget>>,
    pub excluded_reg_keys: HashSet<String>,
    pub broken_shortcuts_cache: Vec<BrokenShortcut>,
    pub excluded_shortcut_keys: HashSet<String>,
    pub excluded_file_keys: HashSet<String>,
    pub inspect_items_cache: HashMap<&'static str, Vec<InspectItem>>,
    pub inspect_loading_id: Option<&'static str>,
    pub inspect_registry_id: Option<&'static str>,
    pub inspect_search_query: String,
    pub inspect_sort_col: InspectSortCol,
    pub inspect_sort_asc: bool,
    pub search_query: String,
    pub search_open: bool,
    pub search_just_opened: bool,
    pub hovered_info: Option<HoverInfo>,
    pub show_settings: bool,
    pub is_scanning: bool,
    pub scan_progress: Option<ScanProgress>,
    initial_auto_select_done: bool,
    pub is_applying: bool,
    pub apply_progress: Option<ApplyProgress>,
    pub installed_apps: Vec<InstalledApp>,
    pub apps_loaded: bool,
    pub is_loading_apps: bool,
    pub app_view_mode: AppViewMode,
    pub group_system_top: bool,
    pub group_leftovers_top: bool,
    pub selected_apps_for_removal: HashSet<String>,
    pub app_icon_textures: HashMap<String, egui::TextureHandle>,
    pub app_traces_cache: HashMap<String, AppTracesReport>,
    pub traces_loading_ids: HashSet<String>,
    pub traces_modal: Option<TracesModalState>,
    pub uninstall_fast_silent: bool,
    pub uninstall_skip_traces: bool,
    pub uninstall_force_mode: bool,
    pub pending_uninstall_confirm: Option<Vec<InstalledApp>>,
    pub pending_post_uninstall_traces: Option<PostUninstallTracesPrompt>,
    pub cleanup_target_app_id: Option<String>,
    pub uninstall_queue: VecDeque<InstalledApp>,
    pub uninstall_queue_total: usize,
    pub uninstall_queue_done: usize,
    pub uninstall_queue_removed_any: bool,
    pub uninstall_batch_stats: UninstallBatchStats,
    pub pending_quick_prompt_app_id: Option<String>,
    pub uninstaller_search: String,
    pub selected_app_id: Option<String>,
    pub app_sort_col: AppSortCol,
    pub app_sort_asc: bool,
    pub is_admin: bool,
    pub disk: DiskAnalyzerController,
    pub status_toast: Option<StatusToast>,
    pub toast_anchor_top: f32,
    pub last_sidebar_w: f32,
    pub user_sidebar_width: Option<f32>,
    last_pixels_per_point: f32,
    pub pending_dependency_modal: Option<DependencyPrompt>,
    pub pending_cleanup_preview: Option<CleanupPreviewPrompt>,
    pub pending_exit_modal: bool,
    allow_close: bool,
    startup_confirmed: bool,
    tx: Sender<WorkerEvent>,
    rx: Receiver<WorkerEvent>,
}

impl TrixApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let config = AppConfig::load();
        let initial_palette = config.theme.palette_with_accent(config.accent);
        initial_palette.apply_to_ctx(&cc.egui_ctx);
        apply_animation_pref(&cc.egui_ctx, config.reduced_motion);
        cc.egui_ctx.set_zoom_factor(config.ui_scale);

        let logo_bytes = include_bytes!("../../assets/icon_64.rgba");
        let logo_image = egui::ColorImage::from_rgba_unmultiplied([64, 64], logo_bytes);
        let app_logo_texture = Some(cc.egui_ctx.load_texture(
            "trix_app_logo_64",
            logo_image,
            egui::TextureOptions::LINEAR,
        ));

        let (tx, rx) = mpsc::channel();
        let tweaks = all_tweaks();
        let mut tweak_order = Vec::with_capacity(tweaks.len());
        let mut tweak_map = HashMap::with_capacity(tweaks.len());
        let mut meta_cache = HashMap::with_capacity(tweaks.len());
        for t in &tweaks {
            let m = t.meta();
            tweak_order.push(m.id);
            tweak_map.insert(m.id, t.clone());
            meta_cache.insert(m.id, m);
        }
        let is_admin = is_running_as_admin();
        let reg_backup = load_backup_summary();
        let cleanup_db_summaries = cleanup_db_summaries();

        let mut app = Self {
            applied_visual_key: Some((config.theme, config.accent)),
            app_logo_texture,
            update_status: UpdateUiState::Idle,
            config,
            active_category: TweakCategory::Cleanup,
            tweaks,
            tweak_order,
            tweak_map,
            meta_cache,
            statuses: HashMap::new(),
            selected: HashSet::new(),
            drives: Vec::new(),
            selected_drives: HashSet::new(),
            drives_dropdown_open: false,
            system_card_open: true,
            internet_card_open: true,
            apps_card_open: true,
            big_savers_card_open: true,
            registry_card_open: true,
            disk_card_open: true,
            running_processes: RunningProcesses::default(),
            show_cleanup_dbs_modal: false,
            cleanup_db_summaries,
            cleanup_db_busy: HashSet::new(),
            cleanup_db_checking: HashSet::new(),
            cleanup_db_update_states: HashMap::new(),
            cleanup_dbs_dirty: false,
            active_cleanup_preset: Some(CleanupPreset::Safe),
            reg_backup,
            reg_targets_cache: HashMap::new(),
            excluded_reg_keys: HashSet::new(),
            broken_shortcuts_cache: Vec::new(),
            excluded_shortcut_keys: HashSet::new(),
            excluded_file_keys: HashSet::new(),
            inspect_items_cache: HashMap::new(),
            inspect_loading_id: None,
            inspect_registry_id: None,
            inspect_search_query: String::new(),
            inspect_sort_col: InspectSortCol::Size,
            inspect_sort_asc: false,
            search_query: String::new(),
            search_open: false,
            search_just_opened: false,
            hovered_info: None,
            show_settings: false,
            is_scanning: false,
            scan_progress: None,
            initial_auto_select_done: false,
            is_applying: false,
            apply_progress: None,
            installed_apps: Vec::new(),
            apps_loaded: false,
            is_loading_apps: false,
            app_view_mode: AppViewMode::Standard,
            group_system_top: false,
            group_leftovers_top: false,
            selected_apps_for_removal: HashSet::new(),
            app_icon_textures: HashMap::new(),
            app_traces_cache: HashMap::new(),
            traces_loading_ids: HashSet::new(),
            traces_modal: None,
            uninstall_fast_silent: false,
            uninstall_skip_traces: false,
            uninstall_force_mode: false,
            pending_uninstall_confirm: None,
            pending_post_uninstall_traces: None,
            cleanup_target_app_id: None,
            uninstall_queue: VecDeque::new(),
            uninstall_queue_total: 0,
            uninstall_queue_done: 0,
            uninstall_queue_removed_any: false,
            uninstall_batch_stats: UninstallBatchStats::default(),
            pending_quick_prompt_app_id: None,
            uninstaller_search: String::new(),
            selected_app_id: None,
            app_sort_col: AppSortCol::Name,
            app_sort_asc: true,
            is_admin,
            disk: DiskAnalyzerController::default(),
            status_toast: None,
            toast_anchor_top: 0.0,
            last_sidebar_w: 260.0,
            user_sidebar_width: None,
            last_pixels_per_point: 0.0,
            pending_dependency_modal: None,
            pending_cleanup_preview: None,
            pending_exit_modal: false,
            allow_close: false,
            startup_confirmed: false,
            tx,
            rx,
        };

        app.start_scan(&cc.egui_ctx);
        if app.config.auto_update_on_startup {
            app.start_update_check(&cc.egui_ctx, true);
        }
        app
    }

    pub fn start_update_check(&mut self, ctx: &egui::Context, auto_install: bool) {
        if matches!(
            self.update_status,
            UpdateUiState::Checking | UpdateUiState::Downloading { .. }
        ) {
            return;
        }
        self.update_status = UpdateUiState::Checking;
        let tx = self.tx.clone();
        let ctx_bg = ctx.clone();
        ctx.request_repaint();
        thread::spawn(move || {
            let result = check_latest_release();
            let _ = tx.send(WorkerEvent::UpdateChecked {
                result,
                auto_install,
            });
            ctx_bg.request_repaint();
        });
    }

    pub fn start_update_install(&mut self, ctx: &egui::Context, release: ReleaseInfo) {
        if matches!(self.update_status, UpdateUiState::Downloading { .. }) {
            return;
        }
        let version = release.version.clone();
        let total = release.asset_size;
        self.update_status = UpdateUiState::Downloading {
            version: version.clone(),
            downloaded: 0,
            total,
        };
        let tx = self.tx.clone();
        let ctx_bg = ctx.clone();
        ctx.request_repaint();
        thread::spawn(move || {
            let ver_cb = version.clone();
            let tx_cb = tx.clone();
            let ctx_cb = ctx_bg.clone();
            let res = download_and_install_update(&release, &|prog| {
                let _ = tx_cb.send(WorkerEvent::UpdateProgress {
                    version: ver_cb.clone(),
                    downloaded: prog.downloaded,
                    total: prog.total,
                });
                ctx_cb.request_repaint();
            });
            let _ = tx.send(WorkerEvent::UpdateApplied(res));
            ctx_bg.request_repaint();
        });
    }

    pub fn cached_meta(&self, id: &'static str) -> Option<&TweakMetadata> {
        self.meta_cache.get(id)
    }

    pub fn ordered_tweak_ids(&self) -> &[&'static str] {
        &self.tweak_order
    }

    pub fn tweak_by_id(&self, id: &'static str) -> Option<Arc<dyn Tweak>> {
        self.tweak_map.get(id).cloned()
    }

    pub fn open_inspector(&mut self, id: &'static str, ctx: &egui::Context) {
        self.inspect_registry_id = Some(id);
        self.inspect_search_query.clear();

        if kind_for_tweak_id(id).is_some() {
            self.inspect_sort_col = InspectSortCol::Section;
            self.inspect_sort_asc = true;
            self.inspect_loading_id = None;
            return;
        }
        self.inspect_sort_col = InspectSortCol::Size;
        self.inspect_sort_asc = false;
        if id == BROKEN_SHORTCUTS_ID {
            self.inspect_loading_id = None;
            return;
        }

        self.inspect_loading_id = Some(id);
        let Some(tweak) = self.tweak_map.get(id).cloned() else {
            self.inspect_loading_id = None;
            return;
        };
        let tx = self.tx.clone();
        let ctx_bg = ctx.clone();
        thread::spawn(move || {
            let items = tweak.inspect_items();
            let _ = tx.send(WorkerEvent::InspectItemsLoaded { id, items });
            ctx_bg.request_repaint();
        });
    }

    pub fn start_scan(&mut self, ctx: &egui::Context) {
        if self.is_scanning {
            return;
        }
        let lang = self.config.language;
        let total = self.tweaks.len().max(1);
        self.is_scanning = true;
        self.scan_progress = Some(ScanProgress {
            completed: 0,
            total,
            current_label: tr(lang, "Сканирование...", "Scanning...").to_string(),
        });
        self.inspect_items_cache.clear();
        ctx.request_repaint();
        let tweaks = self.tweaks.clone();
        let tx = self.tx.clone();
        let ctx_bg = ctx.clone();
        thread::spawn(move || {
            let procs = snapshot_running_processes();
            let _ = tx.send(WorkerEvent::RunningProcessesScanned(procs));
            let drives = list_fixed_drives();
            let _ = tx.send(WorkerEvent::DrivesScanned(drives));
            let _ = tx.send(WorkerEvent::ScanProgress(ScanProgress {
                completed: 0,
                total,
                current_label: tr(lang, "База Winapp2...", "Winapp2 DB...").to_string(),
            }));
            ctx_bg.request_repaint();
            refresh_external_db_scan();
            let mut completed: usize = 0;
            for tweak in tweaks {
                let meta = tweak.meta();
                let id = meta.id;
                let label = meta.localized_name(lang).to_string();
                if let Some(kind) = kind_for_tweak_id(id) {
                    let targets = scan_registry_kind(kind);
                    let count = targets.len();
                    let bytes: u64 = targets.iter().map(RegTarget::est_bytes).sum();
                    let samples: Vec<String> = targets
                        .iter()
                        .take(4)
                        .map(|t| t.preview().to_string())
                        .collect();
                    let status = TweakStatus::RegistryCleanable {
                        bytes,
                        count,
                        samples,
                    };
                    let _ = tx.send(WorkerEvent::RegistryTargetsScanned { id, targets });
                    let _ = tx.send(WorkerEvent::StatusChecked { id, meta, status });
                } else if id == BROKEN_SHORTCUTS_ID {
                    let items = scan_broken_shortcuts();
                    let count = items.len();
                    let bytes: u64 = items.iter().map(|i| i.bytes).sum();
                    let samples: Vec<String> = items
                        .iter()
                        .take(4)
                        .map(BrokenShortcut::display_name)
                        .collect();
                    let status = TweakStatus::ShortcutsCleanable {
                        bytes,
                        count,
                        samples,
                    };
                    let _ = tx.send(WorkerEvent::BrokenShortcutsScanned(items));
                    let _ = tx.send(WorkerEvent::StatusChecked { id, meta, status });
                } else {
                    let status = tweak.check_status();
                    let _ = tx.send(WorkerEvent::StatusChecked { id, meta, status });
                }
                completed += 1;
                let _ = tx.send(WorkerEvent::ScanProgress(ScanProgress {
                    completed,
                    total,
                    current_label: label,
                }));
                ctx_bg.request_repaint();
            }
            let _ = tx.send(WorkerEvent::ScanFinished);
            ctx_bg.request_repaint();
        });
    }

    fn build_preview_for_target(&self, single_target: Option<&'static str>) -> CleanupPreviewSummary {
        let ids: Vec<&'static str> = if let Some(target_id) = single_target {
            let mut set = HashSet::new();
            set.insert(target_id);
            if let Some(m) = self.meta_cache.get(target_id) {
                for &req in m.requires {
                    if !matches!(self.statuses.get(req), Some(TweakStatus::Applied)) {
                        set.insert(req);
                    }
                }
            }
            self.tweak_order
                .iter()
                .copied()
                .filter(|id| set.contains(id))
                .collect()
        } else {
            self.tweak_order
                .iter()
                .copied()
                .filter(|id| self.selected.contains(id))
                .collect()
        };
        let mut drives: Vec<char> = if single_target.is_some() {
            Vec::new()
        } else {
            self.selected_drives.iter().copied().collect()
        };
        drives.sort_unstable();

        build_cleanup_preview(
            self.config.language,
            &ids,
            &self.meta_cache,
            &self.statuses,
            &self.reg_targets_cache,
            &self.excluded_reg_keys,
            &self.broken_shortcuts_cache,
            &self.excluded_shortcut_keys,
            &self.inspect_items_cache,
            &self.excluded_file_keys,
            &drives,
            crate::storage::storage_backend(),
        )
    }

    pub fn cleanup_preset_bytes(&self, preset: CleanupPreset) -> u64 {
        let mut total = 0u64;
        for &id in &self.tweak_order {
            let Some(meta) = self.meta_cache.get(id) else {
                continue;
            };
            if meta.category != TweakCategory::Cleanup
                || meta.section == CleanupSection::DiskOptimization
                || meta.section == CleanupSection::BigSavers
            {
                continue;
            }
            if !preset.includes(meta.recommended_preset) {
                continue;
            }
            let status = self.statuses.get(id);
            if !status_has_actionable_targets(status) {
                continue;
            }
            match status {
                Some(TweakStatus::Cleanable { bytes, .. })
                | Some(TweakStatus::ShortcutsCleanable { bytes, .. })
                | Some(TweakStatus::RegistryCleanable { bytes, .. }) => {
                    total = total.saturating_add(*bytes);
                }
                _ => {}
            }
        }
        total
    }

    pub fn apply_cleanup_preset(&mut self, preset: CleanupPreset) {
        self.selected.clear();
        for &id in &self.tweak_order {
            let Some(meta) = self.meta_cache.get(id) else {
                continue;
            };
            if should_select_for_preset(meta, self.statuses.get(id), preset) {
                self.selected.insert(id);
            }
        }
        self.active_cleanup_preset = Some(preset);
    }

    pub fn request_apply_selected(&mut self, _ctx: &egui::Context) {
        if self.is_applying || (self.selected.is_empty() && self.selected_drives.is_empty()) {
            return;
        }
        let missing = missing_dependencies(
            &self.selected,
            &self.tweaks,
            &self.statuses,
            self.config.language,
        );
        if !missing.is_empty() {
            self.pending_dependency_modal = Some(DependencyPrompt {
                missing,
                single_target: None,
            });
            return;
        }
        self.pending_cleanup_preview = Some(CleanupPreviewPrompt {
            summary: self.build_preview_for_target(None),
            single_target: None,
        });
    }

    pub fn request_apply_single(&mut self, id: &'static str, _ctx: &egui::Context) {
        if self.is_applying {
            return;
        }
        let mut set = HashSet::new();
        set.insert(id);

        let missing = missing_dependencies(&set, &self.tweaks, &self.statuses, self.config.language);
        if !missing.is_empty() {
            self.pending_dependency_modal = Some(DependencyPrompt {
                missing,
                single_target: Some(id),
            });
            return;
        }
        self.pending_cleanup_preview = Some(CleanupPreviewPrompt {
            summary: self.build_preview_for_target(Some(id)),
            single_target: Some(id),
        });
    }

    fn start_apply_batch(&mut self, single_target: Option<&'static str>, ctx: &egui::Context) {
        if self.is_applying {
            return;
        }

        let to_apply: Vec<(Arc<dyn Tweak>, TweakMetadata)> = if let Some(target_id) = single_target
        {
            let mut ids = HashSet::new();
            ids.insert(target_id);
            if let Some(m) = self.meta_cache.get(target_id) {
                for &req in m.requires {
                    if !matches!(self.statuses.get(req), Some(TweakStatus::Applied)) {
                        ids.insert(req);
                    }
                }
            }
            self.tweak_order
                .iter()
                .filter_map(|&id| {
                    if !ids.contains(id) {
                        return None;
                    }
                    let meta = self.meta_cache.get(id)?.clone();
                    let tw = self.tweak_map.get(id)?.clone();
                    Some((tw, meta))
                })
                .collect()
        } else {
            self.tweak_order
                .iter()
                .filter_map(|&id| {
                    if !self.selected.contains(id) {
                        return None;
                    }
                    let meta = self.meta_cache.get(id)?.clone();
                    let tw = self.tweak_map.get(id)?.clone();
                    Some((tw, meta))
                })
                .collect()
        };

        let mut drives_to_optimize: Vec<char> = if single_target.is_some() {
            Vec::new()
        } else {
            self.selected_drives.iter().copied().collect()
        };
        drives_to_optimize.sort_unstable();

        let total = to_apply.len() + drives_to_optimize.len();
        if total == 0 {
            return;
        }

        self.is_applying = true;
        self.status_toast = None;

        let lang = self.config.language;
        let first_label = if let Some((_, first_meta)) = to_apply.first() {
            first_meta.localized_name(lang).to_string()
        } else if let Some(&letter) = drives_to_optimize.first() {
            match lang {
                Language::Ru => format!("Диск {letter}:"),
                Language::En => format!("Drive {letter}:"),
            }
        } else {
            String::new()
        };

        self.apply_progress = Some(ApplyProgress {
            current_step: 1,
            completed: 0,
            total,
            current_label: first_label,
            freed_so_far: 0,
        });
        ctx.request_repaint();

        let tx = self.tx.clone();
        let ctx_bg = ctx.clone();
        let excluded_snapshot = self.excluded_reg_keys.clone();
        let excluded_shortcuts_snapshot = self.excluded_shortcut_keys.clone();
        let excluded_files_snapshot = self.excluded_file_keys.clone();

        thread::spawn(move || {
            let mut reports = Vec::new();
            let mut optimized_drives = Vec::new();
            let mut errors = Vec::new();
            let mut completed: usize = 0;
            let mut freed_so_far: u64 = 0;

            // Capture ONE combined built-in backup before touching any registry keys!
            let reg_ids: Vec<&'static str> = to_apply
                .iter()
                .filter(|(_, m)| kind_for_tweak_id(m.id).is_some())
                .map(|(_, m)| m.id)
                .collect();
            let mut registry_backup_ok = true;
            if !reg_ids.is_empty() {
                let backup_label = tr(lang, "Бэкап реестра...", "Registry backup...").to_string();
                let _ = tx.send(WorkerEvent::ApplyProgress(ApplyProgress {
                    current_step: 1,
                    completed: 0,
                    total,
                    current_label: backup_label,
                    freed_so_far: 0,
                }));
                ctx_bg.request_repaint();

                match backup_registry_batch_filtered(&reg_ids, &excluded_snapshot) {
                    Ok(Some(summary)) => {
                        let _ = tx.send(WorkerEvent::BackupUpdated(Some(summary)));
                        ctx_bg.request_repaint();
                    }
                    Ok(None) => {}
                    Err(err) => {
                        registry_backup_ok = false;
                        errors.push(format!(
                            "{}: {err}",
                            tr(lang, "Бэкап реестра", "Registry backup")
                        ));
                    }
                }
            }

            for (tweak, meta) in to_apply {
                let label = meta.localized_name(lang).to_string();
                let _ = tx.send(WorkerEvent::ApplyProgress(ApplyProgress {
                    current_step: completed + 1,
                    completed,
                    total,
                    current_label: label.clone(),
                    freed_so_far,
                }));
                ctx_bg.request_repaint();

                let reg_kind = kind_for_tweak_id(meta.id);
                if reg_kind.is_some() && !registry_backup_ok {
                    completed += 1;
                    continue;
                }

                let apply_res = if reg_kind.is_some() {
                    apply_registry_tweak_filtered(meta.id, meta.name, &excluded_snapshot)
                } else if meta.id == BROKEN_SHORTCUTS_ID {
                    apply_broken_shortcuts_filtered(&excluded_shortcuts_snapshot)
                } else {
                    tweak.apply_with_exclusions(&excluded_files_snapshot)
                };

                match apply_res {
                    Ok(report) => {
                        freed_so_far = freed_so_far.saturating_add(report.freed_bytes);
                        reports.push(report);
                    }
                    Err(err) => errors.push(format!("{label}: {err}")),
                }

                completed += 1;
                let fresh_meta = tweak.meta();
                if let Some(kind) = reg_kind {
                    let targets = scan_registry_kind(kind);
                    let count = targets.len();
                    let bytes: u64 = targets.iter().map(RegTarget::est_bytes).sum();
                    let samples: Vec<String> = targets
                        .iter()
                        .take(4)
                        .map(|t| t.preview().to_string())
                        .collect();
                    let _ = tx.send(WorkerEvent::RegistryTargetsScanned {
                        id: fresh_meta.id,
                        targets,
                    });
                    let _ = tx.send(WorkerEvent::StatusChecked {
                        id: fresh_meta.id,
                        meta: fresh_meta,
                        status: TweakStatus::RegistryCleanable {
                            bytes,
                            count,
                            samples,
                        },
                    });
                } else if fresh_meta.id == BROKEN_SHORTCUTS_ID {
                    let items = scan_broken_shortcuts();
                    let count = items.len();
                    let bytes: u64 = items.iter().map(|i| i.bytes).sum();
                    let samples: Vec<String> = items
                        .iter()
                        .take(4)
                        .map(BrokenShortcut::display_name)
                        .collect();
                    let _ = tx.send(WorkerEvent::BrokenShortcutsScanned(items));
                    let _ = tx.send(WorkerEvent::StatusChecked {
                        id: fresh_meta.id,
                        meta: fresh_meta,
                        status: TweakStatus::ShortcutsCleanable {
                            bytes,
                            count,
                            samples,
                        },
                    });
                } else {
                    let updated = tweak.check_status();
                    let _ = tx.send(WorkerEvent::StatusChecked {
                        id: fresh_meta.id,
                        meta: fresh_meta,
                        status: updated,
                    });
                }
                let _ = tx.send(WorkerEvent::ApplyProgress(ApplyProgress {
                    current_step: completed.min(total),
                    completed,
                    total,
                    current_label: label,
                    freed_so_far,
                }));
                ctx_bg.request_repaint();
            }

            for letter in drives_to_optimize {
                let label = match lang {
                    Language::Ru => format!("Диск {letter}:"),
                    Language::En => format!("Drive {letter}:"),
                };
                let _ = tx.send(WorkerEvent::ApplyProgress(ApplyProgress {
                    current_step: completed + 1,
                    completed,
                    total,
                    current_label: label.clone(),
                    freed_so_far,
                }));
                ctx_bg.request_repaint();

                match optimize_drive(letter) {
                    Ok(_) => optimized_drives.push(letter),
                    Err(err) => errors.push(format!("Drive {letter}: {err}")),
                }

                completed += 1;
                let _ = tx.send(WorkerEvent::ApplyProgress(ApplyProgress {
                    current_step: completed.min(total),
                    completed,
                    total,
                    current_label: label,
                    freed_so_far,
                }));
                ctx_bg.request_repaint();
            }

            let _ = tx.send(WorkerEvent::ApplyFinished {
                reports,
                optimized_drives,
                errors,
            });
            ctx_bg.request_repaint();
        });
    }

    pub fn push_toast(&mut self, ok: bool, message: String) {
        self.status_toast = Some(StatusToast {
            ok,
            message,
            shown_at: std::time::Instant::now(),
        });
    }

    pub fn start_download_cleanup_db(&mut self, kind: CleanupDbKind, ctx: &egui::Context) {
        if !self.cleanup_db_busy.insert(kind) {
            return;
        }
        let lang = self.config.language;
        let tx = self.tx.clone();
        let ctx_bg = ctx.clone();
        ctx.request_repaint();
        thread::spawn(move || {
            let res = download_and_install_db(kind).map(|(sum, persist)| {
                let name = match kind {
                    CleanupDbKind::Winapp2 => "Winapp2",
                    CleanupDbKind::Winapp2Extreme => "Winapp3",
                    CleanupDbKind::Winsys2 => "Winsys2",
                    CleanupDbKind::CustomIni => "Custom .ini",
                };
                let suffix = match (persist, lang) {
                    (PersistStatus::SavedToNtfsStream, Language::Ru) => "",
                    (PersistStatus::SavedToNtfsStream, Language::En) => "",
                    (PersistStatus::MemoryOnlyNonNtfs, Language::Ru) => {
                        " (только в ОЗУ: диск без NTFS)"
                    }
                    (PersistStatus::MemoryOnlyNonNtfs, Language::En) => {
                        " (RAM-only: non-NTFS volume)"
                    }
                };
                match lang {
                    Language::Ru => {
                        format!("База {name} загружена: {} правил{suffix}.", sum.entry_count)
                    }
                    Language::En => {
                        format!("{name} downloaded: {} rules{suffix}.", sum.entry_count)
                    }
                }
            });
            let summaries = cleanup_db_summaries();
            let _ = tx.send(WorkerEvent::CleanupDbOpFinished {
                kind,
                summaries,
                result: res,
            });
            ctx_bg.request_repaint();
        });
    }

    pub fn start_import_custom_cleanup_ini(&mut self, ctx: &egui::Context) {
        if !self.cleanup_db_busy.insert(CleanupDbKind::CustomIni) {
            return;
        }
        let lang = self.config.language;
        let tx = self.tx.clone();
        let ctx_bg = ctx.clone();
        ctx.request_repaint();
        thread::spawn(move || {
            let title = tr(
                lang,
                "Выберите файл пользовательских правил (.ini)",
                "Select custom Winapp2-format rules file (.ini)",
            );
            let picked = crate::disk_analyzer::dialogs::pick_file(
                title,
                &[("INI rules (*.ini)", "*.ini"), ("All files (*.*)", "*.*")],
            );
            let res = match picked {
                Some(path) => import_custom_ini_file(&path).map(|(sum, _)| match lang {
                    Language::Ru => format!(
                        "Импортировано {} правил из «{}».",
                        sum.entry_count, sum.source_label
                    ),
                    Language::En => format!(
                        "Imported {} rules from '{}'.",
                        sum.entry_count, sum.source_label
                    ),
                }),
                None => Ok(String::new()),
            };
            let summaries = cleanup_db_summaries();
            let _ = tx.send(WorkerEvent::CleanupDbOpFinished {
                kind: CleanupDbKind::CustomIni,
                summaries,
                result: res,
            });
            ctx_bg.request_repaint();
        });
    }

    pub fn toggle_cleanup_db(&mut self, kind: CleanupDbKind, enabled: bool) {
        if let Err(err) = set_cleanup_db_enabled(kind, enabled) {
            self.push_toast(false, err);
        } else {
            self.cleanup_db_summaries = cleanup_db_summaries();
            self.cleanup_dbs_dirty = true;
        }
    }

    pub fn remove_cleanup_db(&mut self, kind: CleanupDbKind) {
        if let Err(err) = save_cleanup_db_pack(kind, None) {
            self.push_toast(false, err);
        } else {
            self.cleanup_db_summaries = cleanup_db_summaries();
            self.cleanup_db_update_states.remove(&kind);
            self.cleanup_dbs_dirty = true;
            let lang = self.config.language;
            let msg = if kind == CleanupDbKind::Winapp2 {
                tr(
                    lang,
                    "Возвращена встроенная база Winapp2.",
                    "Reverted to bundled Winapp2 database.",
                )
            } else {
                tr(
                    lang,
                    "База удалена из встроенного хранилища.",
                    "Database removed from embedded storage.",
                )
            };
            self.push_toast(true, msg.to_string());
        }
    }

    pub fn start_check_cleanup_db(&mut self, kind: CleanupDbKind, ctx: &egui::Context) {
        if kind == CleanupDbKind::CustomIni
            || self.cleanup_db_busy.contains(&kind)
            || !self.cleanup_db_checking.insert(kind)
        {
            return;
        }
        let tx = self.tx.clone();
        let ctx_bg = ctx.clone();
        ctx.request_repaint();
        thread::spawn(move || {
            let result = check_db_update(kind);
            let _ = tx.send(WorkerEvent::CleanupDbCheckFinished { kind, result });
            ctx_bg.request_repaint();
        });
    }

    pub fn start_check_all_cleanup_dbs(&mut self, ctx: &egui::Context) {
        let kinds: Vec<CleanupDbKind> = self
            .cleanup_db_summaries
            .iter()
            .filter(|s| s.installed && s.kind != CleanupDbKind::CustomIni)
            .map(|s| s.kind)
            .collect();
        for kind in kinds {
            self.start_check_cleanup_db(kind, ctx);
        }
    }

    pub fn install_staged_cleanup_db(&mut self, kind: CleanupDbKind) {
        let staged = match self.cleanup_db_update_states.get(&kind) {
            Some(DbUpdateUiState::Available { staged_pack, .. }) => Some(staged_pack.clone()),
            _ => None,
        };
        let Some(pack) = staged else {
            return;
        };
        let lang = self.config.language;
        match install_staged_db(kind, pack) {
            Ok((sum, persist)) => {
                self.cleanup_db_summaries = cleanup_db_summaries();
                self.cleanup_db_update_states
                    .insert(kind, DbUpdateUiState::UpToDate);
                self.cleanup_dbs_dirty = true;
                let name = match kind {
                    CleanupDbKind::Winapp2 => "Winapp2",
                    CleanupDbKind::Winapp2Extreme => "Winapp3",
                    CleanupDbKind::Winsys2 => "Winsys2",
                    CleanupDbKind::CustomIni => "Custom .ini",
                };
                let suffix = match (persist, lang) {
                    (PersistStatus::SavedToNtfsStream, _) => "",
                    (PersistStatus::MemoryOnlyNonNtfs, Language::Ru) => {
                        " (только в ОЗУ: диск без NTFS)"
                    }
                    (PersistStatus::MemoryOnlyNonNtfs, Language::En) => {
                        " (RAM-only: non-NTFS volume)"
                    }
                };
                self.push_toast(
                    true,
                    match lang {
                        Language::Ru => format!(
                            "База {name} обновлена: {} записей ({}){suffix}.",
                            sum.entry_count, sum.updated_at
                        ),
                        Language::En => format!(
                            "{name} updated: {} entries ({}){suffix}.",
                            sum.entry_count, sum.updated_at
                        ),
                    },
                );
            }
            Err(err) => self.push_toast(false, err),
        }
    }

    pub fn start_load_apps(&mut self, ctx: &egui::Context) {
        if self.is_loading_apps {
            return;
        }
        self.is_loading_apps = true;
        self.app_traces_cache.clear();
        ctx.request_repaint();
        let tx = self.tx.clone();
        let ctx_bg = ctx.clone();
        thread::spawn(move || {
            let apps = scan_installed_apps();
            let _ = tx.send(WorkerEvent::AppsLoaded(apps));
            ctx_bg.request_repaint();
        });
    }

    fn spawn_icon_loader(&self, apps: Vec<InstalledApp>, ctx: &egui::Context) {
        let tx = self.tx.clone();
        let ctx_bg = ctx.clone();
        thread::spawn(move || {
            let mut batch: Vec<(String, u32, u32, Vec<u8>)> = Vec::with_capacity(16);
            for app in &apps {
                if let Some((w, h, rgba)) = extract_app_icon_rgba(app) {
                    batch.push((app.id.clone(), w, h, rgba));
                    if batch.len() >= 12 {
                        let send = std::mem::take(&mut batch);
                        let _ = tx.send(WorkerEvent::AppIconsBatch(send));
                        ctx_bg.request_repaint();
                    }
                }
            }
            if !batch.is_empty() {
                let _ = tx.send(WorkerEvent::AppIconsBatch(batch));
                ctx_bg.request_repaint();
            }
        });
    }

    pub fn request_app_traces(
        &mut self,
        app_id: &str,
        open_modal: bool,
        open_as_cleanup_plan: bool,
        ctx: &egui::Context,
    ) {
        self.request_app_traces_inner(app_id, open_modal, open_as_cleanup_plan, false, ctx);
    }

    pub fn request_leftover_cleanup_prompt(&mut self, app: InstalledApp, ctx: &egui::Context) {
        self.start_uninstall_apps(vec![app], ctx);
    }

    fn request_app_traces_inner(
        &mut self,
        app_id: &str,
        open_modal: bool,
        open_as_cleanup_plan: bool,
        open_as_quick_prompt: bool,
        ctx: &egui::Context,
    ) {
        let Some(target) = self.installed_apps.iter().find(|a| a.id == app_id).cloned() else {
            return;
        };
        if open_modal {
            if let Some(cached) = self.app_traces_cache.get(app_id).cloned() {
                let mut modal = TracesModalState::new_loading(
                    target.id.clone(),
                    target.name.clone(),
                    open_as_cleanup_plan,
                );
                modal.attach_report(cached);
                self.traces_modal = Some(modal);
                return;
            }
            self.traces_modal = Some(TracesModalState::new_loading(
                target.id.clone(),
                target.name.clone(),
                open_as_cleanup_plan,
            ));
        }

        if !self.traces_loading_ids.insert(app_id.to_string()) {
            return;
        }
        let all_apps = self.installed_apps.clone();
        let tx = self.tx.clone();
        let ctx_bg = ctx.clone();
        thread::spawn(move || {
            let report = scan_app_traces(&target, &all_apps);
            let _ = tx.send(WorkerEvent::AppTracesLoaded {
                app_id: target.id,
                report,
                open_as_cleanup_plan,
                open_as_quick_prompt,
            });
            ctx_bg.request_repaint();
        });
    }

    pub fn start_uninstall_apps(&mut self, targets: Vec<InstalledApp>, ctx: &egui::Context) {
        if self.is_applying || targets.is_empty() {
            return;
        }
        self.uninstall_queue = VecDeque::from(targets);
        self.uninstall_queue_total = self.uninstall_queue.len();
        self.uninstall_queue_done = 0;
        self.uninstall_queue_removed_any = false;
        self.uninstall_batch_stats = UninstallBatchStats {
            active: true,
            fast_mode: self.uninstall_fast_silent && !self.uninstall_force_mode,
            ..Default::default()
        };
        self.process_next_in_uninstall_queue(ctx);
    }

    pub fn process_next_in_uninstall_queue(&mut self, ctx: &egui::Context) {
        let lang = self.config.language;
        let fast_auto = self.uninstall_fast_silent && !self.uninstall_force_mode;
        while let Some(app) = self.uninstall_queue.pop_front() {
            self.selected_apps_for_removal.remove(&app.id);
            let step_num = self.uninstall_queue_done + 1;
            let total = self.uninstall_queue_total.max(1);
            let queue_step = (total > 1).then_some((step_num, total));

            // Case 1: Leftover-only entry (handled cleanly in ALL modes: Standard, Fast, No-traces, Force)
            if app.is_leftover_only {
                if fast_auto {
                    let cached = self.app_traces_cache.get(&app.id).cloned();
                    let all_apps = self.installed_apps.clone();
                    self.is_applying = true;
                    self.status_toast = None;
                    self.apply_progress = Some(ApplyProgress {
                        current_step: step_num,
                        completed: step_num - 1,
                        total,
                        current_label: match lang {
                            Language::Ru => format!("Очистка следов: {}", app.name),
                            Language::En => format!("Cleaning traces: {}", app.name),
                        },
                        freed_so_far: 0,
                    });
                    ctx.request_repaint();

                    let tx = self.tx.clone();
                    let ctx_bg = ctx.clone();
                    thread::spawn(move || {
                        let report = cached.unwrap_or_else(|| scan_app_traces(&app, &all_apps));
                        let auto_cleanup = if !report.items.is_empty() {
                            let all_ids: HashSet<String> =
                                report.items.iter().map(|i| i.id.clone()).collect();
                            let rep = execute_trace_cleanup(&report.items, &all_ids);
                            let _ = tx.send(WorkerEvent::BackupUpdated(load_backup_summary()));
                            if rep.skipped == 0 {
                                remove_deferred_leftover(&app.id);
                            }
                            Some(rep)
                        } else {
                            remove_deferred_leftover(&app.id);
                            None
                        };
                        let _ = tx.send(WorkerEvent::ApplyProgress(ApplyProgress {
                            current_step: step_num,
                            completed: step_num,
                            total,
                            current_label: tr(lang, "Готово", "Done").to_string(),
                            freed_so_far: 0,
                        }));
                        let _ = tx.send(WorkerEvent::UninstallFinished {
                            removed_ids: vec![app.id],
                            traces_to_review: None,
                            uninstalled_app: None,
                            auto_cleanup,
                            deferred_to_traces: false,
                            cancelled: false,
                            summary_ok: true,
                            summary_msg: match lang {
                                Language::Ru => format!("Следы очищены: {} ({step_num}/{total}).", app.name),
                                Language::En => format!("Traces cleaned: {} ({step_num}/{total}).", app.name),
                            },
                        });
                        ctx_bg.request_repaint();
                    });
                    return;
                }

                if let Some(cached) = self.app_traces_cache.get(&app.id).cloned() {
                    if !cached.items.is_empty() {
                        self.pending_post_uninstall_traces = Some(PostUninstallTracesPrompt {
                            app,
                            report: cached,
                            queue_step,
                        });
                        return;
                    }
                    remove_deferred_leftover(&app.id);
                    self.uninstall_queue_removed_any = true;
                    self.uninstall_queue_done += 1;
                    self.push_toast(
                        true,
                        match lang {
                            Language::Ru => format!("Следы «{}» уже отсутствуют.", app.name),
                            Language::En => format!("No leftover traces remain for '{}'.", app.name),
                        },
                    );
                    continue;
                }

                self.pending_quick_prompt_app_id = Some(app.id.clone());
                self.is_applying = true;
                self.status_toast = None;
                self.apply_progress = Some(ApplyProgress {
                    current_step: step_num,
                    completed: step_num - 1,
                    total,
                    current_label: match lang {
                        Language::Ru => format!("Сканирование следов: {}", app.name),
                        Language::En => format!("Scanning traces: {}", app.name),
                    },
                    freed_so_far: 0,
                });
                ctx.request_repaint();
                self.request_app_traces_inner(&app.id, false, true, true, ctx);
                return;
            }

            // Case 2: Force mode on a normal installed app
            if self.uninstall_force_mode {
                self.request_app_traces_inner(&app.id, true, true, false, ctx);
                if let Some(ref mut m) = self.traces_modal {
                    m.advance_queue_on_close = true;
                }
                return;
            }

            // Case 3: Standard mode (one app per worker call, strictly sequential!)
            self.is_applying = true;
            self.status_toast = None;
            self.apply_progress = Some(ApplyProgress {
                current_step: step_num,
                completed: step_num - 1,
                total,
                current_label: app.name.clone(),
                freed_so_far: 0,
            });
            ctx.request_repaint();

            let fast_silent = self.uninstall_fast_silent;
            let skip_traces = self.uninstall_skip_traces;
            let all_apps = self.installed_apps.clone();
            let tx = self.tx.clone();
            let ctx_bg = ctx.clone();

            thread::spawn(move || {
                let mut removed_ids = Vec::new();
                let mut traces_to_review: Option<AppTracesReport> = None;
                let mut uninstalled_app: Option<InstalledApp> = None;
                let mut auto_cleanup: Option<TraceCleanupReport> = None;
                let mut deferred_to_traces = false;
                let mut cancelled = false;

                let (summary_ok, summary_msg) = match build_uninstall_command(&app, fast_silent) {
                    None => {
                        let live = scan_app_traces(&app, &all_apps);
                        if !live.items.is_empty() {
                            if fast_silent && !skip_traces {
                                let _ = tx.send(WorkerEvent::ApplyProgress(ApplyProgress {
                                    current_step: step_num,
                                    completed: step_num - 1,
                                    total,
                                    current_label: match lang {
                                        Language::Ru => format!("Чистка следов: {}", app.name),
                                        Language::En => format!("Cleaning traces: {}", app.name),
                                    },
                                    freed_so_far: 0,
                                }));
                                ctx_bg.request_repaint();
                                let all_ids: HashSet<String> =
                                    live.items.iter().map(|i| i.id.clone()).collect();
                                let rep = execute_trace_cleanup(&live.items, &all_ids);
                                let _ = tx.send(WorkerEvent::BackupUpdated(load_backup_summary()));
                                removed_ids.push(app.id.clone());
                                auto_cleanup = Some(rep);
                                (
                                    true,
                                    match lang {
                                        Language::Ru => format!("Следы очищены: {} ({step_num}/{total}).", app.name),
                                        Language::En => format!("Traces cleaned: {} ({step_num}/{total}).", app.name),
                                    },
                                )
                            } else if skip_traces {
                                let _ = save_deferred_leftover(&app, &live);
                                removed_ids.push(app.id.clone());
                                deferred_to_traces = true;
                                (
                                    true,
                                    match lang {
                                        Language::Ru => format!(
                                            "Следы перенесены в «Следы»: {} ({step_num}/{total}).",
                                            app.name
                                        ),
                                        Language::En => format!(
                                            "Moved to 'Traces': {} ({step_num}/{total}).",
                                            app.name
                                        ),
                                    },
                                )
                            } else {
                                traces_to_review = Some(live);
                                uninstalled_app = Some(app.clone());
                                (
                                    true,
                                    tr(
                                        lang,
                                        "Найдены оставшиеся следы программы.",
                                        "Remaining application traces found.",
                                    )
                                    .to_string(),
                                )
                            }
                        } else {
                            (
                                false,
                                format!("{}: команда удаления не найдена", app.name),
                            )
                        }
                    }
                    Some(cmd) => match run_uninstall_command_reliable_opts(
                        &cmd,
                        app.install_location.as_deref(),
                        fast_silent,
                    ) {
                        Ok(exit_code) => {
                            if detect_uninstall_cancelled(&app, exit_code) {
                                cancelled = true;
                                (
                                    false,
                                    match lang {
                                        Language::Ru => format!(
                                            "Удаление отменено (чистка следов не запускалась): {}",
                                            app.name
                                        ),
                                        Language::En => format!(
                                            "Uninstall cancelled (trace cleanup skipped): {}",
                                            app.name
                                        ),
                                    },
                                )
                            } else {
                                removed_ids.push(app.id.clone());
                                if skip_traces {
                                    let _ = tx.send(WorkerEvent::ApplyProgress(ApplyProgress {
                                        current_step: step_num,
                                        completed: step_num - 1,
                                        total,
                                        current_label: match lang {
                                            Language::Ru => format!("Сохранение следов: {}", app.name),
                                            Language::En => format!("Saving traces: {}", app.name),
                                        },
                                        freed_so_far: 0,
                                    }));
                                    ctx_bg.request_repaint();
                                    let live = scan_app_traces(&app, &all_apps);
                                    if !live.items.is_empty() {
                                        let _ = save_deferred_leftover(&app, &live);
                                        deferred_to_traces = true;
                                    }
                                } else if fast_silent {
                                    let _ = tx.send(WorkerEvent::ApplyProgress(ApplyProgress {
                                        current_step: step_num,
                                        completed: step_num - 1,
                                        total,
                                        current_label: match lang {
                                            Language::Ru => format!("Поиск следов: {}", app.name),
                                            Language::En => format!("Scanning traces: {}", app.name),
                                        },
                                        freed_so_far: 0,
                                    }));
                                    ctx_bg.request_repaint();
                                    let live = scan_app_traces(&app, &all_apps);
                                    if !live.items.is_empty() {
                                        let _ = tx.send(WorkerEvent::ApplyProgress(ApplyProgress {
                                            current_step: step_num,
                                            completed: step_num - 1,
                                            total,
                                            current_label: match lang {
                                                Language::Ru => format!("Чистка следов: {}", app.name),
                                                Language::En => format!("Cleaning traces: {}", app.name),
                                            },
                                            freed_so_far: 0,
                                        }));
                                        ctx_bg.request_repaint();
                                        let all_ids: HashSet<String> =
                                            live.items.iter().map(|i| i.id.clone()).collect();
                                        let rep = execute_trace_cleanup(&live.items, &all_ids);
                                        let _ = tx.send(WorkerEvent::BackupUpdated(load_backup_summary()));
                                        auto_cleanup = Some(rep);
                                    }
                                } else {
                                    let live = scan_app_traces(&app, &all_apps);
                                    if !live.items.is_empty() {
                                        traces_to_review = Some(live);
                                        uninstalled_app = Some(app.clone());
                                    }
                                }
                                (
                                    true,
                                    if deferred_to_traces && !fast_silent {
                                        match lang {
                                            Language::Ru => format!(
                                                "Удалено: {} ({step_num}/{total}). Оставшиеся следы перенесены в «Следы».",
                                                app.name
                                            ),
                                            Language::En => format!(
                                                "Uninstalled: {} ({step_num}/{total}). Remaining traces moved to 'Traces'.",
                                                app.name
                                            ),
                                        }
                                    } else {
                                        match lang {
                                            Language::Ru => format!("Удалено: {} ({step_num}/{total}).", app.name),
                                            Language::En => format!("Uninstalled: {} ({step_num}/{total}).", app.name),
                                        }
                                    },
                                )
                            }
                        }
                        Err(err) => (
                            false,
                            format!(
                                "{}: {} — {err}",
                                tr(lang, "Ошибка удаления", "Uninstall error"),
                                app.name
                            ),
                        ),
                    },
                };

                let _ = tx.send(WorkerEvent::ApplyProgress(ApplyProgress {
                    current_step: step_num,
                    completed: step_num,
                    total,
                    current_label: tr(lang, "Готово", "Done").to_string(),
                    freed_so_far: 0,
                }));

                let _ = tx.send(WorkerEvent::UninstallFinished {
                    removed_ids,
                    traces_to_review,
                    uninstalled_app,
                    auto_cleanup,
                    deferred_to_traces,
                    cancelled,
                    summary_ok,
                    summary_msg,
                });
                ctx_bg.request_repaint();
            });
            return;
        }

        // Queue fully drained!
        self.uninstall_queue_total = 0;
        self.uninstall_queue_done = 0;
        if self.uninstall_batch_stats.active && self.uninstall_batch_stats.fast_mode {
            let stats = std::mem::take(&mut self.uninstall_batch_stats);
            let (ok, msg) = format_uninstall_batch_summary(lang, &stats);
            self.push_toast(ok, msg);
        } else {
            self.uninstall_batch_stats = UninstallBatchStats::default();
        }
        if self.uninstall_queue_removed_any {
            self.uninstall_queue_removed_any = false;
            self.start_load_apps(ctx);
        }
    }

    pub fn start_trace_cleanup(
        &mut self,
        items: Vec<TraceItem>,
        selected_ids: HashSet<String>,
        ctx: &egui::Context,
    ) {
        if self.is_applying || selected_ids.is_empty() {
            return;
        }
        let lang = self.config.language;
        self.is_applying = true;
        self.status_toast = None;
        self.apply_progress = Some(ApplyProgress {
            current_step: 1,
            completed: 0,
            total: 1,
            current_label: tr(lang, "Очистка следов...", "Cleaning traces...").to_string(),
            freed_so_far: 0,
        });
        ctx.request_repaint();

        let tx = self.tx.clone();
        let ctx_bg = ctx.clone();
        thread::spawn(move || {
            let report = execute_trace_cleanup(&items, &selected_ids);
            let backup = load_backup_summary();
            let _ = tx.send(WorkerEvent::BackupUpdated(backup));
            let _ = tx.send(WorkerEvent::TraceCleanupFinished { report });
            ctx_bg.request_repaint();
        });
    }

    pub fn start_restore_registry_backup(&mut self, ctx: &egui::Context) {
        if self.is_applying || self.reg_backup.is_none() {
            return;
        }
        self.is_applying = true;
        self.status_toast = None;
        let lang = self.config.language;
        let label = tr(lang, "Восстановление реестра...", "Restoring registry...").to_string();
        self.apply_progress = Some(ApplyProgress {
            current_step: 1,
            completed: 0,
            total: 1,
            current_label: label,
            freed_so_far: 0,
        });
        ctx.request_repaint();

        let reg_tweaks: Vec<Arc<dyn Tweak>> = self
            .tweak_order
            .iter()
            .filter(|&&id| kind_for_tweak_id(id).is_some())
            .filter_map(|&id| self.tweak_map.get(id).cloned())
            .collect();
        let tx = self.tx.clone();
        let ctx_bg = ctx.clone();

        thread::spawn(move || {
            let res = restore_last_backup();
            let _ = tx.send(WorkerEvent::BackupUpdated(load_backup_summary()));
            for tw in reg_tweaks {
                let meta = tw.meta();
                if let Some(kind) = kind_for_tweak_id(meta.id) {
                    let targets = scan_registry_kind(kind);
                    let count = targets.len();
                    let bytes: u64 = targets.iter().map(RegTarget::est_bytes).sum();
                    let samples: Vec<String> = targets
                        .iter()
                        .take(4)
                        .map(|t| t.preview().to_string())
                        .collect();
                    let _ = tx.send(WorkerEvent::RegistryTargetsScanned {
                        id: meta.id,
                        targets,
                    });
                    let _ = tx.send(WorkerEvent::StatusChecked {
                        id: meta.id,
                        meta,
                        status: TweakStatus::RegistryCleanable {
                            bytes,
                            count,
                            samples,
                        },
                    });
                }
                ctx_bg.request_repaint();
            }
            let _ = tx.send(WorkerEvent::RestoreBackupFinished(res));
            ctx_bg.request_repaint();
        });
    }

    pub fn start_revert(&mut self, tweak: Arc<dyn Tweak>, ctx: &egui::Context) {
        if self.is_applying {
            return;
        }
        self.is_applying = true;
        self.status_toast = None;
        let meta = tweak.meta();
        let lang = self.config.language;
        let label = meta.localized_name(lang).to_string();
        self.apply_progress = Some(ApplyProgress {
            current_step: 1,
            completed: 0,
            total: 1,
            current_label: label,
            freed_so_far: 0,
        });
        ctx.request_repaint();

        let tx = self.tx.clone();
        let ctx_bg = ctx.clone();

        thread::spawn(move || {
            let result = tweak.revert();
            let fresh_meta = tweak.meta();
            let updated = tweak.check_status();
            let _ = tx.send(WorkerEvent::StatusChecked {
                id: fresh_meta.id,
                meta: fresh_meta,
                status: updated,
            });
            let _ = tx.send(WorkerEvent::RevertFinished {
                tweak_name: meta.localized_name(lang),
                result,
            });
            ctx_bg.request_repaint();
        });
    }

    fn drain_events(&mut self, ctx: &egui::Context) {
        let lang = self.config.language;
        while let Ok(event) = self.rx.try_recv() {
            match event {
                WorkerEvent::StatusChecked { id, meta, status } => {
                    if matches!(status, TweakStatus::Applied | TweakStatus::Unavailable(_)) {
                        self.selected.remove(id);
                    }
                    self.inspect_items_cache.remove(id);
                    self.meta_cache.insert(id, meta);
                    self.statuses.insert(id, status);
                }
                WorkerEvent::RegistryTargetsScanned { id, targets } => {
                    self.reg_targets_cache.insert(id, targets);
                }
                WorkerEvent::BrokenShortcutsScanned(items) => {
                    self.broken_shortcuts_cache = items;
                }
                WorkerEvent::InspectItemsLoaded { id, items } => {
                    self.inspect_items_cache.insert(id, items);
                    if self.inspect_loading_id == Some(id) {
                        self.inspect_loading_id = None;
                    }
                }
                WorkerEvent::DrivesScanned(drives) => {
                    let valid: HashSet<char> = drives.iter().map(|d| d.letter).collect();
                    self.selected_drives.retain(|l| valid.contains(l));
                    self.drives = drives;
                }
                WorkerEvent::RunningProcessesScanned(procs) => {
                    self.running_processes = procs;
                }
                WorkerEvent::CleanupDbOpFinished {
                    kind,
                    summaries,
                    result,
                } => {
                    self.cleanup_db_busy.remove(&kind);
                    self.cleanup_db_summaries = summaries;
                    match result {
                        Ok(msg) if !msg.is_empty() => {
                            self.cleanup_db_update_states
                                .insert(kind, DbUpdateUiState::UpToDate);
                            self.cleanup_dbs_dirty = true;
                            self.push_toast(true, msg);
                        }
                        Ok(_) => {}
                        Err(err) => {
                            self.push_toast(false, err);
                        }
                    }
                }
                WorkerEvent::CleanupDbCheckFinished { kind, result } => {
                    self.cleanup_db_checking.remove(&kind);
                    match result {
                        Ok(info) => {
                            if info.up_to_date {
                                self.cleanup_db_update_states
                                    .insert(kind, DbUpdateUiState::UpToDate);
                            } else if let Some(staged_pack) = info.staged_pack {
                                self.cleanup_db_update_states.insert(
                                    kind,
                                    DbUpdateUiState::Available {
                                        remote_date: info.remote_date,
                                        remote_entries: info.remote_entries,
                                        staged_pack,
                                    },
                                );
                            }
                        }
                        Err(err) => {
                            self.cleanup_db_update_states
                                .insert(kind, DbUpdateUiState::Error(err));
                        }
                    }
                }
                WorkerEvent::BackupUpdated(summary) => {
                    self.reg_backup = summary;
                }
                WorkerEvent::ScanProgress(p) => {
                    self.scan_progress = Some(p);
                }
                WorkerEvent::ScanFinished => {
                    self.is_scanning = false;
                    self.scan_progress = None;
                    if !self.initial_auto_select_done {
                        self.initial_auto_select_done = true;
                        let preset = self.active_cleanup_preset.unwrap_or(CleanupPreset::Safe);
                        self.apply_cleanup_preset(preset);
                    }
                }
                WorkerEvent::ApplyProgress(progress) => {
                    self.apply_progress = Some(progress);
                }
                WorkerEvent::ApplyFinished {
                    reports,
                    optimized_drives,
                    errors,
                } => {
                    self.is_applying = false;
                    self.apply_progress = None;
                    self.pending_exit_modal = false;

                    for r in &reports {
                        if r.success {
                            self.selected.remove(r.tweak_id);
                        }
                    }
                    for letter in &optimized_drives {
                        self.selected_drives.remove(letter);
                    }

                    let (ok, msg) = format_apply_summary(
                        lang,
                        &reports,
                        &optimized_drives,
                        &errors,
                    );
                    self.push_toast(ok, msg);
                }
                WorkerEvent::RevertFinished { tweak_name, result } => {
                    self.is_applying = false;
                    self.apply_progress = None;
                    self.pending_exit_modal = false;
                    match result {
                        Ok(report) => {
                            let msg = match lang {
                                Language::Ru => report.message,
                                Language::En => format!("{tweak_name}: reverted."),
                            };
                            self.push_toast(true, msg);
                        }
                        Err(err) => {
                            self.push_toast(false, format!("{tweak_name}: {err}"));
                        }
                    }
                }
                WorkerEvent::RestoreBackupFinished(result) => {
                    self.is_applying = false;
                    self.apply_progress = None;
                    self.pending_exit_modal = false;
                    match result {
                        Ok(report) => {
                            let ok = report.is_complete_success();
                            self.push_toast(ok, report.format_summary(lang));
                        }
                        Err(err) => {
                            self.push_toast(false, err);
                        }
                    }
                }
                WorkerEvent::AppsLoaded(apps) => {
                    self.is_loading_apps = false;
                    self.apps_loaded = true;
                    let valid_ids: HashSet<&str> = apps.iter().map(|a| a.id.as_str()).collect();
                    self.selected_apps_for_removal
                        .retain(|id| valid_ids.contains(id.as_str()));
                    if let Some(ref sel) = self.selected_app_id {
                        if !valid_ids.contains(sel.as_str()) {
                            self.selected_app_id = None;
                        }
                    }
                    let apps_for_icons = apps.clone();
                    self.installed_apps = apps;
                    self.spawn_icon_loader(apps_for_icons, ctx);
                }
                WorkerEvent::AppIconsBatch(batch) => {
                    for (id, w, h, rgba) in batch {
                        let image = egui::ColorImage::from_rgba_unmultiplied(
                            [w as usize, h as usize],
                            &rgba,
                        );
                        let tex = ctx.load_texture(
                            format!("app_icon_{id}"),
                            image,
                            egui::TextureOptions::LINEAR,
                        );
                        self.app_icon_textures.insert(id, tex);
                    }
                }
                WorkerEvent::AppTracesLoaded {
                    app_id,
                    report,
                    open_as_cleanup_plan,
                    open_as_quick_prompt,
                } => {
                    self.traces_loading_ids.remove(&app_id);
                    let wants_quick = open_as_quick_prompt
                        || self.pending_quick_prompt_app_id.as_deref() == Some(app_id.as_str());
                    if wants_quick {
                        self.pending_quick_prompt_app_id = None;
                        self.is_applying = false;
                        self.apply_progress = None;
                        if let Some(target_app) =
                            self.installed_apps.iter().find(|a| a.id == app_id).cloned()
                        {
                            if !report.items.is_empty() {
                                let queue_step = (self.uninstall_queue_total > 1).then_some((
                                    self.uninstall_queue_done + 1,
                                    self.uninstall_queue_total,
                                ));
                                self.pending_post_uninstall_traces =
                                    Some(PostUninstallTracesPrompt {
                                        app: target_app,
                                        report: report.clone(),
                                        queue_step,
                                    });
                            } else {
                                remove_deferred_leftover(&target_app.id);
                                self.uninstall_queue_removed_any = true;
                                self.push_toast(
                                    true,
                                    tr(
                                        lang,
                                        "Следов больше не найдено — запись удалена из списка.",
                                        "No leftover traces remain — entry removed from the list.",
                                    )
                                    .to_string(),
                                );
                                self.uninstall_queue_done += 1;
                                self.process_next_in_uninstall_queue(ctx);
                            }
                        } else {
                            self.uninstall_queue_done += 1;
                            self.process_next_in_uninstall_queue(ctx);
                        }
                    } else if let Some(ref mut modal) = self.traces_modal {
                        if modal.app_id == app_id && modal.loading {
                            modal.is_cleanup_plan = open_as_cleanup_plan;
                            modal.attach_report(report.clone());
                        }
                    }
                    self.app_traces_cache.insert(app_id, report);
                }
                WorkerEvent::UninstallFinished {
                    removed_ids,
                    traces_to_review,
                    uninstalled_app,
                    auto_cleanup,
                    deferred_to_traces,
                    cancelled,
                    summary_ok,
                    summary_msg,
                } => {
                    self.is_applying = false;
                    self.apply_progress = None;
                    self.pending_exit_modal = false;
                    if !removed_ids.is_empty() {
                        self.uninstall_queue_removed_any = true;
                        self.uninstall_batch_stats.removed_apps += removed_ids.len();
                    }
                    if deferred_to_traces {
                        self.uninstall_batch_stats.deferred_apps += 1;
                    }
                    if cancelled {
                        self.uninstall_batch_stats.cancelled_apps += 1;
                    } else if !summary_ok {
                        self.uninstall_batch_stats.failed_apps += 1;
                    }
                    if let Some(ref rep) = auto_cleanup {
                        self.uninstall_batch_stats.reg_deleted += rep.reg_deleted;
                        self.uninstall_batch_stats.files_recycled += rep.files_recycled;
                        self.uninstall_batch_stats.reboot_scheduled += rep.reboot_scheduled;
                        self.uninstall_batch_stats.services_removed += rep.services_removed;
                        self.uninstall_batch_stats.tasks_removed += rep.tasks_removed;
                        self.uninstall_batch_stats.freed_bytes = self
                            .uninstall_batch_stats
                            .freed_bytes
                            .saturating_add(rep.freed_bytes);
                        self.uninstall_batch_stats.backup_saved |= rep.backup_saved;
                    }
                    for id in &removed_ids {
                        self.selected_apps_for_removal.remove(id);
                        self.app_traces_cache.remove(id);
                    }
                    if !self.uninstall_batch_stats.fast_mode {
                        self.push_toast(summary_ok, summary_msg);
                    }
                    if let (Some(rep), Some(u_app)) = (traces_to_review, uninstalled_app) {
                        let queue_step = (self.uninstall_queue_total > 1).then_some((
                            self.uninstall_queue_done + 1,
                            self.uninstall_queue_total,
                        ));
                        self.pending_post_uninstall_traces = Some(PostUninstallTracesPrompt {
                            app: u_app,
                            report: rep,
                            queue_step,
                        });
                    } else {
                        self.uninstall_queue_done += 1;
                        self.process_next_in_uninstall_queue(ctx);
                    }
                }
                WorkerEvent::TraceCleanupFinished { report } => {
                    self.is_applying = false;
                    self.apply_progress = None;
                    self.pending_exit_modal = false;
                    if let Some(aid) = self.cleanup_target_app_id.take() {
                        if report.skipped == 0 {
                            remove_deferred_leftover(&aid);
                        }
                    }
                    let freed = format_bytes_lang(report.freed_bytes, lang);
                    let mut msg = match lang {
                        Language::Ru => format!(
                            "Очистка следов завершена: реестр — {}, в Корзину — {}, служб — {}, задач — {} ({freed}).",
                            report.reg_deleted,
                            report.files_recycled,
                            report.services_removed,
                            report.tasks_removed
                        ),
                        Language::En => format!(
                            "Trace cleanup done: registry — {}, recycled — {}, services — {}, tasks — {} ({freed}).",
                            report.reg_deleted,
                            report.files_recycled,
                            report.services_removed,
                            report.tasks_removed
                        ),
                    };
                    if report.reboot_scheduled > 0 {
                        match lang {
                            Language::Ru => msg.push_str(&format!(
                                " На перезагрузку: {}.",
                                report.reboot_scheduled
                            )),
                            Language::En => msg.push_str(&format!(
                                " Scheduled on reboot: {}.",
                                report.reboot_scheduled
                            )),
                        }
                    }
                    let mut toast_ok = true;
                    if let Some(ref berr) = report.backup_error {
                        toast_ok = false;
                        msg.push_str(&format!(
                            " {} {berr}",
                            tr(
                                lang,
                                "Очистка реестра отменена (ошибка бэкапа):",
                                "Registry cleanup aborted (backup error):"
                            )
                        ));
                    } else if report.backup_saved {
                        msg.push_str(tr(
                            lang,
                            " Бэкап реестра сохранён.",
                            " Registry backup saved.",
                        ));
                    }
                    self.push_toast(toast_ok, msg);
                    self.app_traces_cache.clear();
                    if self.uninstall_queue_total > 0 {
                        self.uninstall_queue_removed_any = true;
                        self.uninstall_queue_done += 1;
                        self.process_next_in_uninstall_queue(ctx);
                    } else {
                        self.start_load_apps(ctx);
                    }
                }
                WorkerEvent::UpdateChecked {
                    result,
                    auto_install,
                } => match result {
                    Ok(UpdateCheckResult::UpToDate { latest_tag }) => {
                        self.update_status = UpdateUiState::UpToDate { latest_tag };
                    }
                    Ok(UpdateCheckResult::UpdateAvailable(info)) => {
                        if auto_install && info.download_url.is_some() {
                            self.start_update_install(ctx, info);
                        } else {
                            self.update_status = UpdateUiState::Available(info);
                        }
                    }
                    Err(err) => {
                        self.update_status = UpdateUiState::Error(err);
                    }
                },
                WorkerEvent::UpdateProgress {
                    version,
                    downloaded,
                    total,
                } => {
                    self.update_status = UpdateUiState::Downloading {
                        version,
                        downloaded,
                        total,
                    };
                }
                WorkerEvent::UpdateApplied(res) => match res {
                    Ok(()) => {
                        self.allow_close = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    Err(err) => {
                        self.update_status = UpdateUiState::Error(err.clone());
                        self.push_toast(false, err);
                    }
                },
            }
        }
    }

    fn render_sidebar(&mut self, ctx: &egui::Context, palette: ThemePalette) {
        let lang = self.config.language;
        let is_uninst = self.active_category == TweakCategory::Uninstaller;
        let total_selected = if is_uninst {
            self.selected_apps_for_removal.len()
        } else {
            self.selected.len() + self.selected_drives.len()
        };

        let screen = ctx.screen_rect();
        let metrics = compute_responsive_metrics(screen.width(), screen.height());
        let min_sidebar_w = 185.0_f32.min(metrics.sidebar_w);
        let max_sidebar_w = (screen.width() * 0.42)
            .max(240.0)
            .min((screen.width() - 320.0).max(min_sidebar_w));
        let target_sidebar_w = self
            .user_sidebar_width
            .unwrap_or(metrics.sidebar_w)
            .clamp(min_sidebar_w, max_sidebar_w);
        let panel_resp = egui::SidePanel::left("sidebar")
            .exact_width(target_sidebar_w)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(palette.bg_sidebar)
                    .inner_margin(Margin::symmetric(metrics.sidebar_pad_x, metrics.sidebar_pad_y))
                    .stroke(Stroke::new(1.0_f32, palette.border_subtle)),
            )
            .show(ctx, |ui| {
                ui.set_clip_rect(ui.max_rect());
                let panel_inner_w = ui.available_width().max(140.0);
                ui.set_max_width(panel_inner_w);
                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
                // Header: Glossy App Logo + Title + inline Version + Gear Settings icon button
                let (hdr_rect, _) = ui.allocate_exact_size(
                    egui::vec2(ui.available_width(), 32.0),
                    egui::Sense::hover(),
                );
                let logo_rect = Rect::from_min_size(
                    egui::pos2(hdr_rect.left(), hdr_rect.center().y - 13.0),
                    egui::vec2(26.0, 26.0),
                );
                if let Some(ref tex) = self.app_logo_texture {
                    ui.painter().image(
                        tex.id(),
                        logo_rect,
                        Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                        Color32::WHITE,
                    );
                } else {
                    icons::paint_logo_mark(
                        ui.painter(),
                        egui::pos2(hdr_rect.left() + 13.0, hdr_rect.center().y),
                        palette,
                    );
                }
                // Gear settings button on top-right of sidebar
                let gear_rect = Rect::from_min_size(
                    egui::pos2(hdr_rect.right() - 28.0, hdr_rect.center().y - 14.0),
                    egui::vec2(28.0, 28.0),
                );
                let full_title = "TrixWinTweaker";
                let title_max_w = (gear_rect.left() - hdr_rect.left() - 38.0).max(40.0);
                let raw_title_w = ui
                    .painter()
                    .layout_no_wrap(full_title.to_owned(), font_bold(15.0), palette.text_primary)
                    .size()
                    .x;
                let title_galley = layout_single_line_ellipsis(
                    ui.painter(),
                    full_title,
                    font_bold(15.0),
                    palette.text_primary,
                    title_max_w,
                );
                let title_pos = egui::pos2(
                    hdr_rect.left() + 33.0,
                    hdr_rect.center().y - title_galley.size().y * 0.5,
                );
                let title_w = title_galley.size().x;
                let title_rect = Rect::from_min_size(title_pos, title_galley.size());
                ui.painter()
                    .galley(title_pos, title_galley, palette.text_primary);
                if raw_title_w > title_max_w {
                    ui.interact(
                        title_rect,
                        ui.make_persistent_id("sidebar_title_tip"),
                        egui::Sense::hover(),
                    )
                    .on_hover_text(format!("{full_title} v{CURRENT_VERSION}"));
                }

                let ver_label = format!("v{CURRENT_VERSION}");
                let ver_galley = ui.painter().layout_no_wrap(
                    ver_label,
                    font_regular(10.5),
                    palette.text_muted,
                );
                let ver_x = title_pos.x + title_w + 5.0;
                if ver_x + ver_galley.size().x + 4.0 < gear_rect.left() {
                    ui.painter().galley(
                        egui::pos2(ver_x, hdr_rect.center().y - ver_galley.size().y * 0.5 + 1.5),
                        ver_galley,
                        palette.text_muted,
                    );
                }

                let gear_resp = ui
                    .interact(
                        gear_rect,
                        ui.make_persistent_id("sidebar_settings_btn"),
                        egui::Sense::click(),
                    )
                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                let gear_t =
                    ctx.animate_bool_with_time(ui.make_persistent_id("gear_hov"), gear_resp.hovered(), 0.12);
                if gear_t > 0.01 {
                    let bg = Color32::from_rgba_unmultiplied(
                        palette.bg_elevated.r(),
                        palette.bg_elevated.g(),
                        palette.bg_elevated.b(),
                        (gear_t * 255.0) as u8,
                    );
                    ui.painter().rect_filled(gear_rect, CornerRadius::same(7), bg);
                }
                let gear_color = lerp_color(palette.text_muted, palette.text_primary, gear_t);
                icons::paint_gear_icon(ui.painter(), gear_rect.center(), 15.0, gear_color);
                if matches!(self.update_status, UpdateUiState::Available(_)) {
                    ui.painter().circle_filled(
                        egui::pos2(gear_rect.right() - 5.0, gear_rect.top() + 5.0),
                        3.5_f32,
                        palette.accent,
                    );
                }
                if gear_resp.clicked() {
                    self.show_settings = true;
                }

                ui.add_space(20.0);

                // Navigation section
                for category in TweakCategory::ALL {
                    let is_active = self.active_category == category;
                    let row_size = egui::vec2(ui.available_width(), 38.0);
                    let (rect, response) = ui.allocate_exact_size(row_size, egui::Sense::click());
                    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
                    let hov_t = ctx.animate_bool_with_time(
                        ui.make_persistent_id(("nav_hov", category as u8)),
                        response.hovered(),
                        0.12,
                    );

                    let active_bg = Color32::from_rgba_unmultiplied(
                        palette.accent.r(),
                        palette.accent.g(),
                        palette.accent.b(),
                        if palette.is_dark { 30 } else { 24 },
                    );
                    let bg = if is_active {
                        active_bg
                    } else {
                        lerp_color(Color32::TRANSPARENT, palette.bg_row_hover, hov_t)
                    };
                    ui.painter().rect_filled(rect, CornerRadius::same(8), bg);
                    if is_active {
                        let border_col = Color32::from_rgba_unmultiplied(
                            palette.accent.r(),
                            palette.accent.g(),
                            palette.accent.b(),
                            70,
                        );
                        ui.painter().rect_stroke(
                            rect,
                            CornerRadius::same(8),
                            Stroke::new(1.0_f32, border_col),
                            StrokeKind::Inside,
                        );
                    }

                    let icon_color = if is_active {
                        palette.accent_hover
                    } else {
                        lerp_color(palette.text_muted, palette.text_primary, hov_t)
                    };
                    match category {
                        TweakCategory::Cleanup => {
                            icons::paint_clean_icon(
                                ui.painter(),
                                egui::pos2(rect.left() + 18.0, rect.center().y),
                                15.0,
                                icon_color,
                            );
                        }
                        TweakCategory::Uninstaller => {
                            icons::paint_apps_icon(
                                ui.painter(),
                                egui::pos2(rect.left() + 18.0, rect.center().y),
                                14.5,
                                icon_color,
                            );
                        }
                        TweakCategory::DiskAnalyzer => {
                            icons::paint_disk_icon(
                                ui.painter(),
                                egui::pos2(rect.left() + 18.0, rect.center().y),
                                15.0,
                                icon_color,
                            );
                        }
                    }

                    let text_color = if is_active {
                        palette.text_primary
                    } else {
                        lerp_color(palette.text_secondary, palette.text_primary, hov_t)
                    };
                    let nav_g = layout_single_line_ellipsis(
                        ui.painter(),
                        category.title_for(lang),
                        if is_active {
                            font_semibold(13.5)
                        } else {
                            font_regular(13.5)
                        },
                        text_color,
                        (rect.width() - 46.0).max(60.0),
                    );
                    ui.painter().galley(
                        egui::pos2(rect.left() + 38.0, rect.center().y - nav_g.size().y * 0.5),
                        nav_g,
                        text_color,
                    );

                    if response.clicked() {
                        self.active_category = category;
                        if category != TweakCategory::DiskAnalyzer {
                            self.disk.loupe_menu_open = false;
                            self.disk.context_menu = None;
                        }
                        if category == TweakCategory::Uninstaller && !self.apps_loaded {
                            self.start_load_apps(ctx);
                        } else if category == TweakCategory::DiskAnalyzer {
                            self.disk.refresh_volumes(lang);
                        }
                    }
                }

                // Bottom-anchored section: Apply + Search right at the bottom, and Info panel directly above it
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    let is_disk = self.active_category == TweakCategory::DiskAnalyzer;
                    // Action row: Apply / Uninstall / Analyze button + Search icon button
                    let full_w = ui.available_width();
                    let row_h = 38.0;
                    let (act_rect, _) =
                        ui.allocate_exact_size(egui::vec2(full_w, row_h), egui::Sense::hover());

                    let search_btn_rect = Rect::from_min_size(
                        egui::pos2(act_rect.right() - row_h, act_rect.top()),
                        egui::vec2(row_h, row_h),
                    );
                    let apply_rect = Rect::from_min_max(
                        act_rect.min,
                        egui::pos2(search_btn_rect.left() - 8.0, act_rect.max.y),
                    );
                    self.toast_anchor_top = apply_rect.top();

                    // Render Search icon button
                    let search_resp = ui
                        .interact(
                            search_btn_rect,
                            ui.make_persistent_id("sidebar_search_toggle"),
                            egui::Sense::click(),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                    let search_hov_t = ctx.animate_bool_with_time(
                        ui.make_persistent_id("search_btn_hov"),
                        search_resp.hovered(),
                        0.12,
                    );
                    let search_active = if is_disk {
                        self.disk.loupe_menu_open || self.disk.lookup_state.is_some()
                    } else {
                        self.search_open || !self.search_query.is_empty()
                    };
                    let s_bg = if search_active {
                        Color32::from_rgba_unmultiplied(
                            palette.accent.r(),
                            palette.accent.g(),
                            palette.accent.b(),
                            36,
                        )
                    } else {
                        lerp_color(palette.bg_elevated, palette.bg_row_hover, search_hov_t)
                    };
                    let s_border = if search_active {
                        palette.accent
                    } else {
                        lerp_color(palette.border, palette.accent_hover, search_hov_t * 0.7)
                    };
                    ui.painter()
                        .rect_filled(search_btn_rect, CornerRadius::same(8), s_bg);
                    ui.painter().rect_stroke(
                        search_btn_rect,
                        CornerRadius::same(8),
                        Stroke::new(1.0_f32, s_border),
                        StrokeKind::Inside,
                    );
                    let s_icon_col = if search_active {
                        palette.accent_hover
                    } else {
                        lerp_color(palette.text_secondary, palette.text_primary, search_hov_t)
                    };
                    icons::paint_search_icon(
                        ui.painter(),
                        search_btn_rect.center(),
                        15.0,
                        s_icon_col,
                    );
                    if is_disk {
                        search_resp.clone().on_hover_text(tr(
                            lang,
                            "Проверить выбранный файл на вирусы или найти информацию в интернете",
                            "Scan selected file for viruses or look up info online",
                        ));
                    }
                    if search_resp.clicked() {
                        if is_disk {
                            self.disk.target_menu_open = false;
                            self.disk.disk_settings_menu_open = false;
                            self.disk.loupe_menu_open = !self.disk.loupe_menu_open;
                        } else {
                            self.search_open = !self.search_open;
                            if self.search_open {
                                self.search_just_opened = true;
                            }
                        }
                    }
                    if is_disk && self.disk.loupe_menu_open {
                        disk_analyzer_tab::render_loupe_popup(self, ctx, palette, search_btn_rect);
                    }

                    // Render Apply / Uninstall / Analyze button
                    if is_disk {
                        let scanning = self.disk.is_scanning;
                        let can_scan = self.disk.selected_target.is_some();
                        let apply_resp = ui
                            .interact(
                                apply_rect,
                                ui.make_persistent_id("sidebar_disk_analyze_btn"),
                                egui::Sense::click(),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand);
                        let hov_t = ctx.animate_bool_with_time(
                            ui.make_persistent_id("disk_analyze_hov"),
                            apply_resp.hovered(),
                            0.12,
                        );
                        let r = CornerRadius::same(8);
                        if scanning {
                            ui.painter().rect_filled(apply_rect, r, palette.bg_elevated);
                            let t = ctx.input(|i| i.time);
                            let cycle = (t * 0.75).fract() as f32;
                            let bar_w = apply_rect.width() * 0.42;
                            let bx = apply_rect.left() - bar_w + (apply_rect.width() + bar_w) * cycle;
                            let bar_rect = Rect::from_min_size(
                                egui::pos2(bx, apply_rect.top()),
                                egui::vec2(bar_w, apply_rect.height()),
                            )
                            .intersect(apply_rect);
                            if bar_rect.width() > 2.0 {
                                ui.painter().rect_filled(bar_rect, r, palette.accent);
                            }
                            ui.painter().rect_stroke(
                                apply_rect,
                                r,
                                Stroke::new(1.0_f32, palette.accent_hover),
                                StrokeKind::Inside,
                            );
                            let recs = self
                                .disk
                                .scan_progress_records
                                .load(std::sync::atomic::Ordering::Relaxed);
                            let lbl = match lang {
                                Language::Ru => format!("Стоп ({recs})"),
                                Language::En => format!("Stop ({recs})"),
                            };
                            let accent_fg = palette.accent_fg();
                            let lg = layout_single_line_ellipsis(
                                ui.painter(),
                                &lbl,
                                font_semibold(12.2),
                                accent_fg,
                                apply_rect.width() - 16.0,
                            );
                            ui.painter().galley(
                                egui::pos2(
                                    apply_rect.center().x - lg.size().x * 0.5,
                                    apply_rect.center().y - lg.size().y * 0.5,
                                ),
                                lg,
                                accent_fg,
                            );
                            if apply_resp.clicked() {
                                self.disk.cancel_scan();
                            }
                        } else {
                            let bg = if can_scan {
                                lerp_color(palette.accent, palette.accent_hover, hov_t * 0.65)
                            } else {
                                palette.bg_elevated
                            };
                            ui.painter().rect_filled(apply_rect, r, bg);
                            ui.painter().rect_stroke(
                                apply_rect,
                                r,
                                Stroke::new(1.0_f32, if can_scan { bg } else { palette.border }),
                                StrokeKind::Inside,
                            );
                            ui.painter().text(
                                apply_rect.center(),
                                egui::Align2::CENTER_CENTER,
                                tr(lang, "Анализ", "Analyze"),
                                font_semibold(13.5),
                                if can_scan {
                                    palette.accent_fg()
                                } else {
                                    palette.text_muted
                                },
                            );
                            if apply_resp.clicked() {
                                if let Some(target) = self.disk.selected_target.clone() {
                                    self.disk.start_scan(
                                        target,
                                        lang,
                                        self.config.disk_settings.map_color_scheme,
                                        ctx,
                                    );
                                } else {
                                    self.disk.refresh_volumes(lang);
                                    self.disk.target_menu_open = true;
                                }
                            }
                        }
                    } else if let Some(progress) = self.apply_progress.clone() {
                        let target_frac = progress.fraction().max(0.08_f32);
                        let smooth_frac = ctx.animate_value_with_time(
                            ui.make_persistent_id("apply_btn_progress"),
                            target_frac,
                            0.18,
                        );
                        let r = CornerRadius::same(8);
                        ui.painter()
                            .rect_filled(apply_rect, r, palette.bg_elevated);

                        let fill_w = (apply_rect.width() * smooth_frac).clamp(8.0, apply_rect.width());
                        let fill_rect = Rect::from_min_size(
                            apply_rect.min,
                            egui::vec2(fill_w, apply_rect.height()),
                        );
                        ui.painter().rect_filled(fill_rect, r, palette.accent);

                        // Gentle smooth sheen across active progress bar
                        let t = ctx.input(|i| i.time);
                        let cycle = (t * 0.85).fract() as f32;
                        let sheen_w = (fill_w * 0.35).clamp(24.0, 72.0);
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
                                Color32::from_rgba_unmultiplied(255, 255, 255, 55),
                            );
                        }

                        ui.painter().rect_stroke(
                            apply_rect,
                            r,
                            Stroke::new(1.0_f32, palette.accent_hover),
                            StrokeKind::Inside,
                        );

                        let pct = progress.percent();
                        let short_text = format!("{pct}% • {}", progress.current_label);
                        let accent_fg = palette.accent_fg();
                        let label_galley = layout_single_line_ellipsis(
                            ui.painter(),
                            &short_text,
                            font_semibold(12.0),
                            accent_fg,
                            apply_rect.width() - 16.0,
                        );
                        let lx = apply_rect.center().x - label_galley.size().x * 0.5;
                        let ly = apply_rect.center().y - label_galley.size().y * 0.5;
                        ui.painter()
                            .galley(egui::pos2(lx, ly), label_galley, accent_fg);
                    } else {
                        let can_apply = total_selected > 0 && !self.is_applying;
                        let apply_resp = ui.interact(
                            apply_rect,
                            ui.make_persistent_id("sidebar_apply_btn"),
                            if can_apply {
                                egui::Sense::click()
                            } else {
                                egui::Sense::hover()
                            },
                        );
                        let apply_resp = if can_apply {
                            apply_resp.on_hover_cursor(egui::CursorIcon::PointingHand)
                        } else {
                            apply_resp
                        };
                        let hov_t = ctx.animate_bool_with_time(
                            ui.make_persistent_id("apply_btn_hov"),
                            can_apply && apply_resp.hovered(),
                            0.12,
                        );
                        // Reset progress animation target cleanly when idle
                        let _ = ctx.animate_value_with_time(
                            ui.make_persistent_id("apply_btn_progress"),
                            0.0_f32,
                            0.01,
                        );

                        let bg = if can_apply {
                            let base_col = if is_uninst {
                                palette.danger
                            } else {
                                palette.accent
                            };
                            let hov_col = if is_uninst {
                                lerp_color(palette.danger, Color32::WHITE, 0.22)
                            } else {
                                palette.accent_hover
                            };
                            lerp_color(base_col, hov_col, hov_t * 0.65)
                        } else {
                            palette.bg_elevated
                        };
                        let border = if can_apply {
                            bg
                        } else {
                            palette.border
                        };
                        ui.painter()
                            .rect_filled(apply_rect, CornerRadius::same(8), bg);
                        ui.painter().rect_stroke(
                            apply_rect,
                            CornerRadius::same(8),
                            Stroke::new(1.0_f32, border),
                            StrokeKind::Inside,
                        );

                        let base_word = if is_uninst {
                            tr(lang, "Удалить", "Uninstall")
                        } else {
                            tr(lang, "Применить", "Apply")
                        };
                        let btn_label = if total_selected > 0 {
                            format!("{base_word} ({total_selected})")
                        } else {
                            base_word.to_string()
                        };
                        let txt_color = if can_apply {
                            if is_uninst {
                                Color32::WHITE
                            } else {
                                palette.accent_fg()
                            }
                        } else {
                            palette.text_muted
                        };
                        let btn_g = layout_single_line_ellipsis(
                            ui.painter(),
                            &btn_label,
                            font_semibold(13.5),
                            txt_color,
                            (apply_rect.width() - 14.0).max(36.0),
                        );
                        ui.painter().galley(
                            egui::pos2(
                                apply_rect.center().x - btn_g.size().x * 0.5,
                                apply_rect.center().y - btn_g.size().y * 0.5,
                            ),
                            btn_g,
                            txt_color,
                        );

                        if can_apply && apply_resp.clicked() {
                            if is_uninst {
                                let chosen: Vec<InstalledApp> = self
                                    .installed_apps
                                    .iter()
                                    .filter(|a| self.selected_apps_for_removal.contains(&a.id))
                                    .cloned()
                                    .collect();
                                if !chosen.is_empty() {
                                    let fast_auto =
                                        self.uninstall_fast_silent && !self.uninstall_force_mode;
                                    if chosen.iter().all(|a| a.is_leftover_only) || fast_auto {
                                        self.start_uninstall_apps(chosen, ctx);
                                    } else {
                                        self.pending_uninstall_confirm = Some(chosen);
                                    }
                                }
                            } else {
                                self.request_apply_selected(ctx);
                            }
                        }
                    }

                    // Target selector dropdown sits right above the Analyze button on Disk Analyzer tab!
                    if is_disk {
                        ui.add_space(8.0);
                        disk_analyzer_tab::render_sidebar_target_selector(self, ui, ctx, palette);
                        self.toast_anchor_top -= 42.0;
                    }

                    // Expandable search input smoothly above the Apply row
                    let search_t = ctx.animate_bool_with_time(
                        ui.make_persistent_id("search_drawer_anim"),
                        !is_disk && self.search_open,
                        0.16,
                    );
                    if search_t > 0.02 {
                        ui.add_space(8.0 * search_t);
                        let box_h = 32.0 * search_t;
                        ui.allocate_ui_with_layout(
                            egui::vec2(ui.available_width(), box_h),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                let edit_w = (ui.available_width() - 26.0).max(80.0);
                                let resp = ui.add_sized(
                                    [edit_w, box_h],
                                    egui::TextEdit::singleline(&mut self.search_query)
                                        .font(font_regular(12.5))
                                        .hint_text(tr(
                                            lang,
                                            "Поиск по ключевым словам...",
                                            "Search keywords...",
                                        ))
                                        .margin(Margin::symmetric(10, 6)),
                                );
                                if self.search_just_opened {
                                    resp.request_focus();
                                    self.search_just_opened = false;
                                }
                                let clear_resp = ui
                                    .add_sized(
                                        [22.0, box_h],
                                        egui::Button::new(
                                            RichText::new("×")
                                                .font(font_semibold(14.0))
                                                .color(palette.text_muted),
                                        )
                                        .frame(false),
                                    )
                                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                                if clear_resp.clicked() {
                                    if !self.search_query.is_empty() {
                                        self.search_query.clear();
                                    } else {
                                        self.search_open = false;
                                    }
                                }
                            },
                        );
                    }

                    ui.add_space(10.0);

                    // Left Info / Description Panel (never pushes or resizes the sidebar!)
                    let info_h = (ui.available_height() - 10.0).max(64.0);
                    egui::Frame::new()
                        .fill(palette.bg_canvas)
                        .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::same(12))
                        .show(ui, |ui| {
                            let inner_info_w = ui.available_width().max(96.0);
                            let inner_info_h = (info_h - 24.0).max(44.0);
                            ui.set_max_width(inner_info_w);
                            ui.set_min_height(inner_info_h);
                            ui.set_clip_rect(ui.max_rect());
                            egui::ScrollArea::vertical()
                                .id_salt("sidebar_info_scroll")
                                .max_width(inner_info_w)
                                .max_height(inner_info_h)
                                .auto_shrink([false, true])
                                .show(ui, |ui| {
                                    let scroll_body_w = ui.available_width().max(80.0);
                                    ui.set_max_width(scroll_body_w);
                                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
                                    ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), |ui| {
                                        ui.set_max_width(scroll_body_w);
                                        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
                                if is_disk && self.disk.lookup_state.is_some() {
                                    disk_analyzer_tab::render_sidebar_lookup_panel(
                                        self, ui, ctx, palette,
                                    );
                                } else if let Some(ref info) = self.hovered_info {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&info.title)
                                                .font(font_semibold(13.0))
                                                .color(palette.text_primary),
                                        )
                                        .wrap(),
                                    );
                                    ui.add_space(6.0);

                                    // Independent risk badges when analyzing files (Stage 5)
                                    if info.deletion_safety.is_some() || info.cyber_verdict.is_some()
                                    {
                                        if let Some(ds) = info.deletion_safety {
                                            let ds_col = match ds {
                                                crate::disk_analyzer::DeletionSafety::SafeToDelete => {
                                                    palette.success
                                                }
                                                crate::disk_analyzer::DeletionSafety::Caution => {
                                                    palette.warning
                                                }
                                                crate::disk_analyzer::DeletionSafety::NotRecommended => {
                                                    palette.warning
                                                }
                                                crate::disk_analyzer::DeletionSafety::Blocked => {
                                                    palette.danger
                                                }
                                            };
                                            ui.horizontal_wrapped(|ui| {
                                                ui.spacing_mut().item_spacing.x = 4.0;
                                                let (d_rect, _) = ui.allocate_exact_size(
                                                    egui::vec2(12.0, 12.0),
                                                    egui::Sense::hover(),
                                                );
                                                icons::paint_risk_dot(
                                                    ui.painter(),
                                                    d_rect.center(),
                                                    ds_col,
                                                );
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(format!(
                                                            "{}: {}",
                                                            tr(lang, "Удаление", "Deletion"),
                                                            ds.label(lang)
                                                        ))
                                                        .font(font_semibold(11.1))
                                                        .color(ds_col),
                                                    )
                                                    .wrap(),
                                                );
                                            });
                                        }
                                        if let Some(cv) = info.cyber_verdict {
                                            let cv_col = match cv {
                                                crate::disk_analyzer::CyberVerdict::KnownLegitimate => {
                                                    palette.success
                                                }
                                                crate::disk_analyzer::CyberVerdict::NoThreatsFound => {
                                                    palette.accent_hover
                                                }
                                                crate::disk_analyzer::CyberVerdict::InsufficientData => {
                                                    palette.text_muted
                                                }
                                                crate::disk_analyzer::CyberVerdict::Suspicious => {
                                                    palette.warning
                                                }
                                                crate::disk_analyzer::CyberVerdict::KnownThreat => {
                                                    palette.danger
                                                }
                                            };
                                            ui.horizontal_wrapped(|ui| {
                                                ui.spacing_mut().item_spacing.x = 4.0;
                                                let (d_rect, _) = ui.allocate_exact_size(
                                                    egui::vec2(12.0, 12.0),
                                                    egui::Sense::hover(),
                                                );
                                                icons::paint_risk_dot(
                                                    ui.painter(),
                                                    d_rect.center(),
                                                    cv_col,
                                                );
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(format!(
                                                            "{}: {}",
                                                            tr(lang, "Безопасность", "Security"),
                                                            cv.label(lang)
                                                        ))
                                                        .font(font_semibold(11.1))
                                                        .color(cv_col),
                                                    )
                                                    .wrap(),
                                                );
                                            });
                                        }
                                    } else {
                                        // Subtle single risk tag line for Cleanup / Uninstaller
                                        let (dot_col, risk_text) = match info.risk {
                                            RiskLevel::Safe => (
                                                palette.success,
                                                tr(lang, "Безопасно", "Safe"),
                                            ),
                                            RiskLevel::Caution => (
                                                palette.warning,
                                                tr(lang, "Требует внимания", "Caution"),
                                            ),
                                            RiskLevel::Danger => (
                                                palette.danger,
                                                tr(lang, "Высокий риск", "High risk"),
                                            ),
                                        };
                                        ui.horizontal_wrapped(|ui| {
                                            ui.spacing_mut().item_spacing.x = 4.0;
                                            let (d_rect, _) = ui.allocate_exact_size(
                                                egui::vec2(12.0, 12.0),
                                                egui::Sense::hover(),
                                            );
                                            icons::paint_risk_dot(
                                                ui.painter(),
                                                d_rect.center(),
                                                dot_col,
                                            );
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(risk_text)
                                                        .font(font_semibold(11.5))
                                                        .color(dot_col),
                                                )
                                                .wrap(),
                                            );
                                        });
                                    }

                                    ui.add_space(8.0);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&info.description)
                                                .font(font_regular(12.0))
                                                .color(palette.text_secondary),
                                        )
                                        .wrap(),
                                    );

                                    if let Some(ref warn) = info.warning {
                                        let warn_col = match info.risk {
                                            RiskLevel::Safe => palette.text_muted,
                                            RiskLevel::Caution => palette.warning,
                                            RiskLevel::Danger => palette.danger,
                                        };
                                        ui.add_space(8.0);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(warn)
                                                    .font(font_regular(11.5))
                                                    .color(warn_col),
                                            )
                                            .wrap(),
                                        );
                                    }

                                    if let Some(ref detail) = info.detail {
                                        ui.add_space(8.0);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(detail)
                                                    .font(font_regular(11.0))
                                                    .color(palette.text_muted),
                                            )
                                            .wrap(),
                                        );
                                    }
                                    if is_disk && self.disk.lookup_state.is_none() {
                                        disk_analyzer_tab::render_sidebar_local_inspect_section(
                                            self, ui, ctx, palette,
                                        );
                                    }
                                } else if let Some(ref p) = self.apply_progress {
                                    ui.label(
                                        RichText::new(tr(lang, "Применение...", "Applying..."))
                                            .font(font_semibold(13.0))
                                            .color(palette.accent_hover),
                                    );
                                    ui.add_space(6.0);
                                    let step_line = match lang {
                                        Language::Ru => format!(
                                            "Шаг {} из {}: {}",
                                            p.current_step, p.total, p.current_label
                                        ),
                                        Language::En => format!(
                                            "Step {} of {}: {}",
                                            p.current_step, p.total, p.current_label
                                        ),
                                    };
                                    ui.label(
                                        RichText::new(step_line)
                                            .font(font_regular(12.0))
                                            .color(palette.text_primary),
                                    );
                                    if p.freed_so_far > 0 {
                                        ui.add_space(6.0);
                                        let freed_s = format_bytes_lang(p.freed_so_far, lang);
                                        let freed_line = match lang {
                                            Language::Ru => format!("Освобождено: {freed_s}"),
                                            Language::En => format!("Freed so far: {freed_s}"),
                                        };
                                        ui.label(
                                            RichText::new(freed_line)
                                                .font(font_semibold(12.0))
                                                .color(palette.success),
                                        );
                                    }
                                } else if is_disk
                                    && self.disk.selected_node.is_some()
                                    && self.disk.active_snapshot.is_some()
                                {
                                    let sel_id = self.disk.selected_node.unwrap();
                                    let snap = self.disk.active_snapshot.as_ref().unwrap();
                                    let info = disk_analyzer_tab::hover_info_for_node(
                                        snap,
                                        sel_id,
                                        self.disk.current_root_node,
                                        self.disk.size_mode,
                                        self.config.disk_settings.size_unit,
                                        lang,
                                        self.disk.active_local_inspect.as_ref(),
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&info.title)
                                                .font(font_semibold(13.0))
                                                .color(palette.text_primary),
                                        )
                                        .wrap(),
                                    );
                                    ui.add_space(6.0);
                                    if let Some(ds) = info.deletion_safety {
                                        let ds_col = match ds {
                                            crate::disk_analyzer::DeletionSafety::SafeToDelete => {
                                                palette.success
                                            }
                                            crate::disk_analyzer::DeletionSafety::Caution
                                            | crate::disk_analyzer::DeletionSafety::NotRecommended => {
                                                palette.warning
                                            }
                                            crate::disk_analyzer::DeletionSafety::Blocked => {
                                                palette.danger
                                            }
                                        };
                                        ui.horizontal_wrapped(|ui| {
                                            ui.spacing_mut().item_spacing.x = 4.0;
                                            let (d_rect, _) = ui.allocate_exact_size(
                                                egui::vec2(12.0, 12.0),
                                                egui::Sense::hover(),
                                            );
                                            icons::paint_risk_dot(
                                                ui.painter(),
                                                d_rect.center(),
                                                ds_col,
                                            );
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(format!(
                                                        "{}: {}",
                                                        tr(lang, "Удаление", "Deletion"),
                                                        ds.label(lang)
                                                    ))
                                                    .font(font_semibold(11.1))
                                                    .color(ds_col),
                                                )
                                                .wrap(),
                                            );
                                        });
                                    }
                                    if let Some(cv) = info.cyber_verdict {
                                        let cv_col = match cv {
                                            crate::disk_analyzer::CyberVerdict::KnownLegitimate => {
                                                palette.success
                                            }
                                            crate::disk_analyzer::CyberVerdict::NoThreatsFound => {
                                                palette.accent_hover
                                            }
                                            crate::disk_analyzer::CyberVerdict::InsufficientData => {
                                                palette.text_muted
                                            }
                                            crate::disk_analyzer::CyberVerdict::Suspicious => {
                                                palette.warning
                                            }
                                            crate::disk_analyzer::CyberVerdict::KnownThreat => {
                                                palette.danger
                                            }
                                        };
                                        ui.horizontal_wrapped(|ui| {
                                            ui.spacing_mut().item_spacing.x = 4.0;
                                            let (d_rect, _) = ui.allocate_exact_size(
                                                egui::vec2(12.0, 12.0),
                                                egui::Sense::hover(),
                                            );
                                            icons::paint_risk_dot(
                                                ui.painter(),
                                                d_rect.center(),
                                                cv_col,
                                            );
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(format!(
                                                        "{}: {}",
                                                        tr(lang, "Безопасность", "Security"),
                                                        cv.label(lang)
                                                    ))
                                                    .font(font_semibold(11.1))
                                                    .color(cv_col),
                                                )
                                                .wrap(),
                                            );
                                        });
                                    }
                                    ui.add_space(8.0);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&info.description)
                                                .font(font_regular(12.0))
                                                .color(palette.text_secondary),
                                        )
                                        .wrap(),
                                    );
                                    if let Some(ref warn) = info.warning {
                                        let warn_col = match info.risk {
                                            RiskLevel::Safe => palette.text_muted,
                                            RiskLevel::Caution => palette.warning,
                                            RiskLevel::Danger => palette.danger,
                                        };
                                        ui.add_space(8.0);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(warn)
                                                    .font(font_regular(11.5))
                                                    .color(warn_col),
                                            )
                                            .wrap(),
                                        );
                                    }
                                    if let Some(ref detail) = info.detail {
                                        ui.add_space(8.0);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(detail)
                                                    .font(font_regular(11.0))
                                                    .color(palette.text_muted),
                                            )
                                            .wrap(),
                                        );
                                    }
                                    disk_analyzer_tab::render_sidebar_local_inspect_section(
                                        self, ui, ctx, palette,
                                    );
                                } else {
                                    ui.label(
                                        RichText::new(tr(lang, "Описание", "Details"))
                                            .font(font_semibold(13.0))
                                            .color(palette.text_primary),
                                    );
                                    ui.add_space(6.0);
                                    ui.label(
                                        RichText::new(tr(
                                            lang,
                                            "Наведите курсор на любой пункт или кнопку справа — здесь появится подробное описание, путь и оценка риска.",
                                            "Hover over any item or button on the right to see its description, path, and risk level here.",
                                        ))
                                        .font(font_regular(12.0))
                                        .color(palette.text_secondary),
                                    );
                                    ui.add_space(10.0);
                                    ui.horizontal(|ui| {
                                        let (r1, _) = ui.allocate_exact_size(
                                            egui::vec2(12.0, 12.0),
                                            egui::Sense::hover(),
                                        );
                                        icons::paint_risk_dot(
                                            ui.painter(),
                                            r1.center(),
                                            palette.warning,
                                        );
                                        ui.label(
                                            RichText::new(tr(lang, "Осторожно", "Caution"))
                                                .font(font_regular(11.5))
                                                .color(palette.text_muted),
                                        );
                                    });
                                    ui.add_space(3.0);
                                    ui.horizontal(|ui| {
                                        let (r2, _) = ui.allocate_exact_size(
                                            egui::vec2(12.0, 12.0),
                                            egui::Sense::hover(),
                                        );
                                        icons::paint_risk_dot(
                                            ui.painter(),
                                            r2.center(),
                                            palette.danger,
                                        );
                                        ui.label(
                                            RichText::new(tr(lang, "Высокий риск", "High risk"))
                                                .font(font_regular(11.5))
                                                .color(palette.text_muted),
                                        );
                                    });
                                }
                                    });
                                });
                        });
                });
            });
        self.last_sidebar_w = panel_resp.response.rect.width();
    }

    fn render_dependency_modal(&mut self, ctx: &egui::Context, palette: ThemePalette) {
        let Some(prompt) = self.pending_dependency_modal.as_ref() else {
            return;
        };
        let lang = self.config.language;
        let missing_list = prompt.missing.clone();
        let single_target = prompt.single_target;
        let names = missing_list
            .iter()
            .map(|(_, name)| *name)
            .collect::<Vec<_>>()
            .join(", ");

        let mut confirm = false;
        let mut cancel = false;

        let screen = ctx.screen_rect();
        let (modal_w, _) = fit_modal_size(screen, 440.0, 260.0, 280.0, 180.0);

        egui::Window::new(tr(lang, "Требуется зависимость", "Dependency Required"))
            .collapsible(false)
            .resizable(false)
            .max_width(modal_w)
            .constrain_to(screen.shrink(12.0))
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .frame(
                egui::Frame::new()
                    .fill(palette.bg_card)
                    .inner_margin(Margin::same(20))
                    .stroke(Stroke::new(1.0_f32, palette.border))
                    .corner_radius(CornerRadius::same(12)),
            )
            .show(ctx, |ui| {
                ui.set_max_width((modal_w - 40.0).max(240.0));
                let text = match lang {
                    Language::Ru => format!(
                        "Для работы данного твика требуется применить [{names}]. Применить?"
                    ),
                    Language::En => {
                        format!("This tweak requires [{names}] to be applied first. Apply now?")
                    }
                };
                ui.label(
                    RichText::new(text)
                        .font(font_regular(13.5))
                        .color(palette.text_primary),
                );
                ui.add_space(16.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let apply_btn = egui::Button::new(
                        RichText::new(tr(lang, "Применить", "Apply"))
                            .font(font_semibold(13.0))
                            .color(Color32::WHITE),
                    )
                    .fill(palette.accent)
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::same(7));
                    if ui
                        .add_sized([114.0, 32.0], apply_btn)
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        confirm = true;
                    }
                    if ui
                        .add_sized(
                            [96.0, 32.0],
                            egui::Button::new(
                                RichText::new(tr(lang, "Отмена", "Cancel"))
                                    .font(font_regular(13.0)),
                            ),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        cancel = true;
                    }
                });
            });

        if confirm {
            if single_target.is_none() {
                for (req_id, _) in missing_list {
                    self.selected.insert(req_id);
                }
            }
            self.pending_dependency_modal = None;
            self.pending_cleanup_preview = Some(CleanupPreviewPrompt {
                summary: self.build_preview_for_target(single_target),
                single_target,
            });
        } else if cancel {
            self.pending_dependency_modal = None;
        }
    }

    fn render_cleanup_preview_modal(&mut self, ctx: &egui::Context, palette: ThemePalette) {
        let Some(prompt) = self.pending_cleanup_preview.as_ref() else {
            return;
        };
        let lang = self.config.language;
        let summary = prompt.summary.clone();
        let single_target = prompt.single_target;

        let mut confirm = false;
        let mut cancel = false;

        let screen = ctx.screen_rect();
        let (modal_w, win_h) = fit_modal_size(screen, 540.0, 620.0, 300.0, 240.0);
        let max_body_h = (win_h - 165.0).max(120.0);
        let stroke_c = if summary.has_danger {
            palette.danger
        } else {
            palette.border
        };

        let title = if summary.has_danger {
            tr(
                lang,
                "Подтверждение очистки (есть высокий риск)",
                "Confirm Cleanup (High-Risk Items)",
            )
        } else {
            tr(lang, "Сводка перед очисткой", "Cleanup Preview")
        };

        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .max_width(modal_w)
            .constrain_to(screen.shrink(12.0))
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .frame(
                egui::Frame::new()
                    .fill(palette.bg_card)
                    .inner_margin(Margin::same(18))
                    .stroke(Stroke::new(1.2_f32, stroke_c))
                    .corner_radius(CornerRadius::same(12)),
            )
            .show(ctx, |ui| {
                let inner_w = (modal_w - 36.0).max(260.0);
                ui.set_width(inner_w);

                // Top summary stats row
                egui::Frame::new()
                    .fill(palette.bg_canvas)
                    .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 9))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 14.0;
                            ui.label(
                                RichText::new(format!(
                                    "{}: {}",
                                    tr(lang, "Категорий", "Categories"),
                                    summary.total_categories
                                ))
                                .font(font_semibold(12.5))
                                .color(palette.text_primary),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{}: {}",
                                    tr(lang, "Объектов", "Objects"),
                                    summary.total_objects
                                ))
                                .font(font_semibold(12.5))
                                .color(palette.text_primary),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{}: ~{}",
                                    tr(lang, "Объём", "Est. size"),
                                    format_bytes_lang(summary.estimated_bytes, lang)
                                ))
                                .font(font_semibold(12.5))
                                .color(palette.accent_hover),
                            );
                        });
                    });

                ui.add_space(10.0);

                let render_group =
                    |ui: &mut egui::Ui, heading: &str, note: Option<&str>, grp: &CleanupGroupPreview| {
                        if grp.categories == 0 {
                            return;
                        }
                        egui::Frame::new()
                            .fill(palette.bg_elevated)
                            .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(11, 8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(heading)
                                            .font(font_semibold(12.2))
                                            .color(palette.text_primary),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            let badge = if grp.bytes > 0 {
                                                format!(
                                                    "{} • ~{}",
                                                    grp.objects,
                                                    format_bytes_lang(grp.bytes, lang)
                                                )
                                            } else {
                                                format!("{}", grp.objects)
                                            };
                                            ui.label(
                                                RichText::new(badge)
                                                    .font(font_semibold(11.4))
                                                    .color(palette.text_secondary),
                                            );
                                        },
                                    );
                                });
                                if let Some(n) = note {
                                    ui.label(
                                        RichText::new(n)
                                            .font(font_regular(11.0))
                                            .color(palette.text_muted),
                                    );
                                }
                                let shown: Vec<&str> =
                                    grp.names.iter().take(6).map(String::as_str).collect();
                                let mut list_s = shown.join(" · ");
                                if grp.names.len() > 6 {
                                    list_s.push_str(&format!(" … (+{})", grp.names.len() - 6));
                                }
                                ui.label(
                                    RichText::new(list_s)
                                        .font(font_regular(11.2))
                                        .color(palette.text_secondary),
                                );
                            });
                        ui.add_space(7.0);
                    };

                egui::ScrollArea::vertical()
                    .id_salt("cleanup_preview_scroll")
                    .max_height(max_body_h)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        render_group(
                            ui,
                            tr(lang, "Временные данные и кэши", "Temporary Files & Caches"),
                            None,
                            &summary.temp_and_cache,
                        );
                        render_group(
                            ui,
                            tr(lang, "Системное обслуживание", "System Maintenance"),
                            None,
                            &summary.system_maintenance,
                        );
                        render_group(
                            ui,
                            tr(lang, "Действия с реестром", "Registry Actions"),
                            Some(tr(
                                lang,
                                "Удаляет только устаревшие ссылки — это НЕ ускоряет работу Windows.",
                                "Removes outdated links only — this does NOT speed up Windows.",
                            )),
                            &summary.registry,
                        );

                        // Backup & irreversibility block
                        egui::Frame::new()
                            .fill(palette.bg_canvas)
                            .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(11, 8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new(tr(
                                        lang,
                                        "Резервная копия и обратимость",
                                        "Backup & Reversibility",
                                    ))
                                    .font(font_semibold(12.0))
                                    .color(palette.text_primary),
                                );
                                ui.label(
                                    RichText::new(&summary.backup_status_text)
                                        .font(font_regular(11.2))
                                        .color(if summary.has_registry_items {
                                            palette.accent_hover
                                        } else {
                                            palette.text_secondary
                                        }),
                                );
                                if !summary.irreversible_names.is_empty() {
                                    ui.add_space(2.0);
                                    ui.label(
                                        RichText::new(match lang {
                                            Language::Ru => format!(
                                                "Необратимых категорий: {} (файлы удаляются напрямую, минуя Корзину).",
                                                summary.irreversible_names.len()
                                            ),
                                            Language::En => format!(
                                                "Irreversible categories: {} (files are deleted directly, bypassing Recycle Bin).",
                                                summary.irreversible_names.len()
                                            ),
                                        })
                                        .font(font_regular(11.2))
                                        .color(palette.warning),
                                    );
                                }
                            });

                        if !summary.consequences.is_empty() {
                            ui.add_space(7.0);
                            egui::Frame::new()
                                .fill(palette.bg_canvas)
                                .stroke(Stroke::new(
                                    1.0_f32,
                                    if summary.has_danger {
                                        palette.danger
                                    } else {
                                        palette.warning
                                    },
                                ))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::symmetric(11, 8))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.label(
                                        RichText::new(tr(
                                            lang,
                                            "Возможные последствия",
                                            "Possible Consequences",
                                        ))
                                        .font(font_semibold(12.0))
                                        .color(if summary.has_danger {
                                            palette.danger
                                        } else {
                                            palette.warning
                                        }),
                                    );
                                    for (risk, line) in summary.consequences.iter().take(6) {
                                        let col = if *risk == RiskLevel::Danger {
                                            palette.danger
                                        } else {
                                            palette.warning
                                        };
                                        ui.label(
                                            RichText::new(format!("• {line}"))
                                                .font(font_regular(11.0))
                                                .color(col),
                                        );
                                    }
                                    if summary.consequences.len() > 6 {
                                        ui.label(
                                            RichText::new(format!(
                                                "… (+{})",
                                                summary.consequences.len() - 6
                                            ))
                                            .font(font_regular(10.8))
                                            .color(palette.text_muted),
                                        );
                                    }
                                });
                        }
                    });

                ui.add_space(12.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.spacing_mut().item_spacing.y = 6.0;
                    let btn_label = if summary.has_danger {
                        tr(lang, "Подтвердить и применить", "Confirm & Apply")
                    } else {
                        tr(lang, "Применить", "Apply")
                    };
                    let btn_fill = if summary.has_danger {
                        palette.danger
                    } else {
                        palette.accent
                    };
                    let btn_fg = if summary.has_danger {
                        Color32::WHITE
                    } else {
                        palette.accent_fg()
                    };
                    let go_btn = egui::Button::new(
                        RichText::new(btn_label).font(font_semibold(13.0)).color(btn_fg),
                    )
                    .fill(btn_fill)
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::same(7));
                    let btn_w = if summary.has_danger {
                        188.0_f32.min((modal_w - 48.0).max(120.0))
                    } else {
                        124.0
                    };
                    if ui
                        .add_sized([btn_w, 32.0], go_btn)
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        confirm = true;
                    }
                    if ui
                        .add_sized(
                            [96.0, 32.0],
                            egui::Button::new(
                                RichText::new(tr(lang, "Отмена", "Cancel"))
                                    .font(font_regular(13.0)),
                            ),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        cancel = true;
                    }
                });
            });

        if confirm {
            self.pending_cleanup_preview = None;
            self.start_apply_batch(single_target, ctx);
        } else if cancel {
            self.pending_cleanup_preview = None;
        }
    }

    fn render_exit_modal(&mut self, ctx: &egui::Context, palette: ThemePalette) {
        if !self.pending_exit_modal {
            return;
        }
        let lang = self.config.language;
        let mut stay = false;
        let mut exit_now = false;

        let screen = ctx.screen_rect();
        let (modal_w, _) = fit_modal_size(screen, 440.0, 260.0, 280.0, 180.0);

        egui::Window::new(tr(lang, "Идёт применение", "Operation in Progress"))
            .collapsible(false)
            .resizable(false)
            .max_width(modal_w)
            .constrain_to(screen.shrink(12.0))
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .frame(
                egui::Frame::new()
                    .fill(palette.bg_card)
                    .inner_margin(Margin::same(20))
                    .stroke(Stroke::new(1.2_f32, palette.warning))
                    .corner_radius(CornerRadius::same(12)),
            )
            .show(ctx, |ui| {
                ui.set_max_width((modal_w - 40.0).max(240.0));
                ui.label(
                    RichText::new(tr(
                        lang,
                        "Сейчас идёт применение изменений. Если закрыть программу сейчас, текущая операция может прерваться. Вы точно хотите выйти?",
                        "Changes are still being applied. Closing now may interrupt the current operation. Are you sure you want to exit?",
                    ))
                    .font(font_regular(13.0))
                    .color(palette.text_primary),
                );
                ui.add_space(16.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let exit_btn = egui::Button::new(
                        RichText::new(tr(lang, "Выйти", "Exit"))
                            .font(font_semibold(13.0))
                            .color(Color32::WHITE),
                    )
                    .fill(palette.danger)
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::same(7));
                    if ui
                        .add_sized([100.0, 32.0], exit_btn)
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        exit_now = true;
                    }
                    let stay_btn = egui::Button::new(
                        RichText::new(tr(lang, "Остаться", "Stay"))
                            .font(font_semibold(13.0))
                            .color(Color32::WHITE),
                    )
                    .fill(palette.accent)
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::same(7));
                    if ui
                        .add_sized([110.0, 32.0], stay_btn)
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        stay = true;
                    }
                });
            });

        if exit_now {
            self.pending_exit_modal = false;
            self.allow_close = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else if stay {
            self.pending_exit_modal = false;
        }
    }

    fn render_registry_inspector_modal(&mut self, ctx: &egui::Context, palette: ThemePalette) {
        let Some(inspect_id) = self.inspect_registry_id else {
            return;
        };
        let lang = self.config.language;
        let title = self
            .meta_cache
            .get(inspect_id)
            .map(|m| m.localized_name(lang))
            .unwrap_or("Details");

        let is_shortcuts = inspect_id == BROKEN_SHORTCUTS_ID;
        let is_registry = kind_for_tweak_id(inspect_id).is_some();
        let is_loading = self.inspect_loading_id == Some(inspect_id);

        struct InspectRow {
            key: String,
            section: String,
            preview: String,
            location: String,
            bytes: u64,
            note: Option<String>,
            toggleable: bool,
        }

        let rows: Vec<InspectRow> = if is_shortcuts {
            self.broken_shortcuts_cache
                .iter()
                .map(|s| InspectRow {
                    key: s.unique_key(),
                    section: s.folder_label(lang).to_string(),
                    preview: s.display_name(),
                    location: s.location(),
                    bytes: s.bytes,
                    note: None,
                    toggleable: true,
                })
                .collect()
        } else if is_registry {
            self.reg_targets_cache
                .get(inspect_id)
                .map(|list| {
                    list.iter()
                        .map(|t| InspectRow {
                            key: t.unique_key(),
                            section: t.section_label(lang).to_string(),
                            preview: t.preview().to_string(),
                            location: t.location(),
                            bytes: t.est_bytes(),
                            note: None,
                            toggleable: true,
                        })
                        .collect()
                })
                .unwrap_or_default()
        } else {
            self.inspect_items_cache
                .get(inspect_id)
                .map(|list| {
                    list.iter()
                        .map(|item| InspectRow {
                            key: item.key.clone(),
                            section: item.category.clone(),
                            preview: item.title.clone(),
                            location: item.subtitle.clone(),
                            bytes: item.bytes,
                            note: item.note.clone(),
                            toggleable: item.toggleable,
                        })
                        .collect()
                })
                .unwrap_or_default()
        };

        let screen = ctx.screen_rect();
        let (win_w, win_h) = fit_modal_size(screen, 900.0, 580.0, 300.0, 240.0);

        let mut is_open = true;
        let mut close_clicked = false;
        let mut hovered_detail: Option<String> = None;

        egui::Window::new(title)
            .open(&mut is_open)
            .collapsible(false)
            .resizable(false)
            .fixed_size([win_w, win_h])
            .constrain_to(screen.shrink(16.0))
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .frame(
                egui::Frame::new()
                    .fill(palette.bg_card)
                    .inner_margin(Margin::same(16))
                    .stroke(Stroke::new(1.0_f32, palette.border))
                    .corner_radius(CornerRadius::same(12)),
            )
            .show(ctx, |ui| {
                ui.set_width((win_w - 32.0).max(280.0));

                let excluded_set = if is_shortcuts {
                    &mut self.excluded_shortcut_keys
                } else if is_registry {
                    &mut self.excluded_reg_keys
                } else {
                    &mut self.excluded_file_keys
                };

                let toggleable_count = rows.iter().filter(|r| r.toggleable).count();
                let active_count = rows
                    .iter()
                    .filter(|r| !r.toggleable || !excluded_set.contains(&r.key))
                    .count();
                let active_bytes: u64 = rows
                    .iter()
                    .filter(|r| !r.toggleable || !excluded_set.contains(&r.key))
                    .map(|r| r.bytes)
                    .sum();

                let count_text = if is_loading {
                    tr(lang, "Сканирование списка...", "Loading items...").to_string()
                } else if active_bytes > 0 {
                    let size_s = format_bytes_lang(active_bytes, lang);
                    match lang {
                        Language::Ru => {
                            format!("К очистке: {active_count} из {} ({size_s})", rows.len())
                        }
                        Language::En => {
                            format!("To clean: {active_count} of {} ({size_s})", rows.len())
                        }
                    }
                } else {
                    match lang {
                        Language::Ru => format!("Элементов: {active_count} из {}", rows.len()),
                        Language::En => format!("Items: {active_count} of {}", rows.len()),
                    }
                };
                let inner_insp_w = (win_w - 32.0).max(240.0);
                let mut draw_toggle_btns = |ui: &mut egui::Ui| {
                    if ui
                        .add(egui::Button::new(
                            RichText::new(tr(lang, "Выбрать все", "Check all"))
                                .font(font_regular(12.0)),
                        ))
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        for r in &rows {
                            if r.toggleable {
                                excluded_set.remove(&r.key);
                            }
                        }
                    }
                    if ui
                        .add(egui::Button::new(
                            RichText::new(tr(lang, "Снять все", "Uncheck all"))
                                .font(font_regular(12.0)),
                        ))
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        for r in &rows {
                            if r.toggleable {
                                excluded_set.insert(r.key.clone());
                            }
                        }
                    }
                };
                if inner_insp_w < 560.0 {
                    ui.label(
                        RichText::new(count_text)
                            .font(font_semibold(12.5))
                            .color(palette.text_secondary),
                    );
                    if toggleable_count > 0 && !is_loading {
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            draw_toggle_btns(ui);
                        });
                    }
                } else {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(count_text)
                                .font(font_semibold(12.5))
                                .color(palette.text_secondary),
                        );
                        if toggleable_count > 0 && !is_loading {
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                draw_toggle_btns(ui);
                            });
                        }
                    });
                }

                ui.add_space(8.0);
                ui.add_sized(
                    [ui.available_width(), 30.0],
                    egui::TextEdit::singleline(&mut self.inspect_search_query)
                        .font(font_regular(12.5))
                        .hint_text(tr(
                            lang,
                            "Фильтр по разделу, элементу или пути...",
                            "Filter by section, element, or path...",
                        ))
                        .margin(Margin::symmetric(10, 6)),
                );
                ui.add_space(10.0);

                let q = self.inspect_search_query.trim().to_lowercase();
                let mut filtered_indices: Vec<usize> = rows
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| {
                        q.is_empty()
                            || r.section.to_lowercase().contains(&q)
                            || r.preview.to_lowercase().contains(&q)
                            || r.location.to_lowercase().contains(&q)
                    })
                    .map(|(i, _)| i)
                    .collect();

                let sort_col = self.inspect_sort_col;
                let sort_asc = self.inspect_sort_asc;
                filtered_indices.sort_by(|&a, &b| {
                    let ra = &rows[a];
                    let rb = &rows[b];
                    let ord = match sort_col {
                        InspectSortCol::Section => ra
                            .section
                            .to_lowercase()
                            .cmp(&rb.section.to_lowercase())
                            .then_with(|| ra.preview.to_lowercase().cmp(&rb.preview.to_lowercase())),
                        InspectSortCol::Element => ra
                            .preview
                            .to_lowercase()
                            .cmp(&rb.preview.to_lowercase())
                            .then_with(|| ra.location.to_lowercase().cmp(&rb.location.to_lowercase())),
                        InspectSortCol::Location => ra
                            .location
                            .to_lowercase()
                            .cmp(&rb.location.to_lowercase()),
                        InspectSortCol::Size => ra
                            .bytes
                            .cmp(&rb.bytes)
                            .then_with(|| ra.preview.to_lowercase().cmp(&rb.preview.to_lowercase())),
                    };
                    if sort_asc {
                        ord
                    } else {
                        ord.reverse()
                    }
                });

                // Reserve space for bottom footer + Done button
                let table_frame_h = (ui.available_height() - 68.0).max(120.0);
                let header_h = 26.0;

                egui::Frame::new()
                    .fill(palette.bg_canvas)
                    .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(0))
                    .show(ui, |ui| {
                        let table_w = ui.available_width();
                        ui.set_width(table_w);
                        let body_h = (table_frame_h - header_h - 2.0).max(80.0);

                        if is_loading {
                            ui.allocate_ui_with_layout(
                                egui::vec2(table_w, table_frame_h),
                                egui::Layout::centered_and_justified(egui::Direction::TopDown),
                                |ui| {
                                    ui.label(
                                        RichText::new(tr(
                                            lang,
                                            "Собираем список файлов...",
                                            "Collecting file list...",
                                        ))
                                        .font(font_regular(13.0))
                                        .color(palette.text_muted),
                                    );
                                },
                            );
                            return;
                        }

                        // Responsive column layout matching Reg Organizer style
                        let show_location = table_w >= 540.0;
                        let cb_col_w = 32.0;
                        let size_col_w = 88.0;
                        let rem_w = (table_w - cb_col_w - size_col_w - 14.0).max(160.0);
                        let (sec_w, elem_w, loc_w) = if show_location {
                            let s = (rem_w * 0.25).clamp(115.0, 190.0);
                            let l = (rem_w * 0.34).clamp(150.0, 290.0);
                            let e = (rem_w - s - l).max(100.0);
                            (s, e, l)
                        } else {
                            let s = (rem_w * 0.34).clamp(90.0, 145.0);
                            let e = (rem_w - s).max(100.0);
                            (s, e, 0.0)
                        };

                        let x_sec = cb_col_w;
                        let x_elem = x_sec + sec_w;
                        let x_loc = x_elem + elem_w;
                        let x_size = if show_location { x_loc + loc_w } else { x_elem + elem_w };

                        // Sticky clickable column headers
                        let (hdr_rect, _) = ui.allocate_exact_size(
                            egui::vec2(table_w, header_h),
                            egui::Sense::hover(),
                        );
                        ui.painter().rect_filled(
                            hdr_rect,
                            CornerRadius {
                                nw: 8,
                                ne: 8,
                                sw: 0,
                                se: 0,
                            },
                            palette.bg_elevated,
                        );
                        ui.painter().line_segment(
                            [
                                egui::pos2(hdr_rect.left(), hdr_rect.bottom()),
                                egui::pos2(hdr_rect.right(), hdr_rect.bottom()),
                            ],
                            Stroke::new(1.0_f32, palette.border_subtle),
                        );

                        let cols: Vec<(InspectSortCol, f32, f32, &str, egui::Align2)> = if show_location {
                            vec![
                                (
                                    InspectSortCol::Section,
                                    x_sec,
                                    sec_w,
                                    tr(lang, "Раздел", "Section"),
                                    egui::Align2::LEFT_CENTER,
                                ),
                                (
                                    InspectSortCol::Element,
                                    x_elem,
                                    elem_w,
                                    tr(lang, "Найденный элемент", "Found element"),
                                    egui::Align2::LEFT_CENTER,
                                ),
                                (
                                    InspectSortCol::Location,
                                    x_loc,
                                    loc_w,
                                    tr(lang, "Расположение", "Location"),
                                    egui::Align2::LEFT_CENTER,
                                ),
                                (
                                    InspectSortCol::Size,
                                    x_size,
                                    size_col_w,
                                    tr(lang, "Размер", "Size"),
                                    egui::Align2::RIGHT_CENTER,
                                ),
                            ]
                        } else {
                            vec![
                                (
                                    InspectSortCol::Section,
                                    x_sec,
                                    sec_w,
                                    tr(lang, "Раздел", "Section"),
                                    egui::Align2::LEFT_CENTER,
                                ),
                                (
                                    InspectSortCol::Element,
                                    x_elem,
                                    elem_w,
                                    tr(lang, "Найденный элемент", "Found element"),
                                    egui::Align2::LEFT_CENTER,
                                ),
                                (
                                    InspectSortCol::Size,
                                    x_size,
                                    size_col_w,
                                    tr(lang, "Размер", "Size"),
                                    egui::Align2::RIGHT_CENTER,
                                ),
                            ]
                        };

                        for (col_id, col_x, col_w, label, align) in cols {
                            let c_rect = Rect::from_min_size(
                                egui::pos2(hdr_rect.left() + col_x, hdr_rect.top()),
                                egui::vec2(col_w, header_h),
                            );
                            let c_resp = ui
                                .interact(
                                    c_rect,
                                    ui.make_persistent_id(("insp_hdr", inspect_id, col_id as u8)),
                                    egui::Sense::click(),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand);
                            if c_resp.hovered() {
                                ui.painter()
                                    .rect_filled(c_rect, CornerRadius::ZERO, palette.bg_row_hover);
                            }
                            let is_sorted = self.inspect_sort_col == col_id;
                            let arrow = if is_sorted {
                                if self.inspect_sort_asc {
                                    " ▲"
                                } else {
                                    " ▼"
                                }
                            } else {
                                ""
                            };
                            let text_col = if is_sorted {
                                palette.accent_hover
                            } else {
                                palette.text_secondary
                            };
                            let full_label = format!("{label}{arrow}");
                            let g = layout_single_line_ellipsis(
                                ui.painter(),
                                &full_label,
                                font_semibold(11.5),
                                text_col,
                                (col_w - 10.0).max(24.0),
                            );
                            let pos = match align {
                                egui::Align2::RIGHT_CENTER => egui::pos2(
                                    c_rect.right() - 8.0 - g.size().x,
                                    c_rect.center().y - g.size().y * 0.5,
                                ),
                                _ => egui::pos2(
                                    c_rect.left() + 6.0,
                                    c_rect.center().y - g.size().y * 0.5,
                                ),
                            };
                            ui.painter().galley(pos, g, text_col);
                            if c_resp.clicked() {
                                if self.inspect_sort_col == col_id {
                                    self.inspect_sort_asc = !self.inspect_sort_asc;
                                } else {
                                    self.inspect_sort_col = col_id;
                                    self.inspect_sort_asc = col_id != InspectSortCol::Size;
                                }
                            }
                        }

                        if filtered_indices.is_empty() {
                            ui.allocate_ui_with_layout(
                                egui::vec2(table_w, body_h),
                                egui::Layout::centered_and_justified(egui::Direction::TopDown),
                                |ui| {
                                    let empty_txt = if rows.is_empty() {
                                        tr(
                                            lang,
                                            "Чисто — элементов для удаления не найдено.",
                                            "Clean — no items found for cleanup.",
                                        )
                                    } else {
                                        tr(lang, "Ничего не найдено по фильтру.", "No matching items.")
                                    };
                                    ui.label(
                                        RichText::new(empty_txt)
                                            .font(font_regular(12.5))
                                            .color(palette.text_muted),
                                    );
                                },
                            );
                            return;
                        }

                        let row_h = 28.0;
                        let alt_fill = if palette.is_dark {
                            Color32::from_rgba_unmultiplied(255, 255, 255, 7)
                        } else {
                            Color32::from_rgba_unmultiplied(0, 0, 0, 8)
                        };
                        egui::ScrollArea::vertical()
                            .id_salt(("inspect_scroll", inspect_id))
                            .max_height(body_h)
                            .auto_shrink([false, false])
                            .show_rows(ui, row_h, filtered_indices.len(), |ui, row_range| {
                                ui.spacing_mut().item_spacing.y = 0.0;
                                for vis_idx in row_range {
                                    let idx = filtered_indices[vis_idx];
                                    let row = &rows[idx];
                                    let checked =
                                        !row.toggleable || !excluded_set.contains(&row.key);
                                    let rw = ui.available_width();
                                    let sense = if row.toggleable {
                                        egui::Sense::click()
                                    } else {
                                        egui::Sense::hover()
                                    };
                                    let (rect, resp) =
                                        ui.allocate_exact_size(egui::vec2(rw, row_h), sense);
                                    let resp = if row.toggleable {
                                        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
                                    } else {
                                        resp
                                    };
                                    let hov_t = ctx.animate_bool_with_time(
                                        ui.make_persistent_id(("insp_row", inspect_id, idx)),
                                        resp.hovered(),
                                        0.08,
                                    );
                                    let base_bg = if vis_idx % 2 == 1 {
                                        alt_fill
                                    } else {
                                        Color32::TRANSPARENT
                                    };
                                    let bg = lerp_color(base_bg, palette.bg_row_hover, hov_t);
                                    if bg.a() > 0 {
                                        ui.painter()
                                            .rect_filled(rect, CornerRadius::ZERO, bg);
                                    }

                                    if resp.hovered() {
                                        hovered_detail = Some(format!(
                                            "{} • {} — {}",
                                            row.section, row.preview, row.location
                                        ));
                                    }

                                    // Checkbox / service dot
                                    let cb_center = egui::pos2(rect.left() + 16.0, rect.center().y);
                                    if row.toggleable {
                                        icons::paint_checkbox(
                                            ui.painter(),
                                            cb_center,
                                            checked,
                                            true,
                                            hov_t,
                                            palette,
                                        );
                                    } else {
                                        icons::paint_risk_dot(
                                            ui.painter(),
                                            cb_center,
                                            palette.accent_hover,
                                        );
                                    }

                                    let primary_col = if checked {
                                        palette.text_primary
                                    } else {
                                        palette.text_muted
                                    };
                                    let muted_col = if checked {
                                        palette.text_secondary
                                    } else {
                                        palette.text_muted
                                    };

                                    // Section column
                                    let s_g = layout_single_line_ellipsis(
                                        ui.painter(),
                                        &row.section,
                                        font_regular(11.5),
                                        muted_col,
                                        (sec_w - 10.0).max(30.0),
                                    );
                                    ui.painter().galley(
                                        egui::pos2(
                                            rect.left() + x_sec + 6.0,
                                            rect.center().y - s_g.size().y * 0.5,
                                        ),
                                        s_g,
                                        muted_col,
                                    );

                                    // Element column
                                    let e_g = layout_single_line_ellipsis(
                                        ui.painter(),
                                        &row.preview,
                                        font_semibold(11.5),
                                        primary_col,
                                        (elem_w - 10.0).max(40.0),
                                    );
                                    ui.painter().galley(
                                        egui::pos2(
                                            rect.left() + x_elem + 6.0,
                                            rect.center().y - e_g.size().y * 0.5,
                                        ),
                                        e_g,
                                        primary_col,
                                    );

                                    // Location column (hidden on narrow windows)
                                    if show_location {
                                        let l_g = layout_single_line_ellipsis(
                                            ui.painter(),
                                            &row.location,
                                            font_regular(11.0),
                                            palette.text_muted,
                                            (loc_w - 10.0).max(40.0),
                                        );
                                        ui.painter().galley(
                                            egui::pos2(
                                                rect.left() + x_loc + 6.0,
                                                rect.center().y - l_g.size().y * 0.5,
                                            ),
                                            l_g,
                                            palette.text_muted,
                                        );
                                    }

                                    // Size / note column
                                    let right_text = match (&row.note, row.bytes) {
                                        (Some(_), b) if b > 0 => format_bytes_lang(b, lang),
                                        (Some(note), _) => note.clone(),
                                        (None, b) if b > 0 => format_bytes_lang(b, lang),
                                        (None, _) => "—".to_string(),
                                    };
                                    let sz_col = if row.note.is_some() && row.bytes == 0 {
                                        palette.warning
                                    } else {
                                        palette.text_muted
                                    };
                                    let sz_g = layout_single_line_ellipsis(
                                        ui.painter(),
                                        &right_text,
                                        font_regular(11.0),
                                        sz_col,
                                        (size_col_w - 12.0).max(30.0),
                                    );
                                    ui.painter().galley(
                                        egui::pos2(
                                            rect.right() - 10.0 - sz_g.size().x,
                                            rect.center().y - sz_g.size().y * 0.5,
                                        ),
                                        sz_g,
                                        sz_col,
                                    );

                                    if row.toggleable && resp.clicked() {
                                        if checked {
                                            excluded_set.insert(row.key.clone());
                                        } else {
                                            excluded_set.remove(&row.key);
                                        }
                                    }
                                }
                            });
                    });

                // Full-path preview strip + Done button row
                ui.add_space(10.0);
                let footer_w = ui.available_width();
                let (foot_rect, _) =
                    ui.allocate_exact_size(egui::vec2(footer_w, 30.0), egui::Sense::hover());
                let done_btn_rect = Rect::from_min_size(
                    egui::pos2(foot_rect.right() - 100.0, foot_rect.top()),
                    egui::vec2(100.0, 30.0),
                );
                let hint_text = hovered_detail.as_deref().unwrap_or(tr(
                    lang,
                    "Наведите на строку, чтобы увидеть полный путь • клик по заголовку сортирует таблицу",
                    "Hover a row to view the full path • click any column header to sort",
                ));
                let hint_max_w = (done_btn_rect.left() - foot_rect.left() - 12.0).max(60.0);
                let hint_col = if hovered_detail.is_some() {
                    palette.text_secondary
                } else {
                    palette.text_muted
                };
                let hint_g = layout_single_line_ellipsis(
                    ui.painter(),
                    hint_text,
                    font_regular(11.0),
                    hint_col,
                    hint_max_w,
                );
                ui.painter().galley(
                    egui::pos2(
                        foot_rect.left(),
                        foot_rect.center().y - hint_g.size().y * 0.5,
                    ),
                    hint_g,
                    hint_col,
                );

                let done_resp = ui
                    .interact(
                        done_btn_rect,
                        ui.make_persistent_id("inspect_done_btn"),
                        egui::Sense::click(),
                    )
                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                let done_hov_t = ctx.animate_bool_with_time(
                    ui.make_persistent_id("inspect_done_hov"),
                    done_resp.hovered(),
                    0.10,
                );
                let done_fill = lerp_color(palette.accent, palette.accent_hover, done_hov_t * 0.5);
                ui.painter()
                    .rect_filled(done_btn_rect, CornerRadius::same(7), done_fill);
                ui.painter().text(
                    done_btn_rect.center(),
                    egui::Align2::CENTER_CENTER,
                    tr(lang, "Готово", "Done"),
                    font_semibold(13.0),
                    Color32::WHITE,
                );
                if done_resp.clicked() {
                    close_clicked = true;
                }
            });

        if !is_open || close_clicked {
            self.inspect_registry_id = None;
            self.inspect_loading_id = None;
            self.inspect_search_query.clear();
        }
    }
    fn render_status_toast(&mut self, ctx: &egui::Context, palette: ThemePalette) {
        let Some(toast) = self.status_toast.clone() else {
            return;
        };
        let elapsed = toast.shown_at.elapsed().as_secs_f32();
        if elapsed >= 5.0 {
            self.status_toast = None;
            return;
        }
        let fade = if elapsed > 4.6 {
            ((5.0 - elapsed) / 0.4).clamp(0.0, 1.0)
        } else {
            1.0
        };
        ctx.request_repaint_after(std::time::Duration::from_millis(50));

        let lang = self.config.language;
        let accent = if toast.ok {
            palette.success
        } else {
            palette.danger
        };
        let fill = lerp_color(
            palette.bg_card,
            accent,
            if palette.is_dark { 0.14 } else { 0.10 },
        )
        .linear_multiply(fade);
        let border = Color32::from_rgba_unmultiplied(
            accent.r(),
            accent.g(),
            accent.b(),
            (fade * 145.0) as u8,
        );
        let toast_w = (self.last_sidebar_w - 32.0).max(180.0);
        let anchor_y = (self.toast_anchor_top - 10.0).max(120.0);
        let mut dismiss = false;

        egui::Area::new(egui::Id::new("sidebar_status_toast"))
            .order(egui::Order::Foreground)
            .pivot(egui::Align2::LEFT_BOTTOM)
            .fixed_pos(egui::pos2(16.0, anchor_y))
            .show(ctx, |ui| {
                egui::Frame::new()
                    .fill(fill)
                    .stroke(Stroke::new(1.0_f32, border))
                    .corner_radius(CornerRadius::same(9))
                    .inner_margin(Margin::symmetric(12, 9))
                    .shadow(egui::Shadow {
                        offset: [0, 4],
                        blur: 14,
                        spread: 0,
                        color: Color32::from_rgba_unmultiplied(0, 0, 0, (fade * 110.0) as u8),
                    })
                    .show(ui, |ui| {
                        ui.set_width(toast_w - 24.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(if toast.ok {
                                    tr(lang, "✓ Готово", "✓ Done")
                                } else {
                                    tr(lang, "× Ошибка", "× Error")
                                })
                                .font(font_semibold(11.8))
                                .color(accent.linear_multiply(fade)),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new("×")
                                                    .font(font_semibold(13.0))
                                                    .color(palette.text_muted.linear_multiply(fade)),
                                            )
                                            .frame(false),
                                        )
                                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                                        .clicked()
                                    {
                                        dismiss = true;
                                    }
                                },
                            );
                        });
                        ui.add_space(3.0);
                        ui.label(
                            RichText::new(&toast.message)
                                .font(font_regular(11.5))
                                .color(palette.text_primary.linear_multiply(fade)),
                        );
                    });
            });

        if dismiss {
            self.status_toast = None;
        }
    }

    fn render_uninstall_confirm_modal(&mut self, ctx: &egui::Context, palette: ThemePalette) {
        let Some(targets) = self.pending_uninstall_confirm.clone() else {
            return;
        };
        let lang = self.config.language;
        let mut confirm = false;
        let mut cancel = false;

        let screen = ctx.screen_rect();
        let (modal_w, max_h) = fit_modal_size(screen, 440.0, 380.0, 280.0, 200.0);
        let list_max_h = (max_h - 170.0).max(72.0);
        let inner_w = (modal_w - 36.0).max(220.0);

        egui::Window::new(tr(lang, "Подтверждение удаления", "Confirm uninstall"))
            .id(egui::Id::new("confirm_uninstall_modal"))
            .collapsible(false)
            .resizable(false)
            .max_width(modal_w)
            .constrain_to(screen.shrink(12.0))
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .frame(
                egui::Frame::new()
                    .fill(palette.bg_card)
                    .stroke(Stroke::new(1.0_f32, palette.border))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(18)),
            )
            .show(ctx, |ui| {
                ui.set_max_width(inner_w);
                let mode_desc = if self.uninstall_force_mode {
                    tr(
                        lang,
                        "Режим: Принудительный (без штатного деинсталлятора, откроется окно выбора следов).",
                        "Mode: Force (skips native uninstaller and opens trace cleanup plan).",
                    )
                } else if self.uninstall_fast_silent && self.uninstall_skip_traces {
                    tr(
                        lang,
                        "Режим: Автоудаление без подтверждений; оставшиеся следы перенесутся в раздел «Следы».",
                        "Mode: Hands-free removal; remaining traces move to 'Traces'.",
                    )
                } else if self.uninstall_fast_silent {
                    tr(
                        lang,
                        "Режим: Автоудаление без подтверждений с автоочисткой всех следов.",
                        "Mode: Hands-free removal with automatic trace cleanup.",
                    )
                } else if self.uninstall_skip_traces {
                    tr(
                        lang,
                        "Режим: Стандартный деинсталлятор; оставшиеся следы перенесутся в раздел «Следы».",
                        "Mode: Standard uninstaller; remaining traces move to 'Traces'.",
                    )
                } else {
                    tr(
                        lang,
                        "Режим: Стандартный деинсталлятор (через Job Object) + поиск следов.",
                        "Mode: Standard uninstaller (via Job Object) + trace scan.",
                    )
                };
                ui.label(
                    RichText::new(match lang {
                        Language::Ru => format!("Удалить выбранные программы ({})?", targets.len()),
                        Language::En => format!("Uninstall selected applications ({})?", targets.len()),
                    })
                    .font(font_semibold(13.5))
                    .color(palette.text_primary),
                );
                ui.add_space(6.0);
                egui::ScrollArea::vertical()
                    .id_salt("uninstall_confirm_list")
                    .max_height(list_max_h)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for app in targets.iter().take(24) {
                            let line = format!("• {}", app.name);
                            let g = layout_single_line_ellipsis(
                                ui.painter(),
                                &line,
                                font_regular(12.2),
                                palette.text_secondary,
                                inner_w - 8.0,
                            );
                            let (r, resp) = ui.allocate_exact_size(
                                egui::vec2(g.size().x, g.size().y.max(16.0)),
                                egui::Sense::hover(),
                            );
                            ui.painter().galley(r.min, g, palette.text_secondary);
                            resp.on_hover_text(&app.name);
                        }
                        if targets.len() > 24 {
                            ui.label(
                                RichText::new(format!("… +{}", targets.len() - 24))
                                    .font(font_regular(11.5))
                                    .color(palette.text_muted),
                            );
                        }
                    });
                ui.add_space(8.0);
                ui.label(
                    RichText::new(mode_desc)
                        .font(font_regular(11.5))
                        .color(palette.text_muted),
                );
                if targets.len() > 1 {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(tr(
                            lang,
                            "Программы удаляются строго по очереди (включая пункты с меткой «Следы»).",
                            "Apps are processed strictly sequentially (including entries marked 'Traces').",
                        ))
                        .font(font_regular(11.2))
                        .color(palette.text_secondary),
                    );
                }
                ui.add_space(14.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(tr(lang, "Удалить", "Uninstall"))
                                    .font(font_semibold(12.5))
                                    .color(Color32::WHITE),
                            )
                            .fill(palette.danger)
                            .corner_radius(CornerRadius::same(7))
                            .min_size(egui::vec2(104.0, 30.0)),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        confirm = true;
                    }
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(tr(lang, "Отмена", "Cancel"))
                                    .font(font_semibold(12.5))
                                    .color(palette.text_secondary),
                            )
                            .fill(palette.bg_elevated)
                            .corner_radius(CornerRadius::same(7))
                            .min_size(egui::vec2(96.0, 30.0)),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        cancel = true;
                    }
                });
            });

        if cancel {
            self.pending_uninstall_confirm = None;
        } else if confirm {
            self.pending_uninstall_confirm = None;
            self.start_uninstall_apps(targets, ctx);
        }
    }

    fn render_post_uninstall_traces_modal(
        &mut self,
        ctx: &egui::Context,
        palette: ThemePalette,
    ) {
        let Some(prompt) = self.pending_post_uninstall_traces.take() else {
            return;
        };
        let lang = self.config.language;
        let screen = ctx.screen_rect();
        let (modal_w, _) = fit_modal_size(screen, 468.0, 320.0, 280.0, 200.0);

        let mut action_delete = false;
        let mut action_inspect = false;
        let mut action_defer = false;

        let win_title = match (prompt.queue_step, lang) {
            (Some((cur, tot)), Language::Ru) => format!("Удалить следы? ({cur} из {tot})"),
            (Some((cur, tot)), Language::En) => format!("Remove leftover traces? ({cur} of {tot})"),
            (None, Language::Ru) => "Удалить следы?".to_string(),
            (None, Language::En) => "Remove leftover traces?".to_string(),
        };
        egui::Window::new(win_title)
            .id(egui::Id::new("post_uninstall_traces_prompt"))
            .collapsible(false)
            .resizable(false)
            .max_width(modal_w)
            .constrain_to(screen.shrink(12.0))
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .frame(
                egui::Frame::new()
                    .fill(palette.bg_card)
                    .stroke(Stroke::new(1.2_f32, palette.warning))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(20)),
            )
            .show(ctx, |ui| {
                ui.set_max_width((modal_w - 40.0).max(260.0));
                let title_line = match lang {
                    Language::Ru => format!(
                        "После «{}» найдены оставшиеся следы:",
                        prompt.app.name
                    ),
                    Language::En => format!(
                        "Leftover traces found for '{}':",
                        prompt.app.name
                    ),
                };
                ui.label(
                    RichText::new(title_line)
                        .font(font_semibold(13.5))
                        .color(palette.text_primary),
                );
                ui.add_space(10.0);

                egui::Frame::new()
                    .fill(palette.bg_canvas)
                    .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 9))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let sz = format_bytes_lang(prompt.report.total_bytes, lang);
                        let stats_line = match lang {
                            Language::Ru => format!(
                                "Реестр: {}   •   Диски: {} ({sz})",
                                prompt.report.registry_count, prompt.report.disk_count
                            ),
                            Language::En => format!(
                                "Registry: {}   •   Disk: {} ({sz})",
                                prompt.report.registry_count, prompt.report.disk_count
                            ),
                        };
                        ui.label(
                            RichText::new(stats_line)
                                .font(font_semibold(12.2))
                                .color(palette.warning),
                        );
                    });

                ui.add_space(10.0);
                ui.label(
                    RichText::new(tr(
                        lang,
                        "Все следы отмечены автоматически. Файлы попадут в Корзину, для реестра сделан бэкап.",
                        "All traces are selected automatically. Files go to the Recycle Bin and registry entries are backed up.",
                    ))
                    .font(font_regular(11.8))
                    .color(palette.text_secondary),
                );
                ui.add_space(16.0);

                ui.horizontal(|ui| {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(tr(lang, "Посмотреть список", "Inspect list"))
                                    .font(font_regular(12.0))
                                    .color(palette.accent_hover),
                            )
                            .frame(false),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        action_inspect = true;
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(tr(lang, "Удалить следы", "Remove traces"))
                                        .font(font_semibold(12.5))
                                        .color(Color32::WHITE),
                                )
                                .fill(palette.danger)
                                .corner_radius(CornerRadius::same(7))
                                .min_size(egui::vec2(126.0, 32.0)),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                        {
                            action_delete = true;
                        }
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(tr(lang, "Нет", "No"))
                                        .font(font_semibold(12.5))
                                        .color(palette.text_secondary),
                                )
                                .fill(palette.bg_elevated)
                                .corner_radius(CornerRadius::same(7))
                                .min_size(egui::vec2(72.0, 32.0)),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                        {
                            action_defer = true;
                        }
                    });
                });
            });

        if action_delete {
            let all_ids: HashSet<String> =
                prompt.report.items.iter().map(|it| it.id.clone()).collect();
            self.cleanup_target_app_id = Some(prompt.app.id.clone());
            self.uninstall_queue_removed_any = true;
            self.start_trace_cleanup(prompt.report.items, all_ids, ctx);
        } else if action_inspect {
            let mut modal = TracesModalState::new_loading(
                prompt.app.id.clone(),
                prompt.app.name.clone(),
                true,
            );
            modal.defer_on_skip_app = Some(prompt.app);
            modal.advance_queue_on_close = self.uninstall_queue_total > 0;
            modal.attach_report_all_checked(prompt.report);
            self.traces_modal = Some(modal);
        } else if action_defer {
            let _ = save_deferred_leftover(&prompt.app, &prompt.report);
            self.uninstall_queue_removed_any = true;
            self.push_toast(
                true,
                tr(
                    lang,
                    "Программа оставлена в списке со значком следов — хвосты можно подчистить позже.",
                    "App kept in the list with a traces badge — you can clean leftovers later.",
                )
                .to_string(),
            );
            if self.uninstall_queue_total > 0 {
                self.uninstall_queue_done += 1;
                self.process_next_in_uninstall_queue(ctx);
            } else {
                self.start_load_apps(ctx);
            }
        } else {
            self.pending_post_uninstall_traces = Some(prompt);
        }
    }
}

impl eframe::App for TrixApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.startup_confirmed {
            self.startup_confirmed = true;
            crate::updater::confirm_update_healthy();
        }
        if ctx.input(|i| i.viewport().close_requested()) && self.is_applying && !self.allow_close {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.pending_exit_modal = true;
        }

        self.drain_events(ctx);

        self.disk.scan_perf_profile = self.config.disk_settings.scan_perf_profile;
        if let Some((ok, msg)) = self.disk.poll(
            self.config.language,
            self.config.disk_settings.map_color_scheme,
            self.config.disk_settings.auto_scan_on_select,
            self.config.reduced_motion,
            ctx,
        ) {
            self.push_toast(ok, msg);
        }

        // Drag-and-drop folder / $MFT / CSV support -> auto-switch to Disk Analyzer & scan
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if !dropped.is_empty() {
            let paths: Vec<std::path::PathBuf> =
                dropped.into_iter().filter_map(|f| f.path).collect();
            if !paths.is_empty() {
                let target = if paths.len() == 1 {
                    let p = &paths[0];
                    let ext = p
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let fname = p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if p.is_dir() {
                        Some(ScanTarget::Folder(p.clone()))
                    } else if ext == "csv" {
                        Some(ScanTarget::CsvFile(p.clone()))
                    } else if ext == "mft" || fname == "$mft" || fname.contains("mft") {
                        Some(ScanTarget::MftFile(p.clone()))
                    } else {
                        p.parent().map(|par| ScanTarget::Folder(par.to_path_buf()))
                    }
                } else {
                    let dirs: Vec<std::path::PathBuf> =
                        paths.into_iter().filter(|p| p.is_dir()).collect();
                    if dirs.is_empty() {
                        None
                    } else if dirs.len() == 1 {
                        Some(ScanTarget::Folder(dirs[0].clone()))
                    } else {
                        Some(ScanTarget::MultiFolders(dirs))
                    }
                };
                if let Some(t) = target {
                    self.active_category = TweakCategory::DiskAnalyzer;
                    self.disk.refresh_volumes(self.config.language);
                    self.disk.scan_perf_profile = self.config.disk_settings.scan_perf_profile;
                    self.disk.start_scan(
                        t,
                        self.config.language,
                        self.config.disk_settings.map_color_scheme,
                        ctx,
                    );
                }
            }
        }

        if (ctx.zoom_factor() - self.config.ui_scale).abs() > 0.001 {
            ctx.set_zoom_factor(self.config.ui_scale);
        }
        let cur_ppp = ctx.pixels_per_point();
        if self.last_pixels_per_point > 0.0 && (cur_ppp - self.last_pixels_per_point).abs() > 0.01 {
            self.disk.last_render_key = None;
            self.disk.target_menu_open = false;
            self.disk.disk_settings_menu_open = false;
            self.disk.loupe_menu_open = false;
            self.disk.context_menu = None;
            ctx.request_repaint();
        }
        self.last_pixels_per_point = cur_ppp;

        let palette = self.config.theme.palette_with_accent(self.config.accent);
        let visual_key = (self.config.theme, self.config.accent);
        if self.applied_visual_key != Some(visual_key) {
            palette.apply_to_ctx(ctx);
            self.applied_visual_key = Some(visual_key);
        }

        self.render_sidebar(ctx, palette);

        let mut next_hovered: Option<HoverInfo> = None;
        let screen = ctx.screen_rect();
        let metrics = compute_responsive_metrics(screen.width(), screen.height());

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(palette.bg_canvas)
                    .inner_margin(Margin::symmetric(metrics.content_pad_x, metrics.content_pad_y)),
            )
            .show(ctx, |ui| match self.active_category {
                TweakCategory::Cleanup => {
                    cleanup_tab::render(self, ui, palette, &mut next_hovered);
                }
                TweakCategory::Uninstaller => {
                    uninstaller_tab::render(self, ui, palette, &mut next_hovered);
                }
                TweakCategory::DiskAnalyzer => {
                    disk_analyzer_tab::render(self, ui, palette, &mut next_hovered);
                }
            });

        // Custom right-edge drag handle for the sidebar (immune to egui SidePanel auto-grow feedback loops!)
        let any_modal_or_popup = self.show_settings
            || self.show_cleanup_dbs_modal
            || self.pending_cleanup_preview.is_some()
            || self.pending_dependency_modal.is_some()
            || self.pending_uninstall_confirm.is_some()
            || self.pending_post_uninstall_traces.is_some()
            || self.pending_exit_modal
            || self.inspect_registry_id.is_some()
            || self.traces_modal.is_some()
            || self.disk.multi_select_modal_open
            || self.disk.snapshots_modal_open
            || self.disk.duplicates_modal_open
            || self.disk.pending_delete.is_some()
            || self.disk.smart_modal.is_some()
            || self.disk.kb_import_modal_open
            || self.disk.target_menu_open
            || self.disk.disk_settings_menu_open
            || self.disk.loupe_menu_open
            || self.disk.context_menu.is_some();
        if !any_modal_or_popup {
            let min_sidebar_w = 185.0_f32.min(metrics.sidebar_w);
            let max_sidebar_w = (screen.width() * 0.42)
                .max(240.0)
                .min((screen.width() - 320.0).max(min_sidebar_w));
            let split_x = self.last_sidebar_w;
            let split_h = screen.height().max(1.0);
            let area_resp = egui::Area::new(egui::Id::new("sidebar_custom_splitter"))
                .order(egui::Order::Middle)
                .fixed_pos(egui::pos2(split_x - 3.5, screen.top()))
                .show(ctx, |ui| {
                    let (r, resp) = ui.allocate_exact_size(
                        egui::vec2(7.0, split_h),
                        egui::Sense::click_and_drag(),
                    );
                    let resp = resp.on_hover_cursor(egui::CursorIcon::ResizeHorizontal);
                    if resp.hovered() || resp.dragged() {
                        ui.painter().line_segment(
                            [
                                egui::pos2(r.center().x, r.top()),
                                egui::pos2(r.center().x, r.bottom()),
                            ],
                            Stroke::new(2.0_f32, palette.accent),
                        );
                    }
                    if resp.dragged() {
                        let base_w = self.user_sidebar_width.unwrap_or(metrics.sidebar_w);
                        let next_w = (base_w + resp.drag_delta().x)
                            .clamp(min_sidebar_w, max_sidebar_w);
                        self.user_sidebar_width = Some(next_w);
                        ctx.request_repaint();
                    } else if resp.double_clicked() {
                        self.user_sidebar_width = None;
                        ctx.request_repaint();
                    }
                });
            let _ = area_resp;
        }

        if self.hovered_info != next_hovered {
            self.hovered_info = next_hovered;
            ctx.request_repaint();
        }

        settings_modal::render(self, ctx, palette);
        cleanup_tab::render_databases_modal(self, ctx, palette);
        disk_analyzer_tab::render_modals(self, ctx, palette);
        self.render_registry_inspector_modal(ctx, palette);
        uninstaller_tab::render_traces_modal(self, ctx, palette);
        self.render_uninstall_confirm_modal(ctx, palette);
        self.render_post_uninstall_traces_modal(ctx, palette);
        self.render_dependency_modal(ctx, palette);
        self.render_cleanup_preview_modal(ctx, palette);
        self.render_exit_modal(ctx, palette);
        self.render_status_toast(ctx, palette);

        // Repaint actively only when scanning/applying/rendering/animating — idle CPU stays near 0%!
        if self.is_applying
            || self.is_scanning
            || self.is_loading_apps
            || !self.traces_loading_ids.is_empty()
            || !self.cleanup_db_busy.is_empty()
            || !self.cleanup_db_checking.is_empty()
            || self.disk.is_rendering_map
            || self.disk.is_sunburst_animating()
            || self.disk.snap_io_busy
            || self.disk.dup_deleting
            || self.disk.file_op_busy
            || self.disk.is_smart_busy()
            || self.disk.is_local_inspect_busy()
            || self.disk.lookup_state.as_ref().is_some_and(|s| s.is_running)
        {
            ctx.request_repaint();
        } else if self.disk.is_scanning || self.disk.dup_scanning {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_fraction_clamps_safely() {
        assert_eq!(progress_fraction(0, 0), 0.0_f32);
        assert_eq!(progress_fraction(0, 4), 0.0_f32);
        assert!((progress_fraction(2, 4) - 0.5_f32).abs() < f32::EPSILON);
        assert_eq!(progress_fraction(7, 4), 1.0_f32);
    }

    #[test]
    fn scan_progress_reports_percent_and_fraction() {
        let sp = ScanProgress {
            completed: 3,
            total: 12,
            current_label: "Test".to_string(),
        };
        assert!((sp.fraction() - 0.25_f32).abs() < f32::EPSILON);
        assert_eq!(sp.percent(), 25);

        let empty = ScanProgress {
            completed: 0,
            total: 0,
            current_label: String::new(),
        };
        assert_eq!(empty.fraction(), 0.0_f32);
        assert_eq!(empty.percent(), 0);
    }

    #[test]
    fn formats_success_summary_in_ru_and_en() {
        let reports = vec![
            ApplyReport {
                tweak_id: "a",
                tweak_name: "Temp",
                message: "ok".to_string(),
                freed_bytes: 2 * 1024 * 1024,
                skipped_files: 1,
                success: true,
            },
            ApplyReport {
                tweak_id: "b",
                tweak_name: "Cache",
                message: "ok".to_string(),
                freed_bytes: 1024 * 1024,
                skipped_files: 0,
                success: true,
            },
        ];
        let (ok_ru, msg_ru) = format_apply_summary(Language::Ru, &reports, &['C'], &[]);
        assert!(ok_ru);
        assert!(msg_ru.contains("Успешно!"));
        assert!(msg_ru.contains("3.0 МБ"));
        assert!(msg_ru.contains("C:"));

        let (ok_en, msg_en) = format_apply_summary(Language::En, &reports, &['C'], &[]);
        assert!(ok_en);
        assert!(msg_en.contains("Success!"));
        assert!(msg_en.contains("3.0 MB"));
        assert!(msg_en.contains("C:"));
    }

    #[test]
    fn formats_uninstall_batch_summary_modes() {
        let cleaned = UninstallBatchStats {
            active: true,
            fast_mode: true,
            removed_apps: 2,
            reg_deleted: 15,
            files_recycled: 4,
            reboot_scheduled: 1,
            freed_bytes: 5 * 1024 * 1024,
            backup_saved: true,
            ..Default::default()
        };
        let (ok_ru, msg_ru) = format_uninstall_batch_summary(Language::Ru, &cleaned);
        assert!(ok_ru);
        assert!(msg_ru.contains("Удалено программ: 2"));
        assert!(msg_ru.contains("реестр — 15"));
        assert!(msg_ru.contains("в Корзину — 4"));
        assert!(msg_ru.contains("на перезагрузку — 1"));
        assert!(msg_ru.contains("Бэкап реестра сохранён"));

        let deferred = UninstallBatchStats {
            active: true,
            fast_mode: true,
            removed_apps: 1,
            deferred_apps: 1,
            ..Default::default()
        };
        let (ok_def, msg_def) = format_uninstall_batch_summary(Language::En, &deferred);
        assert!(ok_def);
        assert!(msg_def.contains("Uninstalled apps: 1"));
        assert!(msg_def.contains("Moved to 'Traces': 1"));

        let failed = UninstallBatchStats {
            active: true,
            fast_mode: true,
            failed_apps: 1,
            ..Default::default()
        };
        let (ok_fail, msg_fail) = format_uninstall_batch_summary(Language::Ru, &failed);
        assert!(!ok_fail);
        assert!(msg_fail.contains("Ошибок: 1"));
    }

    #[test]
    fn builds_transparent_cleanup_preview_with_groups_and_irreversible_info() {
        let mut meta_cache = HashMap::new();
        meta_cache.insert(
            "temp_a",
            TweakMetadata {
                id: "temp_a",
                name: "Временные файлы",
                name_en: "Temp Files",
                category: TweakCategory::Cleanup,
                section: CleanupSection::System,
                risk: RiskLevel::Safe,
                description: "",
                description_en: "",
                warning: None,
                warning_en: None,
                requires: &[],
                conflicts_with: &[],
                folder_path: None,
                safe_for_select_all: true,
                recommended_preset: CleanupPreset::Safe,
                hide_when_unavailable: false,
                reversible: false,
            },
        );
        meta_cache.insert(
            "cleanup_windows_update",
            TweakMetadata {
                id: "cleanup_windows_update",
                name: "Обновления Windows",
                name_en: "Windows Update Cache",
                category: TweakCategory::Cleanup,
                section: CleanupSection::System,
                risk: RiskLevel::Safe,
                description: "",
                description_en: "",
                warning: None,
                warning_en: None,
                requires: &[],
                conflicts_with: &[],
                folder_path: None,
                safe_for_select_all: true,
                recommended_preset: CleanupPreset::Safe,
                hide_when_unavailable: false,
                reversible: false,
            },
        );
        meta_cache.insert(
            "reg_invalid_paths_user",
            TweakMetadata {
                id: "reg_invalid_paths_user",
                name: "Неверные пути (HKCU)",
                name_en: "Invalid Paths (HKCU)",
                category: TweakCategory::Cleanup,
                section: CleanupSection::Registry,
                risk: RiskLevel::Caution,
                description: "",
                description_en: "",
                warning: Some("Удаляет ссылки HKCU."),
                warning_en: Some("Removes HKCU refs."),
                requires: &[],
                conflicts_with: &[],
                folder_path: None,
                safe_for_select_all: false,
                recommended_preset: CleanupPreset::Standard,
                hide_when_unavailable: false,
                reversible: true,
            },
        );

        let mut statuses = HashMap::new();
        statuses.insert(
            "temp_a",
            TweakStatus::Cleanable {
                bytes: 2000,
                files: 5,
            },
        );
        statuses.insert(
            "cleanup_windows_update",
            TweakStatus::Cleanable {
                bytes: 5000,
                files: 2,
            },
        );
        statuses.insert(
            "reg_invalid_paths_user",
            TweakStatus::RegistryCleanable {
                bytes: 128,
                count: 4,
                samples: Vec::new(),
            },
        );

        let ids = ["temp_a", "cleanup_windows_update", "reg_invalid_paths_user"];
        let summary = build_cleanup_preview(
            Language::Ru,
            &ids,
            &meta_cache,
            &statuses,
            &HashMap::new(),
            &HashSet::new(),
            &[],
            &HashSet::new(),
            &HashMap::new(),
            &HashSet::new(),
            &['C'],
            crate::storage::StorageBackend::EmbeddedExeStream,
        );

        assert_eq!(summary.total_categories, 4); // 3 tweaks + 1 drive
        assert_eq!(summary.total_objects, 12); // 5 + 2 + 4 + 1
        assert_eq!(summary.estimated_bytes, 7128);
        assert_eq!(summary.temp_and_cache.categories, 1);
        assert_eq!(summary.system_maintenance.categories, 2);
        assert_eq!(summary.registry.categories, 1);
        assert_eq!(summary.registry.objects, 4);
        assert_eq!(summary.irreversible_names.len(), 2);
        assert!(summary.has_registry_items);
        assert!(!summary.has_danger);
        assert_eq!(summary.consequences.len(), 1);
    }

    #[test]
    fn responsive_layout_holds_across_full_resolution_dpi_and_scale_matrix() {
        let resolutions = [
            (1024.0_f32, 768.0_f32),
            (1280.0, 720.0),
            (1366.0, 768.0),
            (1600.0, 900.0),
            (1920.0, 1080.0),
            (2560.0, 1440.0),
            (3840.0, 2160.0),
        ];
        let win_dpis = [1.0_f32, 1.25, 1.5, 1.75, 2.0];
        let ui_scales = [0.85_f32, 1.0, 1.25, 1.40];

        for (rw, rh) in resolutions {
            for dpi in win_dpis {
                for ui_scale in ui_scales {
                    let eff_scale = dpi * ui_scale;
                    let vw = (rw / eff_scale).max(320.0);
                    let vh = (rh / eff_scale).max(240.0);
                    let screen = Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(vw, vh));
                    let m = compute_responsive_metrics(vw, vh);

                    assert!(m.sidebar_w >= 174.0 && m.sidebar_w < vw);
                    let content_w = (vw - m.sidebar_w - (m.content_pad_x as f32) * 2.0).max(160.0);

                    // Modals must strictly stay within viewport margins.
                    for (pw, ph, mnw, mnh) in [
                        (472.0, 620.0, 290.0, 220.0),
                        (900.0, 580.0, 300.0, 240.0),
                        (920.0, 620.0, 300.0, 260.0),
                        (540.0, 620.0, 300.0, 240.0),
                    ] {
                        let (mw, mh) = fit_modal_size(screen, pw, ph, mnw, mnh);
                        assert!(mw <= (vw - 24.0).max(240.0) + 0.01);
                        assert!(mh <= (vh - 24.0).max(180.0) + 0.01);
                    }

                    // Uninstaller columns never overflow table width.
                    let table_w = content_w - 20.0;
                    let uc = uninstaller_tab::compute_uninstaller_columns(table_w);
                    let sum = uc.chk_w + uc.name_w + uc.pub_w + uc.type_w + uc.size_w + uc.date_w + uc.act_w;
                    if table_w >= 240.0 {
                        assert!(
                            sum <= table_w + 0.5,
                            "{rw}x{rh}@{dpi}*{ui_scale}: uninstaller cols {sum} > {table_w}"
                        );
                    }
                    assert!(uc.name_w >= 60.0);
                    assert!(uc.size_w >= 54.0);

                    // Disk Analyzer split auto-hides secondary table cleanly when narrow.
                    let (shown, tw, ew) =
                        disk_analyzer_tab::compute_disk_split_widths(table_w, true, 0.50);
                    if table_w < 540.0 {
                        assert!(!shown);
                        assert_eq!(ew, 0.0);
                    } else if shown {
                        assert!(tw + 8.0 + ew <= table_w + 0.5);
                        assert!(tw >= 220.0 && ew >= 120.0);
                    }
                }
            }
        }
    }
}
