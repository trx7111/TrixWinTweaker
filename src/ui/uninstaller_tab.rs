use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use eframe::egui::{self, Color32, CornerRadius, Margin, Rect, RichText, Stroke, StrokeKind};

use crate::i18n::{format_bytes_lang, tr, Language};
use crate::theme::{font_bold, font_regular, font_semibold, lerp_color, ThemePalette};
use crate::tweaks::cleanup::open_folder_in_explorer;
use crate::tweaks::RiskLevel;
use crate::ui::{fit_modal_size, icons, layout_single_line_ellipsis, HoverInfo, TrixApp};
use crate::uninstaller::{
    open_in_regedit, open_web_search, save_deferred_leftover, AppTracesReport, InstalledApp,
    LeftoverOrigin, TraceConfidence, TraceItem, TraceKind,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppSortCol {
    #[default]
    Name,
    Publisher,
    Type,
    Size,
    Date,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppViewMode {
    #[default]
    Standard,
    Large,
    Grid,
}

impl AppViewMode {
    pub fn next(self) -> Self {
        match self {
            AppViewMode::Standard => AppViewMode::Large,
            AppViewMode::Large => AppViewMode::Grid,
            AppViewMode::Grid => AppViewMode::Standard,
        }
    }

    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (AppViewMode::Standard, Language::Ru) => "Стандартный список",
            (AppViewMode::Standard, Language::En) => "Standard list",
            (AppViewMode::Large, Language::Ru) => "Крупный список",
            (AppViewMode::Large, Language::En) => "Large list",
            (AppViewMode::Grid, Language::Ru) => "Плитки (кубиками)",
            (AppViewMode::Grid, Language::En) => "Grid tiles",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TracesModalTab {
    Registry,
    FileSystem,
}

#[derive(Debug, Clone)]
pub struct FsChildEntry {
    pub path: PathBuf,
    pub name: String,
    pub is_dir: bool,
    pub bytes: u64,
}

pub struct TracesModalState {
    pub app_id: String,
    pub app_name: String,
    pub is_cleanup_plan: bool,
    pub report: Option<AppTracesReport>,
    pub loading: bool,
    pub active_tab: TracesModalTab,
    pub expanded_nodes: HashSet<String>,
    pub selected_reg_node: Option<String>,
    pub fs_expanded_nodes: HashSet<String>,
    pub fs_children_cache: HashMap<String, Vec<FsChildEntry>>,
    pub show_legend: bool,
    pub checked_trace_ids: HashSet<String>,
    pub search_query: String,
    pub defer_on_skip_app: Option<InstalledApp>,
    pub advance_queue_on_close: bool,
}

impl TracesModalState {
    pub fn new_loading(app_id: String, app_name: String, is_cleanup_plan: bool) -> Self {
        Self {
            app_id,
            app_name,
            is_cleanup_plan,
            report: None,
            loading: true,
            active_tab: TracesModalTab::Registry,
            expanded_nodes: HashSet::new(),
            selected_reg_node: None,
            fs_expanded_nodes: HashSet::new(),
            fs_children_cache: HashMap::new(),
            show_legend: false,
            checked_trace_ids: HashSet::new(),
            search_query: String::new(),
            defer_on_skip_app: None,
            advance_queue_on_close: false,
        }
    }

    pub fn attach_report_all_checked(&mut self, report: AppTracesReport) {
        let all_ids: HashSet<String> = report.items.iter().map(|i| i.id.clone()).collect();
        self.attach_report(report);
        self.checked_trace_ids = all_ids;
    }

    pub fn attach_report(&mut self, report: AppTracesReport) {
        let mut checked = HashSet::new();
        let mut expanded = HashSet::new();
        let mut fs_expanded = HashSet::new();
        let mut first_selected: Option<String> = None;

        for item in &report.items {
            if item.confidence == TraceConfidence::High {
                checked.insert(item.id.clone());
            }
            if item.is_registry() {
                let segs: Vec<&str> = item.path.split('\\').filter(|s| !s.is_empty()).collect();
                let mut acc = String::new();
                for (i, seg) in segs.iter().enumerate() {
                    if i > 0 {
                        acc.push('\\');
                    }
                    acc.push_str(seg);
                    if i < 4 {
                        expanded.insert(acc.clone());
                    }
                }
                if first_selected.is_none() {
                    first_selected = Some(item.path.clone());
                }
            } else if matches!(item.kind, TraceKind::Folder | TraceKind::File | TraceKind::Shortcut) {
                let segs: Vec<&str> = item
                    .path
                    .split(['\\', '/'])
                    .filter(|s| !s.is_empty())
                    .collect();
                let mut acc = String::new();
                for (i, seg) in segs.iter().enumerate() {
                    if i > 0 {
                        acc.push('\\');
                    }
                    acc.push_str(seg);
                    // Auto-expand ancestor path up to (and excluding) the leaf matched folder
                    if i + 1 < segs.len() {
                        fs_expanded.insert(acc.clone());
                    }
                }
            }
        }

        if report.registry_count == 0 && report.disk_count > 0 {
            self.active_tab = TracesModalTab::FileSystem;
        }
        self.expanded_nodes = expanded;
        self.fs_expanded_nodes = fs_expanded;
        self.fs_children_cache.clear();
        self.selected_reg_node = first_selected;
        self.checked_trace_ids = checked;
        self.report = Some(report);
        self.loading = false;
    }
}

fn format_display_name(item: &InstalledApp) -> String {
    if item.version.is_empty() {
        return item.name.clone();
    }
    if item
        .name
        .to_ascii_lowercase()
        .contains(&item.version.to_ascii_lowercase())
    {
        item.name.clone()
    } else {
        format!("{}  {}", item.name, item.version)
    }
}

fn app_matches_query(item: &InstalledApp, q: &str) -> bool {
    if q.is_empty() {
        return true;
    }
    item.name.to_lowercase().contains(q)
        || item.publisher.to_lowercase().contains(q)
        || item
            .installer_kind
            .badge_label()
            .to_ascii_lowercase()
            .contains(q)
        || item.version.to_lowercase().contains(q)
        || item.arch_label.to_ascii_lowercase().contains(q)
}

fn hover_info_for_app(item: &InstalledApp, lang: Language) -> HoverInfo {
    let title = format_display_name(item);
    let size_text = if item.size_bytes == 0 {
        tr(lang, "не указан", "unknown").to_string()
    } else if item.size_estimated {
        format!("~{}", format_bytes_lang(item.size_bytes, lang))
    } else {
        format_bytes_lang(item.size_bytes, lang)
    };
    let pub_text = if item.publisher.is_empty() {
        "—".to_string()
    } else {
        item.publisher.clone()
    };
    let loc_text = item
        .install_location
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "—".to_string());

    let description = match lang {
        Language::Ru => format!(
            "Издатель: {pub_text}\nУстановщик: {} ({})\nРазмер: {size_text} • Дата: {}\nПапка: {loc_text}",
            item.installer_kind.description(lang),
            item.arch_label,
            item.install_date_display,
        ),
        Language::En => format!(
            "Publisher: {pub_text}\nInstaller: {} ({})\nSize: {size_text} • Date: {}\nFolder: {loc_text}",
            item.installer_kind.description(lang),
            item.arch_label,
            item.install_date_display,
        ),
    };

    let (risk, warning) = if item.is_leftover_only {
        let reason = match (item.leftover_origin, lang) {
            (Some(LeftoverOrigin::DeferredByUser), Language::Ru) => {
                "Вы отложили очистку следов после удаления этой программы."
            }
            (Some(LeftoverOrigin::DeferredByUser), Language::En) => {
                "You deferred cleaning up leftover traces after removing this app."
            }
            (Some(LeftoverOrigin::BrokenUninstallEntry), Language::Ru) => {
                "Деинсталлятор и папка программы отсутствуют, осталась только запись в реестре."
            }
            (Some(LeftoverOrigin::BrokenUninstallEntry), Language::En) => {
                "The uninstaller and install folder are missing; only a registry entry remains."
            }
            (Some(LeftoverOrigin::OrphanedAppData), Language::Ru) => {
                "Программа не найдена среди установленных, но остались её профиль Electron / папка -updater или данные в AppData/ProgramData."
            }
            (Some(LeftoverOrigin::OrphanedAppData), Language::En) => {
                "The app is not installed anymore, but its Electron profile, -updater folder, or AppData/ProgramData directories remain."
            }
            (Some(LeftoverOrigin::OrphanedRegistryOnly), Language::Ru) => {
                "Программа удалена, но от неё осталась пустая ветка в реестре HKCU\\Software."
            }
            (Some(LeftoverOrigin::OrphanedRegistryOnly), Language::En) => {
                "The app was uninstalled, leaving behind an empty HKCU\\Software registry shell."
            }
            (_, Language::Ru) => {
                "Программа не найдена среди установленных, но остались её папка в AppData/ProgramData и ветка в реестре."
            }
            (_, Language::En) => {
                "The app is not installed anymore, but its AppData/ProgramData folder and registry key remain."
            }
        };
        (RiskLevel::Caution, Some(reason.to_string()))
    } else if item.is_system_component {
        (
            RiskLevel::Caution,
            Some(
                tr(
                    lang,
                    "Системный компонент или обновление Windows. Удаляйте только если точно знаете, зачем оно установлено.",
                    "System component or Windows update. Remove only if you know why it is installed.",
                )
                .to_string(),
            ),
        )
    } else {
        (RiskLevel::Safe, None)
    };

    let cmd_preview = item
        .uninstall_string
        .as_deref()
        .or(item.quiet_uninstall_string.as_deref())
        .unwrap_or("—");
    let detail = match lang {
        Language::Ru => format!("Ключ: {}\nКоманда: {cmd_preview}", item.regedit_path),
        Language::En => format!("Key: {}\nCommand: {cmd_preview}", item.regedit_path),
    };

    HoverInfo {
        title,
        description,
        warning,
        risk,
        deletion_safety: None,
        cyber_verdict: None,
        detail: Some(detail),
    }
}

fn monogram_color(name: &str) -> Color32 {
    let mut hash = 5381u32;
    for b in name.bytes() {
        hash = hash.wrapping_mul(33).wrapping_add(b as u32);
    }
    const PALETTE: [Color32; 6] = [
        Color32::from_rgb(56, 132, 244),
        Color32::from_rgb(132, 94, 247),
        Color32::from_rgb(34, 166, 153),
        Color32::from_rgb(230, 126, 34),
        Color32::from_rgb(214, 72, 118),
        Color32::from_rgb(82, 152, 102),
    ];
    PALETTE[(hash as usize) % PALETTE.len()]
}

fn paint_app_icon_or_monogram(
    ui: &egui::Ui,
    rect: Rect,
    app_id: &str,
    name: &str,
    textures: &std::collections::HashMap<String, egui::TextureHandle>,
) {
    if let Some(tex) = textures.get(app_id) {
        ui.painter().image(
            tex.id(),
            rect,
            Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            Color32::WHITE,
        );
    } else {
        let base = monogram_color(name);
        let fill = Color32::from_rgba_unmultiplied(base.r(), base.g(), base.b(), 44);
        ui.painter()
            .rect_filled(rect, CornerRadius::same(5), fill);
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(5),
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(base.r(), base.g(), base.b(), 110)),
            StrokeKind::Inside,
        );
        let ch = name
            .chars()
            .find(|c| c.is_alphanumeric())
            .map(|c| c.to_uppercase().to_string())
            .unwrap_or_else(|| "?".to_string());
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            ch,
            font_bold((rect.height() * 0.48).clamp(10.0, 16.0)),
            base,
        );
    }
}

enum AppRowAction {
    Select(String),
    ToggleCheck(String),
    OpenFolder(String),
    OpenTraces(String),
    RequestUninstallSingle(String),
    Toast(bool, String),
}

fn paint_app_context_menu(
    resp: &egui::Response,
    item: &InstalledApp,
    folder_exists: bool,
    lang: Language,
    ui_ctx: &egui::Context,
    actions: &mut Vec<AppRowAction>,
) {
    resp.context_menu(|ui| {
        let remove_label = if item.is_leftover_only {
            tr(lang, "Очистить следы...", "Clean leftover traces...")
        } else {
            tr(lang, "Удалить программу...", "Uninstall program...")
        };
        if ui.button(remove_label).clicked() {
            actions.push(AppRowAction::RequestUninstallSingle(item.id.clone()));
            ui.close_menu();
        }
        if ui
            .button(tr(
                lang,
                "Показать следы программы...",
                "Show program traces...",
            ))
            .clicked()
        {
            actions.push(AppRowAction::OpenTraces(item.id.clone()));
            ui.close_menu();
        }
        ui.separator();
        if ui
            .add_enabled(
                folder_exists,
                egui::Button::new(tr(lang, "Открыть папку установки", "Open install folder")),
            )
            .clicked()
        {
            actions.push(AppRowAction::OpenFolder(item.id.clone()));
            ui.close_menu();
        }
        if ui
            .button(tr(
                lang,
                "Открыть в редакторе реестра (Regedit)",
                "Open in Registry Editor (Regedit)",
            ))
            .clicked()
        {
            if let Err(err) = open_in_regedit(&item.regedit_path) {
                actions.push(AppRowAction::Toast(false, err));
            }
            ui.close_menu();
        }
        if ui
            .button(tr(lang, "Найти в Google", "Search in Google"))
            .clicked()
        {
            if let Err(err) = open_web_search(&item.name, &item.publisher) {
                actions.push(AppRowAction::Toast(false, err));
            }
            ui.close_menu();
        }
        ui.separator();
        if let Some(ref p) = item.install_location {
            if ui
                .button(tr(lang, "Скопировать путь установки", "Copy install path"))
                .clicked()
            {
                ui_ctx.copy_text(p.to_string_lossy().into_owned());
                actions.push(AppRowAction::Toast(
                    true,
                    tr(
                        lang,
                        "Путь установки скопирован в буфер обмена.",
                        "Install path copied to clipboard.",
                    )
                    .to_string(),
                ));
                ui.close_menu();
            }
        }
        if let Some(ref cmd) = item
            .uninstall_string
            .as_ref()
            .or(item.quiet_uninstall_string.as_ref())
        {
            if ui
                .button(tr(
                    lang,
                    "Скопировать команду удаления",
                    "Copy uninstall command",
                ))
                .clicked()
            {
                ui_ctx.copy_text((*cmd).clone());
                actions.push(AppRowAction::Toast(
                    true,
                    tr(
                        lang,
                        "Команда удаления скопирована в буфер обмена.",
                        "Uninstall command copied to clipboard.",
                    )
                    .to_string(),
                ));
                ui.close_menu();
            }
        }
    });
}

fn paint_section_divider(ui: &mut egui::Ui, label: &str, count: usize, palette: ThemePalette) {
    let w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(egui::vec2(w, 26.0), egui::Sense::hover());
    let txt = format!("{label} ({count})");
    let g = layout_single_line_ellipsis(
        ui.painter(),
        &txt,
        font_semibold(11.5),
        palette.text_muted,
        (w - 24.0).max(60.0),
    );
    let tx = rect.left() + 8.0;
    ui.painter()
        .galley(egui::pos2(tx, rect.center().y - g.size().y * 0.5), g.clone(), palette.text_muted);
    let line_start = tx + g.size().x + 10.0;
    if line_start < rect.right() - 8.0 {
        ui.painter().line_segment(
            [
                egui::pos2(line_start, rect.center().y),
                egui::pos2(rect.right() - 8.0, rect.center().y),
            ],
            Stroke::new(1.0_f32, palette.border_subtle),
        );
    }
}

fn set_action_hover(
    fld_hov: bool,
    trace_hov: bool,
    chk_hov: bool,
    row_hov: bool,
    folder_exists: bool,
    item: &InstalledApp,
    lang: Language,
    next_hovered: &mut Option<HoverInfo>,
) {
    if chk_hov {
        *next_hovered = Some(HoverInfo {
            title: tr(lang, "Отметить для удаления", "Select for removal").to_string(),
            description: tr(
                lang,
                "Отметьте одну или несколько программ галочками, затем нажмите кнопку «Удалить» внизу слева.",
                "Check one or more apps, then click the Uninstall button in the bottom-left corner.",
            )
            .to_string(),
            warning: None,
            risk: RiskLevel::Safe,
            deletion_safety: None,
            cyber_verdict: None,
            detail: Some(item.name.clone()),
        });
    } else if fld_hov {
        *next_hovered = Some(HoverInfo {
            title: tr(lang, "Открыть папку установки", "Open install folder").to_string(),
            description: if folder_exists {
                tr(
                    lang,
                    "Открывает папку программы в Проводнике Windows.",
                    "Opens the application folder in File Explorer.",
                )
                .to_string()
            } else {
                tr(
                    lang,
                    "Папка установки не указана или не найдена на диске.",
                    "Install folder is not specified or does not exist.",
                )
                .to_string()
            },
            warning: None,
            risk: RiskLevel::Safe,
            deletion_safety: None,
            cyber_verdict: None,
            detail: item
                .install_location
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
        });
    } else if trace_hov {
        *next_hovered = Some(HoverInfo {
            title: tr(lang, "Следы программы", "Program traces").to_string(),
            description: tr(
                lang,
                "Открывает подробное окно со всеми найденными ключами реестра (в виде дерева), файлами, ярлыками, службами и задачами программы.",
                "Opens a detailed window showing all detected registry keys (tree view), files, shortcuts, services, and tasks.",
            )
            .to_string(),
            warning: None,
            risk: RiskLevel::Safe,
            deletion_safety: None,
            cyber_verdict: None,
            detail: Some(item.name.clone()),
        });
    } else if row_hov {
        *next_hovered = Some(hover_info_for_app(item, lang));
    }
}

#[derive(Clone)]
struct DisplayRow {
    is_header: bool,
    header_label: &'static str,
    header_count: usize,
    app_idx: usize,
}

fn build_display_rows(
    installed: &[InstalledApp],
    sorted_indices: &[usize],
    group_leftovers_top: bool,
    group_system_top: bool,
    lang: Language,
) -> (Vec<DisplayRow>, Vec<usize>, Vec<usize>, Vec<usize>) {
    let mut leftovers = Vec::new();
    let mut sys = Vec::new();
    let mut user = Vec::new();
    for &idx in sorted_indices {
        let it = &installed[idx];
        if it.is_leftover_only {
            leftovers.push(idx);
        } else if it.is_system_component {
            sys.push(idx);
        } else {
            user.push(idx);
        }
    }

    let mut rows = Vec::new();
    if !group_leftovers_top && !group_system_top {
        for &idx in sorted_indices {
            rows.push(DisplayRow {
                is_header: false,
                header_label: "",
                header_count: 0,
                app_idx: idx,
            });
        }
        return (rows, leftovers, sys, user);
    }

    if group_leftovers_top && !leftovers.is_empty() {
        rows.push(DisplayRow {
            is_header: true,
            header_label: tr(
                lang,
                "Следы удалённых программ",
                "Leftover traces of removed apps",
            ),
            header_count: leftovers.len(),
            app_idx: 0,
        });
        for &idx in &leftovers {
            rows.push(DisplayRow {
                is_header: false,
                header_label: "",
                header_count: 0,
                app_idx: idx,
            });
        }
    }

    let remaining: Vec<usize> = sorted_indices
        .iter()
        .copied()
        .filter(|&idx| !(group_leftovers_top && installed[idx].is_leftover_only))
        .collect();

    if group_system_top && !sys.is_empty() {
        rows.push(DisplayRow {
            is_header: true,
            header_label: tr(
                lang,
                "Системные компоненты и обновления",
                "System components & updates",
            ),
            header_count: sys.len(),
            app_idx: 0,
        });
        for &idx in &sys {
            rows.push(DisplayRow {
                is_header: false,
                header_label: "",
                header_count: 0,
                app_idx: idx,
            });
        }
        let non_sys: Vec<usize> = remaining
            .iter()
            .copied()
            .filter(|&idx| !installed[idx].is_system_component)
            .collect();
        if !non_sys.is_empty() {
            rows.push(DisplayRow {
                is_header: true,
                header_label: tr(
                    lang,
                    "Пользовательские программы",
                    "Installed applications",
                ),
                header_count: non_sys.len(),
                app_idx: 0,
            });
            for &idx in &non_sys {
                rows.push(DisplayRow {
                    is_header: false,
                    header_label: "",
                    header_count: 0,
                    app_idx: idx,
                });
            }
        }
    } else if !remaining.is_empty() {
        if group_leftovers_top && !leftovers.is_empty() {
            rows.push(DisplayRow {
                is_header: true,
                header_label: tr(lang, "Установленные программы", "Installed applications"),
                header_count: remaining.len(),
                app_idx: 0,
            });
        }
        for &idx in &remaining {
            rows.push(DisplayRow {
                is_header: false,
                header_label: "",
                header_count: 0,
                app_idx: idx,
            });
        }
    }

    (rows, leftovers, sys, user)
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct UninstallerCols {
    pub chk_w: f32,
    pub name_w: f32,
    pub pub_w: f32,
    pub type_w: f32,
    pub size_w: f32,
    pub date_w: f32,
    pub act_w: f32,
    pub show_publisher: bool,
    pub show_type: bool,
    pub show_date: bool,
    pub x_name: f32,
    pub x_pub: f32,
    pub x_type: f32,
    pub x_size: f32,
    pub x_date: f32,
}

/// Computes responsive table columns for the Uninstaller tab, gracefully hiding secondary
/// columns (`Date`, `Type`, `Publisher`) on narrow windows so nothing ever overflows.
pub fn compute_uninstaller_columns(table_w: f32) -> UninstallerCols {
    let w = table_w.max(240.0);
    let chk_w = 30.0_f32;
    let act_w = if w < 290.0 { 54.0_f32 } else { 68.0_f32 };
    let show_date = w >= 650.0;
    let show_type = w >= 550.0;
    let show_publisher = w >= 450.0;
    let type_w = if show_type {
        (w * 0.085).clamp(56.0, 78.0)
    } else {
        0.0
    };
    let size_w = if show_publisher {
        (w * 0.11).clamp(64.0, 96.0)
    } else {
        (w * 0.22).clamp(54.0, 76.0)
    };
    let date_w = if show_date {
        (w * 0.105).clamp(74.0, 98.0)
    } else {
        0.0
    };
    let rem_w = (w - chk_w - act_w - type_w - size_w - date_w).max(60.0);
    let (name_w, pub_w) = if show_publisher {
        let nw = (rem_w * 0.62).max(100.0).min(rem_w - 60.0);
        (nw, (rem_w - nw).max(0.0))
    } else {
        (rem_w, 0.0)
    };
    let x_name = chk_w;
    let x_pub = x_name + name_w;
    let x_type = x_pub + pub_w;
    let x_size = x_type + type_w;
    let x_date = x_size + size_w;
    UninstallerCols {
        chk_w,
        name_w,
        pub_w,
        type_w,
        size_w,
        date_w,
        act_w,
        show_publisher,
        show_type,
        show_date,
        x_name,
        x_pub,
        x_type,
        x_size,
        x_date,
    }
}

pub fn render(
    app: &mut TrixApp,
    ui: &mut egui::Ui,
    palette: ThemePalette,
    next_hovered: &mut Option<HoverInfo>,
) {
    let lang = app.config.language;
    let total_all = app.installed_apps.len();
    let total_sys = app
        .installed_apps
        .iter()
        .filter(|a| a.is_system_component)
        .count();
    let total_leftovers = app
        .installed_apps
        .iter()
        .filter(|a| a.is_leftover_only)
        .count();
    let total_bytes: u64 = app.installed_apps.iter().map(|a| a.size_bytes).sum();

    let sub = if app.is_loading_apps {
        tr(
            lang,
            "Сканирование установленных программ...",
            "Scanning installed applications...",
        )
        .to_string()
    } else {
        let sz = format_bytes_lang(total_bytes, lang);
        match (lang, total_leftovers > 0) {
            (Language::Ru, true) => {
                format!("Всего программ: {total_all} (системных: {total_sys}, следов: {total_leftovers}) • {sz}")
            }
            (Language::Ru, false) => {
                format!("Всего программ: {total_all} (системных: {total_sys}) • {sz}")
            }
            (Language::En, true) => {
                format!("Total apps: {total_all} (system: {total_sys}, traces: {total_leftovers}) • {sz}")
            }
            (Language::En, false) => {
                format!("Total apps: {total_all} (system: {total_sys}) • {sz}")
            }
        }
    };

    let hdr_avail_w = ui.available_width();
    let stack_hdr = hdr_avail_w < 670.0;
    let mut trigger_refresh = false;
    let mut toggle_sys = false;
    let mut toggle_leftovers = false;
    let mut cycle_view = false;
    let mut draw_hdr_controls = |ui: &mut egui::Ui, right_to_left: bool| {
        let refresh_label = if app.is_loading_apps {
            tr(lang, "Загрузка...", "Loading...")
        } else {
            tr(lang, "Обновить", "Refresh")
        };
        let refresh_w = if app.is_loading_apps { 114.0 } else { 108.0 };
        let sys_label = tr(lang, "Системные", "System");
        let sys_w = if matches!(lang, Language::Ru) {
            104.0
        } else {
            82.0
        };
        let trc_label = if total_leftovers > 0 {
            match lang {
                Language::Ru => format!("Следы ({total_leftovers})"),
                Language::En => format!("Traces ({total_leftovers})"),
            }
        } else {
            tr(lang, "Следы", "Traces").to_string()
        };
        let trc_w = if total_leftovers > 0 {
            if matches!(lang, Language::Ru) { 104.0 } else { 98.0 }
        } else {
            76.0
        };

        let draw_refresh = |ui: &mut egui::Ui, next_hovered: &mut Option<HoverInfo>| {
            let (ref_rect, ref_resp) =
                ui.allocate_exact_size(egui::vec2(refresh_w, 34.0), egui::Sense::click());
            let ref_resp = if !app.is_loading_apps {
                ref_resp.on_hover_cursor(egui::CursorIcon::PointingHand)
            } else {
                ref_resp
            };
            let ref_hov_t = ui.ctx().animate_bool_with_time(
                ui.make_persistent_id("uninst_refresh_hov"),
                !app.is_loading_apps && ref_resp.hovered(),
                0.10,
            );
            ui.painter().rect_filled(
                ref_rect,
                CornerRadius::same(8),
                lerp_color(palette.bg_elevated, palette.bg_row_hover, ref_hov_t),
            );
            ui.painter().rect_stroke(
                ref_rect,
                CornerRadius::same(8),
                Stroke::new(
                    1.0_f32,
                    lerp_color(palette.border, palette.accent_hover, ref_hov_t * 0.65),
                ),
                StrokeKind::Inside,
            );
            icons::paint_refresh_icon(
                ui.painter(),
                egui::pos2(ref_rect.left() + 18.0, ref_rect.center().y),
                13.5,
                if app.is_loading_apps {
                    palette.accent_hover
                } else {
                    lerp_color(palette.text_secondary, palette.text_primary, ref_hov_t)
                },
            );
            ui.painter().text(
                egui::pos2(ref_rect.left() + 34.0, ref_rect.center().y),
                egui::Align2::LEFT_CENTER,
                refresh_label,
                font_semibold(12.5),
                if app.is_loading_apps {
                    palette.text_muted
                } else {
                    palette.text_primary
                },
            );
            if ref_resp.hovered() {
                *next_hovered = Some(HoverInfo {
                    title: tr(lang, "Обновить список", "Refresh list").to_string(),
                    description: tr(
                        lang,
                        "Заново сканирует ветки Uninstall в HKLM (x64/x86) и HKCU, пересчитывает размеры и подгружает иконки программ.",
                        "Re-scans Uninstall keys in HKLM (x64/x86) and HKCU, recalculates sizes, and extracts app icons.",
                    )
                    .to_string(),
                    warning: None,
                    risk: RiskLevel::Safe,
                    deletion_safety: None,
                    cyber_verdict: None,
                    detail: None,
                });
            }
            !app.is_loading_apps && ref_resp.clicked()
        };

        let draw_sys = |ui: &mut egui::Ui, next_hovered: &mut Option<HoverInfo>| {
            let (sys_rect, sys_resp) =
                ui.allocate_exact_size(egui::vec2(sys_w, 34.0), egui::Sense::click());
            let sys_resp = sys_resp.on_hover_cursor(egui::CursorIcon::PointingHand);
            let sys_hov_t = ui.ctx().animate_bool_with_time(
                ui.make_persistent_id("uninst_sys_hov"),
                sys_resp.hovered(),
                0.10,
            );
            let sys_bg = if app.group_system_top {
                Color32::from_rgba_unmultiplied(
                    palette.accent.r(),
                    palette.accent.g(),
                    palette.accent.b(),
                    if palette.is_dark { 42 } else { 30 },
                )
            } else {
                lerp_color(palette.bg_elevated, palette.bg_row_hover, sys_hov_t)
            };
            let sys_border = if app.group_system_top {
                palette.accent
            } else {
                lerp_color(palette.border, palette.accent_hover, sys_hov_t * 0.6)
            };
            ui.painter()
                .rect_filled(sys_rect, CornerRadius::same(8), sys_bg);
            ui.painter().rect_stroke(
                sys_rect,
                CornerRadius::same(8),
                Stroke::new(1.0_f32, sys_border),
                StrokeKind::Inside,
            );
            ui.painter().text(
                sys_rect.center(),
                egui::Align2::CENTER_CENTER,
                sys_label,
                font_semibold(12.5),
                if app.group_system_top {
                    palette.accent_hover
                } else {
                    palette.text_secondary
                },
            );
            if sys_resp.hovered() {
                *next_hovered = Some(HoverInfo {
                    title: tr(lang, "Системные сверху", "Group system on top").to_string(),
                    description: tr(
                        lang,
                        "По умолчанию видны все программы вместе. При включении список делится разделительной чертой на 2 части: системные компоненты и обновления поднимаются наверх.",
                        "All apps are shown together by default. When enabled, a divider splits the list into two parts with system components and updates pinned on top.",
                    )
                    .to_string(),
                    warning: Some(
                        tr(
                            lang,
                            "Удаление системных компонентов (Runtime, KB) может нарушить работу программ и игр.",
                            "Removing system components (runtimes, KBs) may break installed apps and games.",
                        )
                        .to_string(),
                    ),
                    risk: RiskLevel::Caution,
                    deletion_safety: None,
                    cyber_verdict: None,
                    detail: None,
                });
            }
            sys_resp.clicked()
        };

        let draw_trc = |ui: &mut egui::Ui, next_hovered: &mut Option<HoverInfo>| {
            let (trc_btn_rect, trc_btn_resp) =
                ui.allocate_exact_size(egui::vec2(trc_w, 34.0), egui::Sense::click());
            let trc_btn_resp = trc_btn_resp.on_hover_cursor(egui::CursorIcon::PointingHand);
            let trc_hov_t = ui.ctx().animate_bool_with_time(
                ui.make_persistent_id("uninst_leftovers_hov"),
                trc_btn_resp.hovered(),
                0.10,
            );
            let trc_bg = if app.group_leftovers_top {
                Color32::from_rgba_unmultiplied(
                    palette.warning.r(),
                    palette.warning.g(),
                    palette.warning.b(),
                    if palette.is_dark { 42 } else { 30 },
                )
            } else {
                lerp_color(palette.bg_elevated, palette.bg_row_hover, trc_hov_t)
            };
            let trc_border = if app.group_leftovers_top {
                palette.warning
            } else {
                lerp_color(palette.border, palette.warning, trc_hov_t * 0.55)
            };
            ui.painter()
                .rect_filled(trc_btn_rect, CornerRadius::same(8), trc_bg);
            ui.painter().rect_stroke(
                trc_btn_rect,
                CornerRadius::same(8),
                Stroke::new(1.0_f32, trc_border),
                StrokeKind::Inside,
            );
            ui.painter().text(
                trc_btn_rect.center(),
                egui::Align2::CENTER_CENTER,
                &trc_label,
                font_semibold(12.2),
                if app.group_leftovers_top || (total_leftovers > 0 && trc_btn_resp.hovered()) {
                    palette.warning
                } else {
                    palette.text_secondary
                },
            );
            if trc_btn_resp.hovered() {
                *next_hovered = Some(HoverInfo {
                    title: tr(
                        lang,
                        "Следы удалённых программ",
                        "Leftover traces of removed apps",
                    )
                    .to_string(),
                    description: tr(
                        lang,
                        "Поднимает наверх программы, от которых остались следы после удаления (отложенные вами, битые/пустые записи Uninstall _is1, профили Electron и папки -updater в AppData/ProgramData, а также пустые ветки реестра).",
                        "Pins already-uninstalled apps with leftover traces to the top (deferred by you, broken/stub _is1 Uninstall keys, Electron profiles and -updater folders in AppData/ProgramData, and empty registry shells).",
                    )
                    .to_string(),
                    warning: Some(
                        tr(
                            lang,
                            "Перед удалением всегда проверяйте список найденных папок и веток реестра.",
                            "Always review the detected folders and registry keys before deleting.",
                        )
                        .to_string(),
                    ),
                    risk: RiskLevel::Caution,
                    deletion_safety: None,
                    cyber_verdict: None,
                    detail: None,
                });
            }
            trc_btn_resp.clicked()
        };

        let draw_vm = |ui: &mut egui::Ui, next_hovered: &mut Option<HoverInfo>| {
            let (vm_rect, vm_resp) =
                ui.allocate_exact_size(egui::vec2(34.0, 34.0), egui::Sense::click());
            let vm_resp = vm_resp.on_hover_cursor(egui::CursorIcon::PointingHand);
            let vm_hov_t = ui.ctx().animate_bool_with_time(
                ui.make_persistent_id("uninst_vm_hov"),
                vm_resp.hovered(),
                0.10,
            );
            ui.painter().rect_filled(
                vm_rect,
                CornerRadius::same(8),
                lerp_color(palette.bg_elevated, palette.bg_row_hover, vm_hov_t),
            );
            ui.painter().rect_stroke(
                vm_rect,
                CornerRadius::same(8),
                Stroke::new(
                    1.0_f32,
                    lerp_color(palette.border, palette.accent_hover, vm_hov_t * 0.65),
                ),
                StrokeKind::Inside,
            );
            let vm_col = lerp_color(palette.text_secondary, palette.accent_hover, vm_hov_t);
            match app.app_view_mode {
                AppViewMode::Standard => {
                    icons::paint_view_standard_icon(ui.painter(), vm_rect.center(), 14.5, vm_col)
                }
                AppViewMode::Large => {
                    icons::paint_view_large_icon(ui.painter(), vm_rect.center(), 14.5, vm_col)
                }
                AppViewMode::Grid => {
                    icons::paint_view_grid_icon(ui.painter(), vm_rect.center(), 14.5, vm_col)
                }
            }
            if vm_resp.hovered() {
                let next_m = app.app_view_mode.next();
                *next_hovered = Some(HoverInfo {
                    title: tr(lang, "Вид списка", "View mode").to_string(),
                    description: match lang {
                        Language::Ru => format!(
                            "Сейчас: {}. Нажмите, чтобы переключить на «{}» (цикл: стандартный → крупный → плитки).",
                            app.app_view_mode.label(lang),
                            next_m.label(lang),
                        ),
                        Language::En => format!(
                            "Current: {}. Click to switch to '{}' (cycles: standard → large → tiles).",
                            app.app_view_mode.label(lang),
                            next_m.label(lang),
                        ),
                    },
                    warning: None,
                    risk: RiskLevel::Safe,
                    deletion_safety: None,
                    cyber_verdict: None,
                    detail: None,
                });
            }
            vm_resp.clicked()
        };

        if right_to_left {
            if draw_refresh(ui, next_hovered) {
                trigger_refresh = true;
            }
            ui.add_space(6.0);
            if draw_sys(ui, next_hovered) {
                toggle_sys = true;
            }
            ui.add_space(6.0);
            if draw_trc(ui, next_hovered) {
                toggle_leftovers = true;
            }
            ui.add_space(6.0);
            if draw_vm(ui, next_hovered) {
                cycle_view = true;
            }
        } else {
            if draw_vm(ui, next_hovered) {
                cycle_view = true;
            }
            if draw_trc(ui, next_hovered) {
                toggle_leftovers = true;
            }
            if draw_sys(ui, next_hovered) {
                toggle_sys = true;
            }
            if draw_refresh(ui, next_hovered) {
                trigger_refresh = true;
            }
        }
    };

    if stack_hdr {
        ui.label(
            RichText::new(tr(lang, "Удаление программ", "Uninstall Apps"))
                .font(font_bold(24.0))
                .color(palette.text_primary),
        );
        ui.add_space(2.0);
        let sg = layout_single_line_ellipsis(
            ui.painter(),
            &sub,
            font_regular(12.3),
            palette.text_muted,
            hdr_avail_w,
        );
        let (sr, sresp) =
            ui.allocate_exact_size(egui::vec2(hdr_avail_w, sg.size().y.max(16.0)), egui::Sense::hover());
        ui.painter().galley(sr.min, sg, palette.text_muted);
        sresp.on_hover_text(&sub);
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            ui.spacing_mut().item_spacing.y = 6.0;
            draw_hdr_controls(ui, false);
        });
    } else {
        ui.horizontal(|ui| {
            let sub_max = (hdr_avail_w - 375.0).max(120.0);
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(tr(lang, "Удаление программ", "Uninstall Apps"))
                        .font(font_bold(24.0))
                        .color(palette.text_primary),
                );
                ui.add_space(2.0);
                let sg = layout_single_line_ellipsis(
                    ui.painter(),
                    &sub,
                    font_regular(12.5),
                    palette.text_muted,
                    sub_max,
                );
                let (sr, sresp) = ui.allocate_exact_size(
                    egui::vec2(sg.size().x.min(sub_max), sg.size().y.max(16.0)),
                    egui::Sense::hover(),
                );
                ui.painter().galley(sr.min, sg, palette.text_muted);
                sresp.on_hover_text(&sub);
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                draw_hdr_controls(ui, true);
            });
        });
    }
    if trigger_refresh {
        app.start_load_apps(ui.ctx());
    }
    if toggle_sys {
        app.group_system_top = !app.group_system_top;
    }
    if toggle_leftovers {
        app.group_leftovers_top = !app.group_leftovers_top;
    }
    if cycle_view {
        app.app_view_mode = app.app_view_mode.next();
    }

    ui.add_space(10.0);

    // Search bar
    ui.horizontal(|ui| {
        let edit_w = (ui.available_width()
            - if app.uninstaller_search.is_empty() {
                0.0
            } else {
                28.0
            })
        .max(120.0);
        let search_resp = ui.add_sized(
            [edit_w, 32.0],
            egui::TextEdit::singleline(&mut app.uninstaller_search)
                .font(font_regular(12.5))
                .hint_text(tr(
                    lang,
                    "Поиск программы, издателя, версии или типа (MSI / Inno / NSIS)...",
                    "Search app, publisher, version, or installer type (MSI / Inno / NSIS)...",
                ))
                .margin(Margin::symmetric(12, 7)),
        );
        if search_resp.hovered() {
            *next_hovered = Some(HoverInfo {
                title: tr(lang, "Фильтр списка", "Filter list").to_string(),
                description: tr(
                    lang,
                    "Мгновенно фильтрует список по названию программы, издателю, версии, архитектуре или типу установщика.",
                    "Instantly filters by app name, publisher, version, architecture, or installer type.",
                )
                .to_string(),
                warning: None,
                risk: RiskLevel::Safe,
                deletion_safety: None,
                cyber_verdict: None,
                detail: None,
            });
        }
        if !app.uninstaller_search.is_empty() {
            if ui
                .add_sized(
                    [24.0, 32.0],
                    egui::Button::new(
                        RichText::new("×")
                            .font(font_semibold(15.0))
                            .color(palette.text_muted),
                    )
                    .frame(false),
                )
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .clicked()
            {
                app.uninstaller_search.clear();
            }
        }
    });

    ui.add_space(10.0);

    // Filter + sort (ALL apps visible by default!)
    let local_q = app.uninstaller_search.trim().to_lowercase();
    let global_q = app.search_query.trim().to_lowercase();
    let mut visible: Vec<usize> = app
        .installed_apps
        .iter()
        .enumerate()
        .filter(|(_, item)| app_matches_query(item, &local_q) && app_matches_query(item, &global_q))
        .map(|(idx, _)| idx)
        .collect();

    let sort_col = app.app_sort_col;
    let sort_asc = app.app_sort_asc;
    visible.sort_by(|&a, &b| {
        let ia = &app.installed_apps[a];
        let ib = &app.installed_apps[b];
        let ord = match sort_col {
            AppSortCol::Name => ia.name.to_lowercase().cmp(&ib.name.to_lowercase()),
            AppSortCol::Publisher => ia
                .publisher
                .to_lowercase()
                .cmp(&ib.publisher.to_lowercase())
                .then_with(|| ia.name.to_lowercase().cmp(&ib.name.to_lowercase())),
            AppSortCol::Type => ia
                .installer_kind
                .sort_rank()
                .cmp(&ib.installer_kind.sort_rank())
                .then_with(|| ia.name.to_lowercase().cmp(&ib.name.to_lowercase())),
            AppSortCol::Size => ia
                .size_bytes
                .cmp(&ib.size_bytes)
                .then_with(|| ia.name.to_lowercase().cmp(&ib.name.to_lowercase())),
            AppSortCol::Date => ia
                .install_date_raw
                .cmp(&ib.install_date_raw)
                .then_with(|| ia.name.to_lowercase().cmp(&ib.name.to_lowercase())),
        };
        if sort_asc {
            ord
        } else {
            ord.reverse()
        }
    });

    let (display_rows, leftover_indices, sys_indices, user_indices) = build_display_rows(
        &app.installed_apps,
        &visible,
        app.group_leftovers_top,
        app.group_system_top,
        lang,
    );

    let stack_bottom = ui.available_width() < 700.0;
    let bottom_bar_h = if stack_bottom { 86.0 } else { 56.0 };
    let table_card_h = (ui.available_height() - bottom_bar_h).max(140.0);
    let mut actions: Vec<AppRowAction> = Vec::new();

    egui::Frame::new()
        .fill(palette.bg_card)
        .stroke(Stroke::new(1.0_f32, palette.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            let table_w = ui.available_width();
            let hdr_h = if app.app_view_mode == AppViewMode::Grid {
                0.0
            } else {
                28.0
            };
            let body_h = (table_card_h - hdr_h - 24.0).max(80.0);

            let ucols = compute_uninstaller_columns(table_w);
            let chk_w = ucols.chk_w;
            let _act_w = ucols.act_w;
            let type_w = ucols.type_w;
            let size_w = ucols.size_w;
            let date_w = ucols.date_w;
            let name_w = ucols.name_w;
            let pub_w = ucols.pub_w;

            // Column headers (Standard & Large views)
            if hdr_h > 0.0 {
                let (hdr_rect, _) =
                    ui.allocate_exact_size(egui::vec2(table_w, hdr_h), egui::Sense::hover());
                ui.painter().line_segment(
                    [
                        egui::pos2(hdr_rect.left(), hdr_rect.bottom()),
                        egui::pos2(hdr_rect.right(), hdr_rect.bottom()),
                    ],
                    Stroke::new(1.0_f32, palette.border_subtle),
                );
                let mut cols: Vec<(AppSortCol, f32, f32, &str, &str, bool)> = vec![(
                    AppSortCol::Name,
                    hdr_rect.left() + ucols.x_name,
                    name_w,
                    tr(lang, "Программа", "Application"),
                    tr(lang, "Сортировать по названию программы.", "Sort by app name."),
                    false,
                )];
                if ucols.show_publisher {
                    cols.push((
                        AppSortCol::Publisher,
                        hdr_rect.left() + ucols.x_pub,
                        pub_w,
                        tr(lang, "Издатель", "Publisher"),
                        tr(lang, "Сортировать по издателю.", "Sort by publisher."),
                        false,
                    ));
                }
                if ucols.show_type {
                    cols.push((
                        AppSortCol::Type,
                        hdr_rect.left() + ucols.x_type,
                        type_w,
                        tr(lang, "Тип", "Type"),
                        tr(lang, "Сортировать по типу установщика.", "Sort by installer type."),
                        false,
                    ));
                }
                cols.push((
                    AppSortCol::Size,
                    hdr_rect.left() + ucols.x_size,
                    size_w,
                    tr(lang, "Размер", "Size"),
                    tr(lang, "Сортировать по размеру программы.", "Sort by app size."),
                    true,
                ));
                if ucols.show_date {
                    cols.push((
                        AppSortCol::Date,
                        hdr_rect.left() + ucols.x_date,
                        date_w,
                        tr(lang, "Дата", "Date"),
                        tr(lang, "Сортировать по дате установки.", "Sort by install date."),
                        true,
                    ));
                }
                for (col_id, x, w, title, desc, right_align) in cols {
                    let c_rect = Rect::from_min_size(egui::pos2(x, hdr_rect.top()), egui::vec2(w, hdr_h));
                    let c_resp = ui
                        .interact(
                            c_rect,
                            ui.make_persistent_id(("app_sort_hdr", col_id as u8)),
                            egui::Sense::click(),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                    let active = app.app_sort_col == col_id;
                    let arrow = if active { if app.app_sort_asc { " ▲" } else { " ▼" } } else { "" };
                    let col = if active || c_resp.hovered() { palette.accent_hover } else { palette.text_muted };
                    let g = layout_single_line_ellipsis(
                        ui.painter(),
                        &format!("{title}{arrow}"),
                        font_semibold(11.5),
                        col,
                        (w - 10.0).max(20.0),
                    );
                    let gx = if right_align {
                        c_rect.right() - 8.0 - g.size().x
                    } else {
                        c_rect.left() + 8.0
                    };
                    ui.painter().galley(egui::pos2(gx, c_rect.center().y - g.size().y * 0.5), g, col);
                    if c_resp.hovered() {
                        *next_hovered = Some(HoverInfo {
                            title: title.to_string(),
                            description: desc.to_string(),
                            warning: None,
                            risk: RiskLevel::Safe,
                            deletion_safety: None,
                            cyber_verdict: None,
                            detail: None,
                        });
                    }
                    if c_resp.clicked() {
                        if app.app_sort_col == col_id {
                            app.app_sort_asc = !app.app_sort_asc;
                        } else {
                            app.app_sort_col = col_id;
                            app.app_sort_asc = !matches!(col_id, AppSortCol::Size | AppSortCol::Date);
                        }
                    }
                }
            }

            if app.is_loading_apps && app.installed_apps.is_empty() {
                ui.allocate_ui_with_layout(
                    egui::vec2(table_w, body_h),
                    egui::Layout::centered_and_justified(egui::Direction::TopDown),
                    |ui| {
                        ui.label(
                            RichText::new(tr(
                                lang,
                                "Читаем установленные программы из реестра...",
                                "Reading installed applications from registry...",
                            ))
                            .font(font_regular(13.0))
                            .color(palette.text_muted),
                        );
                    },
                );
                return;
            }

            if visible.is_empty() {
                ui.allocate_ui_with_layout(
                    egui::vec2(table_w, body_h),
                    egui::Layout::centered_and_justified(egui::Direction::TopDown),
                    |ui| {
                        ui.label(
                            RichText::new(tr(
                                lang,
                                "Программы по этому запросу не найдены.",
                                "No matching applications found.",
                            ))
                            .font(font_regular(13.0))
                            .color(palette.text_muted),
                        );
                    },
                );
                return;
            }

            let alt_fill = if palette.is_dark {
                Color32::from_rgba_unmultiplied(255, 255, 255, 6)
            } else {
                Color32::from_rgba_unmultiplied(0, 0, 0, 7)
            };

            if app.app_view_mode == AppViewMode::Grid {
                egui::ScrollArea::vertical()
                    .id_salt("uninstaller_grid_scroll")
                    .max_height(body_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let gap = 8.0_f32;
                        let usable_w = ui.available_width();
                        let cols = ((usable_w + gap) / 215.0).floor().clamp(1.0, 5.0) as usize;
                        let card_w = ((usable_w - gap * (cols as f32 - 1.0)) / cols as f32).max(150.0);
                        let card_h = 92.0_f32;

                        let sections: Vec<(&'static str, Vec<usize>)> =
                            if !app.group_leftovers_top && !app.group_system_top {
                                vec![("", visible.clone())]
                            } else {
                                let mut s: Vec<(&'static str, Vec<usize>)> = Vec::new();
                                if app.group_leftovers_top && !leftover_indices.is_empty() {
                                    s.push((
                                        tr(lang, "Следы удалённых программ", "Leftover traces of removed apps"),
                                        leftover_indices.clone(),
                                    ));
                                }
                                let rem: Vec<usize> = visible
                                    .iter()
                                    .copied()
                                    .filter(|&idx| !(app.group_leftovers_top && app.installed_apps[idx].is_leftover_only))
                                    .collect();
                                if app.group_system_top && !sys_indices.is_empty() {
                                    s.push((
                                        tr(lang, "Системные компоненты и обновления", "System components & updates"),
                                        sys_indices.clone(),
                                    ));
                                    let non_sys: Vec<usize> = rem
                                        .iter()
                                        .copied()
                                        .filter(|&idx| !app.installed_apps[idx].is_system_component)
                                        .collect();
                                    if !non_sys.is_empty() {
                                        s.push((
                                            tr(lang, "Пользовательские программы", "Installed applications"),
                                            non_sys,
                                        ));
                                    }
                                } else if !rem.is_empty() {
                                    let lbl = if app.group_leftovers_top && !leftover_indices.is_empty() {
                                        tr(lang, "Установленные программы", "Installed applications")
                                    } else {
                                        ""
                                    };
                                    s.push((lbl, rem));
                                }
                                s
                            };
                        let _ = user_indices;

                        for (sec_label, slice) in sections {
                            if !sec_label.is_empty() {
                                paint_section_divider(ui, sec_label, slice.len(), palette);
                                ui.add_space(4.0);
                            }
                            for chunk in slice.chunks(cols) {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = gap;
                                    for &idx in chunk {
                                        let item = &app.installed_apps[idx];
                                        let is_selected = app.selected_app_id.as_deref() == Some(item.id.as_str());
                                        let is_checked = app.selected_apps_for_removal.contains(&item.id);
                                        let folder_exists = item.install_location.as_ref().is_some_and(|p| p.exists());

                                        let (rect, resp) = ui.allocate_exact_size(
                                            egui::vec2(card_w, card_h),
                                            egui::Sense::click(),
                                        );
                                        let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);

                                        let chk_rect = Rect::from_center_size(
                                            egui::pos2(rect.right() - 18.0, rect.top() + 18.0),
                                            egui::vec2(22.0, 22.0),
                                        );
                                        let trc_rect = Rect::from_center_size(
                                            egui::pos2(rect.right() - 18.0, rect.bottom() - 16.0),
                                            egui::vec2(24.0, 24.0),
                                        );
                                        let fld_rect = Rect::from_center_size(
                                            egui::pos2(trc_rect.left() - 18.0, rect.bottom() - 16.0),
                                            egui::vec2(24.0, 24.0),
                                        );

                                        let chk_resp = ui
                                            .interact(chk_rect, ui.make_persistent_id(("gc_chk", &item.id)), egui::Sense::click())
                                            .on_hover_cursor(egui::CursorIcon::PointingHand);
                                        let fld_resp = ui.interact(
                                            fld_rect,
                                            ui.make_persistent_id(("gc_fld", &item.id)),
                                            if folder_exists { egui::Sense::click() } else { egui::Sense::hover() },
                                        );
                                        let fld_resp = if folder_exists {
                                            fld_resp.on_hover_cursor(egui::CursorIcon::PointingHand)
                                        } else {
                                            fld_resp
                                        };
                                        let trc_resp = ui
                                            .interact(trc_rect, ui.make_persistent_id(("gc_trc", &item.id)), egui::Sense::click())
                                            .on_hover_cursor(egui::CursorIcon::PointingHand);

                                        let hov_t = ui.ctx().animate_bool_with_time(
                                            ui.make_persistent_id(("gc_hov", &item.id)),
                                            resp.hovered() || chk_resp.hovered() || fld_resp.hovered() || trc_resp.hovered(),
                                            0.08,
                                        );
                                        let bg = lerp_color(
                                            if is_selected { palette.bg_row_selected } else { palette.bg_elevated },
                                            palette.bg_row_hover,
                                            hov_t * 0.75,
                                        );
                                        ui.painter().rect_filled(rect, CornerRadius::same(9), bg);
                                        let b_col = if is_checked || is_selected {
                                            palette.accent
                                        } else if item.is_leftover_only {
                                            Color32::from_rgba_unmultiplied(
                                                palette.warning.r(),
                                                palette.warning.g(),
                                                palette.warning.b(),
                                                125,
                                            )
                                        } else {
                                            palette.border_subtle
                                        };
                                        ui.painter().rect_stroke(rect, CornerRadius::same(9), Stroke::new(1.0_f32, b_col), StrokeKind::Inside);

                                        if item.is_leftover_only {
                                            let tri = vec![
                                                rect.left_top(),
                                                egui::pos2(rect.left() + 14.0, rect.top()),
                                                egui::pos2(rect.left(), rect.top() + 14.0),
                                            ];
                                            ui.painter().add(egui::Shape::convex_polygon(
                                                tri,
                                                palette.warning,
                                                Stroke::NONE,
                                            ));
                                        }

                                        let icon_rect = Rect::from_min_size(
                                            egui::pos2(rect.left() + 10.0, rect.top() + 11.0),
                                            egui::vec2(34.0, 34.0),
                                        );
                                        paint_app_icon_or_monogram(ui, icon_rect, &item.id, &item.name, &app.app_icon_textures);
                                        if item.is_leftover_only {
                                            icons::paint_leftover_corner_badge(
                                                ui.painter(),
                                                icon_rect.right_top(),
                                                bg,
                                                palette.warning,
                                            );
                                        }

                                        let name_max = (chk_rect.left() - icon_rect.right() - 10.0).max(40.0);
                                        let n_g = layout_single_line_ellipsis(
                                            ui.painter(),
                                            &item.name,
                                            font_semibold(12.2),
                                            if item.is_system_component { palette.text_secondary } else { palette.text_primary },
                                            name_max,
                                        );
                                        ui.painter().galley(egui::pos2(icon_rect.right() + 9.0, rect.top() + 12.0), n_g, palette.text_primary);

                                        let sub_txt = if item.publisher.is_empty() {
                                            item.arch_label.to_string()
                                        } else {
                                            item.publisher.clone()
                                        };
                                        let s_g = layout_single_line_ellipsis(
                                            ui.painter(),
                                            &sub_txt,
                                            font_regular(10.8),
                                            palette.text_muted,
                                            name_max,
                                        );
                                        ui.painter().galley(egui::pos2(icon_rect.right() + 9.0, rect.top() + 30.0), s_g, palette.text_muted);

                                        let size_str = if item.size_bytes == 0 {
                                            item.installer_kind.badge_label_for(lang).to_string()
                                        } else {
                                            format!(
                                                "{} • {}",
                                                item.installer_kind.badge_label_for(lang),
                                                format_bytes_lang(item.size_bytes, lang)
                                            )
                                        };
                                        let sz_g = layout_single_line_ellipsis(
                                            ui.painter(),
                                            &size_str,
                                            font_regular(10.8),
                                            palette.text_secondary,
                                            (fld_rect.left() - rect.left() - 14.0).max(40.0),
                                        );
                                        ui.painter().galley(egui::pos2(rect.left() + 10.0, rect.bottom() - 22.0), sz_g, palette.text_secondary);

                                        icons::paint_checkbox(ui.painter(), chk_rect.center(), is_checked, true, if chk_resp.hovered() { 1.0 } else { 0.0 }, palette);
                                        let fcol = if !folder_exists {
                                            Color32::from_rgba_unmultiplied(palette.text_muted.r(), palette.text_muted.g(), palette.text_muted.b(), 75)
                                        } else if fld_resp.hovered() { palette.accent_hover } else { palette.text_muted };
                                        icons::paint_folder_icon(ui.painter(), fld_rect.center(), 13.0, fcol);
                                        let tcol = if trc_resp.hovered() { palette.accent_hover } else { palette.text_muted };
                                        icons::paint_registry_icon(ui.painter(), trc_rect.center(), 13.0, tcol);

                                        set_action_hover(fld_resp.hovered(), trc_resp.hovered(), chk_resp.hovered(), resp.hovered(), folder_exists, item, lang, next_hovered);

                                        if chk_resp.clicked() {
                                            actions.push(AppRowAction::ToggleCheck(item.id.clone()));
                                            actions.push(AppRowAction::Select(item.id.clone()));
                                        } else if folder_exists && fld_resp.clicked() {
                                            actions.push(AppRowAction::OpenFolder(item.id.clone()));
                                            actions.push(AppRowAction::Select(item.id.clone()));
                                        } else if trc_resp.clicked() {
                                            actions.push(AppRowAction::OpenTraces(item.id.clone()));
                                            actions.push(AppRowAction::Select(item.id.clone()));
                                        } else if resp.clicked() {
                                            actions.push(AppRowAction::Select(item.id.clone()));
                                        }

                                        paint_app_context_menu(&resp, item, folder_exists, lang, ui.ctx(), &mut actions);
                                    }
                                });
                                ui.add_space(gap);
                            }
                        }
                    });
            } else {
                let is_large = app.app_view_mode == AppViewMode::Large;
                let row_h = if is_large { 54.0 } else { 36.0 };
                let x_off_name = chk_w;
                let x_off_pub = x_off_name + name_w;
                let x_off_type = x_off_pub + pub_w;
                let x_off_size = x_off_type + type_w;
                let x_off_date = x_off_size + size_w;

                egui::ScrollArea::vertical()
                    .id_salt(("uninstaller_apps_scroll", is_large))
                    .max_height(body_h)
                    .auto_shrink([false, false])
                    .show_rows(ui, row_h, display_rows.len(), |ui, row_range| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        for vis_idx in row_range {
                            let drow = &display_rows[vis_idx];
                            if drow.is_header {
                                paint_section_divider(ui, drow.header_label, drow.header_count, palette);
                                continue;
                            }
                            let item = &app.installed_apps[drow.app_idx];
                            let is_selected = app.selected_app_id.as_deref() == Some(item.id.as_str());
                            let is_checked = app.selected_apps_for_removal.contains(&item.id);
                            let rw = ui.available_width();
                            let (row_rect, row_resp) =
                                ui.allocate_exact_size(egui::vec2(rw, row_h), egui::Sense::click());
                            let row_resp = row_resp.on_hover_cursor(egui::CursorIcon::PointingHand);

                            let folder_exists = item.install_location.as_ref().is_some_and(|p| p.exists());
                            let chk_rect = Rect::from_center_size(
                                egui::pos2(row_rect.left() + 16.0, row_rect.center().y),
                                egui::vec2(24.0, 24.0),
                            );
                            let trc_rect = Rect::from_center_size(
                                egui::pos2(row_rect.right() - 18.0, row_rect.center().y),
                                egui::vec2(26.0, 26.0),
                            );
                            let fld_rect = Rect::from_center_size(
                                egui::pos2(trc_rect.left() - 18.0, row_rect.center().y),
                                egui::vec2(26.0, 26.0),
                            );

                            let chk_resp = ui
                                .interact(chk_rect, ui.make_persistent_id(("un_chk", &item.id)), egui::Sense::click())
                                .on_hover_cursor(egui::CursorIcon::PointingHand);
                            let fld_resp = ui.interact(
                                fld_rect,
                                ui.make_persistent_id(("un_fld", &item.id)),
                                if folder_exists { egui::Sense::click() } else { egui::Sense::hover() },
                            );
                            let fld_resp = if folder_exists {
                                fld_resp.on_hover_cursor(egui::CursorIcon::PointingHand)
                            } else {
                                fld_resp
                            };
                            let trc_resp = ui
                                .interact(trc_rect, ui.make_persistent_id(("un_trc", &item.id)), egui::Sense::click())
                                .on_hover_cursor(egui::CursorIcon::PointingHand);

                            let any_hov = row_resp.hovered() || chk_resp.hovered() || fld_resp.hovered() || trc_resp.hovered();
                            let hov_t = ui.ctx().animate_bool_with_time(
                                ui.make_persistent_id(("un_row_hov", &item.id)),
                                any_hov,
                                0.08,
                            );

                            let base_bg = if is_selected {
                                palette.bg_row_selected
                            } else if vis_idx % 2 == 1 {
                                alt_fill
                            } else {
                                Color32::TRANSPARENT
                            };
                            let bg = lerp_color(base_bg, palette.bg_row_hover, hov_t * 0.9);
                            if bg.a() > 0 {
                                ui.painter().rect_filled(row_rect, CornerRadius::same(6), bg);
                            }
                            if is_selected {
                                let bc = Color32::from_rgba_unmultiplied(palette.accent.r(), palette.accent.g(), palette.accent.b(), 85);
                                ui.painter().rect_stroke(row_rect, CornerRadius::same(6), Stroke::new(1.0_f32, bc), StrokeKind::Inside);
                            }

                            // Checkbox
                            icons::paint_checkbox(
                                ui.painter(),
                                chk_rect.center(),
                                is_checked,
                                true,
                                if chk_resp.hovered() { 1.0 } else { 0.0 },
                                palette,
                            );

                            // Real extracted app icon + Name
                            let icon_sz = if is_large { 32.0 } else { 20.0 };
                            let icon_rect = Rect::from_center_size(
                                egui::pos2(row_rect.left() + x_off_name + 10.0 + icon_sz * 0.5, row_rect.center().y),
                                egui::vec2(icon_sz, icon_sz),
                            );
                            paint_app_icon_or_monogram(ui, icon_rect, &item.id, &item.name, &app.app_icon_textures);
                            if item.is_leftover_only {
                                icons::paint_leftover_corner_badge(
                                    ui.painter(),
                                    icon_rect.right_top(),
                                    palette.bg_card,
                                    palette.warning,
                                );
                            }

                            let text_x = icon_rect.right() + 9.0;
                            let name_avail_w = ((row_rect.left() + x_off_pub) - text_x - 8.0).max(40.0);
                            let name_display = format_display_name(item);
                            let name_col = if item.is_system_component {
                                palette.text_secondary
                            } else {
                                palette.text_primary
                            };
                            let name_g = layout_single_line_ellipsis(
                                ui.painter(),
                                &name_display,
                                if item.is_system_component { font_regular(12.5) } else { font_semibold(12.5) },
                                name_col,
                                name_avail_w,
                            );
                            if is_large {
                                ui.painter().galley(egui::pos2(text_x, row_rect.top() + 9.0), name_g, name_col);
                                let sub_loc = item
                                    .install_location
                                    .as_ref()
                                    .map(|p| p.to_string_lossy().into_owned())
                                    .unwrap_or_else(|| item.regedit_path.clone());
                                let sub_g = layout_single_line_ellipsis(
                                    ui.painter(),
                                    &sub_loc,
                                    font_regular(10.8),
                                    palette.text_muted,
                                    name_avail_w,
                                );
                                ui.painter().galley(egui::pos2(text_x, row_rect.top() + 29.0), sub_g, palette.text_muted);
                            } else {
                                ui.painter().galley(egui::pos2(text_x, row_rect.center().y - name_g.size().y * 0.5), name_g, name_col);
                            }

                            // Publisher (hidden on narrow windows)
                            if ucols.show_publisher {
                                let pub_str = if item.publisher.is_empty() { "—" } else { item.publisher.as_str() };
                                let pub_g = layout_single_line_ellipsis(ui.painter(), pub_str, font_regular(11.8), palette.text_secondary, (pub_w - 12.0).max(30.0));
                                ui.painter().galley(egui::pos2(row_rect.left() + x_off_pub + 8.0, row_rect.center().y - pub_g.size().y * 0.5), pub_g, palette.text_secondary);
                            }

                            // Type badge (hidden on narrow windows)
                            if ucols.show_type {
                                let badge_rect = Rect::from_min_size(
                                    egui::pos2(row_rect.left() + x_off_type + 6.0, row_rect.center().y - 10.0),
                                    egui::vec2((type_w - 12.0).clamp(42.0, 62.0), 20.0),
                                );
                                let badge_tint = if item.is_system_component || item.is_leftover_only {
                                    palette.warning
                                } else {
                                    palette.accent
                                };
                                ui.painter().rect_filled(
                                    badge_rect,
                                    CornerRadius::same(5),
                                    Color32::from_rgba_unmultiplied(badge_tint.r(), badge_tint.g(), badge_tint.b(), if palette.is_dark { 30 } else { 22 }),
                                );
                                ui.painter().text(
                                    badge_rect.center(),
                                    egui::Align2::CENTER_CENTER,
                                    item.installer_kind.badge_label_for(lang),
                                    font_semibold(10.5),
                                    if item.is_system_component || item.is_leftover_only {
                                        palette.warning
                                    } else {
                                        palette.accent_hover
                                    },
                                );
                            }

                            // Size
                            let size_str = if item.size_bytes == 0 {
                                "—".to_string()
                            } else if item.size_estimated {
                                format!("~{}", format_bytes_lang(item.size_bytes, lang))
                            } else {
                                format_bytes_lang(item.size_bytes, lang)
                            };
                            let sz_g = layout_single_line_ellipsis(
                                ui.painter(),
                                &size_str,
                                font_regular(11.8),
                                if item.size_bytes == 0 { palette.text_muted } else { palette.text_secondary },
                                (size_w - 10.0).max(30.0),
                            );
                            ui.painter().galley(
                                egui::pos2(row_rect.left() + x_off_size + size_w - 8.0 - sz_g.size().x, row_rect.center().y - sz_g.size().y * 0.5),
                                sz_g,
                                palette.text_secondary,
                            );

                            // Date (hidden on narrow windows)
                            if ucols.show_date {
                                let dt_g = layout_single_line_ellipsis(ui.painter(), &item.install_date_display, font_regular(11.5), palette.text_muted, (date_w - 10.0).max(30.0));
                                ui.painter().galley(
                                    egui::pos2(row_rect.left() + x_off_date + date_w - 8.0 - dt_g.size().x, row_rect.center().y - dt_g.size().y * 0.5),
                                    dt_g,
                                    palette.text_muted,
                                );
                            }

                            // Folder + Traces cube icons
                            let fcol = if !folder_exists {
                                Color32::from_rgba_unmultiplied(palette.text_muted.r(), palette.text_muted.g(), palette.text_muted.b(), 75)
                            } else if fld_resp.hovered() {
                                palette.accent_hover
                            } else {
                                palette.text_muted
                            };
                            if folder_exists && fld_resp.hovered() {
                                ui.painter().rect_filled(fld_rect, CornerRadius::same(6), palette.bg_elevated);
                            }
                            icons::paint_folder_icon(ui.painter(), fld_rect.center(), 13.5, fcol);

                            let tcol = if trc_resp.hovered() { palette.accent_hover } else { palette.text_muted };
                            if trc_resp.hovered() {
                                ui.painter().rect_filled(trc_rect, CornerRadius::same(6), palette.bg_elevated);
                            }
                            icons::paint_registry_icon(ui.painter(), trc_rect.center(), 13.5, tcol);

                            set_action_hover(fld_resp.hovered(), trc_resp.hovered(), chk_resp.hovered(), row_resp.hovered(), folder_exists, item, lang, next_hovered);

                            if chk_resp.clicked() {
                                actions.push(AppRowAction::ToggleCheck(item.id.clone()));
                                actions.push(AppRowAction::Select(item.id.clone()));
                            } else if folder_exists && fld_resp.clicked() {
                                actions.push(AppRowAction::OpenFolder(item.id.clone()));
                                actions.push(AppRowAction::Select(item.id.clone()));
                            } else if trc_resp.clicked() {
                                actions.push(AppRowAction::OpenTraces(item.id.clone()));
                                actions.push(AppRowAction::Select(item.id.clone()));
                            } else if row_resp.clicked() {
                                actions.push(AppRowAction::Select(item.id.clone()));
                            }

                            paint_app_context_menu(&row_resp, item, folder_exists, lang, ui.ctx(), &mut actions);
                        }
                    });
            }
        });

    // Apply collected row actions cleanly outside borrow
    for act in actions {
        match act {
            AppRowAction::Select(id) => {
                let changed = app.selected_app_id.as_deref() != Some(id.as_str());
                app.selected_app_id = Some(id.clone());
                if changed && !app.app_traces_cache.contains_key(&id) {
                    app.request_app_traces(&id, false, false, ui.ctx());
                }
            }
            AppRowAction::ToggleCheck(id) => {
                if !app.selected_apps_for_removal.remove(&id) {
                    app.selected_apps_for_removal.insert(id);
                }
            }
            AppRowAction::OpenFolder(id) => {
                if let Some(p) = app
                    .installed_apps
                    .iter()
                    .find(|a| a.id == id)
                    .and_then(|a| a.install_location.clone())
                {
                    if let Err(err) = open_folder_in_explorer(&p) {
                        app.push_toast(false, err);
                    }
                }
            }
            AppRowAction::OpenTraces(id) => {
                app.selected_app_id = Some(id.clone());
                app.request_app_traces(&id, true, false, ui.ctx());
            }
            AppRowAction::RequestUninstallSingle(id) => {
                if let Some(item) = app.installed_apps.iter().find(|a| a.id == id).cloned() {
                    let fast_auto = app.uninstall_fast_silent && !app.uninstall_force_mode;
                    if item.is_leftover_only {
                        app.request_leftover_cleanup_prompt(item, ui.ctx());
                    } else if fast_auto {
                        app.start_uninstall_apps(vec![item], ui.ctx());
                    } else {
                        app.pending_uninstall_confirm = Some(vec![item]);
                    }
                }
            }
            AppRowAction::Toast(ok, msg) => {
                app.push_toast(ok, msg);
            }
        }
    }

    // Redesigned bottom control bar (Item #7 / Screen 3):
    // Uninstall mode switcher ("Стандартный" / "Принудительный" + "Ускорить" / "Без следов")
    // AND live trace counters ("Реестр: X | Диски: Y | Показать следы")
    ui.add_space(10.0);
    let selected_id = app.selected_app_id.clone();
    if let Some(ref sid) = selected_id {
        if !app.app_traces_cache.contains_key(sid) && !app.traces_loading_ids.contains(sid) {
            app.request_app_traces(sid, false, false, ui.ctx());
        }
    }

    let mut toggle_mode: Option<bool> = None;
    let mut toggle_fast = false;
    let mut toggle_skip = false;
    let mut open_traces_sid: Option<String> = None;
    egui::Frame::new()
        .fill(palette.bg_card)
        .stroke(Stroke::new(1.0_f32, palette.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let mut draw_modes = |ui: &mut egui::Ui, next_hovered: &mut Option<HoverInfo>| {
                let modes = [
                    (false, tr(lang, "Стандартный", "Standard"), tr(lang, "Штатный деинсталлятор программы через Windows Job Object (ждёт закрытия всех дочерних процессов), затем безопасный поиск следов.", "Runs the app's native uninstaller inside a Windows Job Object, then scans leftovers.")),
                    (true, tr(lang, "Принудительный", "Force"), tr(lang, "Принудительное удаление: без стандартного деинсталлятора. Сразу сканирует следы программы и открывает план очистки.", "Force remove: without running the native uninstaller. Scans traces directly for review.")),
                ];
                for (is_force, label, desc) in modes {
                    let active = app.uninstall_force_mode == is_force;
                    let fill = if active {
                        if is_force {
                            Color32::from_rgba_unmultiplied(palette.danger.r(), palette.danger.g(), palette.danger.b(), if palette.is_dark { 46 } else { 32 })
                        } else {
                            Color32::from_rgba_unmultiplied(palette.accent.r(), palette.accent.g(), palette.accent.b(), if palette.is_dark { 46 } else { 32 })
                        }
                    } else {
                        palette.bg_elevated
                    };
                    let border = if active {
                        if is_force { palette.danger } else { palette.accent }
                    } else {
                        palette.border_subtle
                    };
                    let txt_c = if active {
                        if is_force { palette.danger } else { palette.accent_hover }
                    } else {
                        palette.text_secondary
                    };
                    let r = ui
                        .add(
                            egui::Button::new(RichText::new(label).font(font_semibold(12.0)).color(txt_c))
                                .fill(fill)
                                .stroke(Stroke::new(1.0_f32, border))
                                .corner_radius(CornerRadius::same(7))
                                .min_size(egui::vec2(0.0, 28.0)),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                    if r.hovered() {
                        *next_hovered = Some(HoverInfo {
                            title: label.to_string(),
                            description: desc.to_string(),
                            warning: is_force.then(|| tr(lang, "Не запускает штатный деинсталлятор — используйте, если он сломан или зависает.", "Skips native uninstaller — use only if it is broken.").to_string()),
                            risk: if is_force { RiskLevel::Danger } else { RiskLevel::Safe },
                            deletion_safety: None,
                            cyber_verdict: None,
                            detail: None,
                        });
                    }
                    if r.clicked() {
                        toggle_mode = Some(is_force);
                    }
                }
                if !app.uninstall_force_mode {
                    for (flag_idx, active, label, desc, warn, risk) in [
                        (
                            0u8,
                            app.uninstall_fast_silent,
                            tr(lang, "Ускорить", "Fast"),
                            tr(
                                lang,
                                "Автоудаление без подтверждений: пропускает диалоги программы, автоматически прокликивает окна деинсталлятора (включая «Да / Удалить / Далее / Готово») и сразу очищает все следы (файлы в Корзину, бэкап реестра во встроенном хранилище). В связке с «Без следов» хвосты автоматически переносятся в раздел «Следы».",
                                "Hands-free removal without confirmations: runs quietly, auto-clicks uninstaller dialogs (Yes / Uninstall / Next / Finish), and cleans all traces automatically (files to Recycle Bin, embedded registry backup). Combined with 'No traces', leftovers move to 'Traces'.",
                            ),
                            Some(tr(
                                lang,
                                "Удаление начинается сразу после нажатия кнопки «Удалить». Запросы на перезагрузку автоматически отклоняются.",
                                "Removal starts immediately when clicking Uninstall. Reboot prompts are automatically declined.",
                            )),
                            RiskLevel::Caution,
                        ),
                        (
                            1u8,
                            app.uninstall_skip_traces,
                            tr(lang, "Без следов", "No traces"),
                            tr(
                                lang,
                                "Только штатный деинсталлятор без удаления хвостов. Оставшиеся следы автоматически переносятся в раздел «Следы» со значком на углу — их можно будет очистить позже.",
                                "Runs only the native uninstaller without deleting leftovers. Remaining traces are automatically moved to 'Traces' with a corner badge for later cleanup.",
                            ),
                            None,
                            RiskLevel::Safe,
                        ),
                    ] {
                        let r = ui
                            .add(
                                egui::Button::new(
                                    RichText::new(label)
                                        .font(font_regular(11.5))
                                        .color(if active { palette.accent_hover } else { palette.text_muted }),
                                )
                                .fill(if active {
                                    Color32::from_rgba_unmultiplied(palette.accent.r(), palette.accent.g(), palette.accent.b(), 28)
                                } else {
                                    Color32::TRANSPARENT
                                })
                                .stroke(Stroke::new(1.0_f32, if active { palette.accent } else { palette.border_subtle }))
                                .corner_radius(CornerRadius::same(7))
                                .min_size(egui::vec2(0.0, 26.0)),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand);
                        if r.hovered() {
                            *next_hovered = Some(HoverInfo {
                                title: label.to_string(),
                                description: desc.to_string(),
                                warning: warn.map(String::from),
                                risk,
                                deletion_safety: None,
                                cyber_verdict: None,
                                detail: None,
                            });
                        }
                        if r.clicked() {
                            if flag_idx == 0 {
                                toggle_fast = true;
                            } else {
                                toggle_skip = true;
                            }
                        }
                    }
                }
            };

            let mut draw_traces_status = |ui: &mut egui::Ui, next_hovered: &mut Option<HoverInfo>, rtl: bool| {
                if let Some(ref sid) = selected_id {
                    let is_loading = app.traces_loading_ids.contains(sid);
                    let cached_counts = app
                        .app_traces_cache
                        .get(sid)
                        .map(|rep| (rep.registry_count, rep.disk_count));

                    let mut draw_link = |ui: &mut egui::Ui, next_hovered: &mut Option<HoverInfo>| {
                        let link_btn = ui
                            .add(
                                egui::Button::new(
                                    RichText::new(tr(lang, "Показать следы", "Show traces"))
                                        .font(font_semibold(12.0))
                                        .color(palette.accent_hover),
                                )
                                .frame(false),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand);
                        if link_btn.hovered() {
                            *next_hovered = Some(HoverInfo {
                                title: tr(lang, "Показать следы", "Show traces").to_string(),
                                description: tr(
                                    lang,
                                    "Открывает дерево ключей реестра и список файлов/служб/задач выбранной программы.",
                                    "Opens the registry tree and files/services/tasks list for the selected app.",
                                )
                                .to_string(),
                                warning: None,
                                risk: RiskLevel::Safe,
                                deletion_safety: None,
                                cyber_verdict: None,
                                detail: None,
                            });
                        }
                        if link_btn.clicked() {
                            open_traces_sid = Some(sid.clone());
                        }
                    };

                    if rtl {
                        draw_link(ui, next_hovered);
                        ui.add_space(6.0);
                        ui.label(RichText::new("|").color(palette.border));
                        ui.add_space(6.0);
                        if is_loading && cached_counts.is_none() {
                            ui.label(
                                RichText::new(tr(lang, "Поиск следов...", "Scanning traces..."))
                                    .font(font_regular(11.5))
                                    .color(palette.text_muted),
                            );
                        } else if let Some((reg_c, disk_c)) = cached_counts {
                            let d_txt = match lang {
                                Language::Ru => format!("Диски: {disk_c}"),
                                Language::En => format!("Disk: {disk_c}"),
                            };
                            ui.label(RichText::new(d_txt).font(font_semibold(11.8)).color(palette.text_primary));
                            let (fi_r, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                            icons::paint_folder_icon(ui.painter(), fi_r.center(), 12.5, palette.warning);
                            ui.add_space(4.0);
                            ui.label(RichText::new("|").color(palette.border));
                            ui.add_space(4.0);
                            let r_txt = match lang {
                                Language::Ru => format!("Реестр: {reg_c}"),
                                Language::En => format!("Registry: {reg_c}"),
                            };
                            ui.label(RichText::new(r_txt).font(font_semibold(11.8)).color(palette.text_primary));
                            let (ri_r, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                            icons::paint_registry_icon(ui.painter(), ri_r.center(), 12.5, palette.accent_hover);
                        }
                    } else {
                        if is_loading && cached_counts.is_none() {
                            ui.label(
                                RichText::new(tr(lang, "Поиск следов...", "Scanning traces..."))
                                    .font(font_regular(11.5))
                                    .color(palette.text_muted),
                            );
                        } else if let Some((reg_c, disk_c)) = cached_counts {
                            let r_txt = match lang {
                                Language::Ru => format!("Реестр: {reg_c}"),
                                Language::En => format!("Registry: {reg_c}"),
                            };
                            let (ri_r, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                            icons::paint_registry_icon(ui.painter(), ri_r.center(), 12.5, palette.accent_hover);
                            ui.label(RichText::new(r_txt).font(font_semibold(11.8)).color(palette.text_primary));
                            ui.label(RichText::new("|").color(palette.border));
                            let d_txt = match lang {
                                Language::Ru => format!("Диски: {disk_c}"),
                                Language::En => format!("Disk: {disk_c}"),
                            };
                            let (fi_r, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                            icons::paint_folder_icon(ui.painter(), fi_r.center(), 12.5, palette.warning);
                            ui.label(RichText::new(d_txt).font(font_semibold(11.8)).color(palette.text_primary));
                            ui.label(RichText::new("|").color(palette.border));
                        }
                        draw_link(ui, next_hovered);
                    }
                } else {
                    ui.label(
                        RichText::new(tr(
                            lang,
                            "Выберите программу для просмотра следов",
                            "Select an app to view its traces",
                        ))
                        .font(font_regular(11.5))
                        .color(palette.text_muted),
                    );
                }
            };

            if stack_bottom {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.spacing_mut().item_spacing.y = 5.0;
                    draw_modes(ui, next_hovered);
                });
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.spacing_mut().item_spacing.y = 4.0;
                    draw_traces_status(ui, next_hovered, false);
                });
            } else {
                ui.horizontal(|ui| {
                    draw_modes(ui, next_hovered);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        draw_traces_status(ui, next_hovered, true);
                    });
                });
            }
        });
    if let Some(m) = toggle_mode {
        app.uninstall_force_mode = m;
    }
    if toggle_fast {
        app.uninstall_fast_silent = !app.uninstall_fast_silent;
    }
    if toggle_skip {
        app.uninstall_skip_traces = !app.uninstall_skip_traces;
    }
    if let Some(sid) = open_traces_sid {
        app.request_app_traces(&sid, true, false, ui.ctx());
    }

    if next_hovered.is_none() {
        if let Some(ref sid) = app.selected_app_id {
            if let Some(sel) = app.installed_apps.iter().find(|a| a.id == *sid) {
                *next_hovered = Some(hover_info_for_app(sel, lang));
            }
        }
    }
}

#[derive(Default)]
struct RegTreeNode {
    full_path: String,
    label: String,
    children: BTreeMap<String, RegTreeNode>,
    trace_item_idx: Option<usize>,
    descendant_item_indices: Vec<usize>,
}

fn build_reg_tree(items: &[TraceItem]) -> BTreeMap<String, RegTreeNode> {
    let mut roots: BTreeMap<String, RegTreeNode> = BTreeMap::new();
    for (idx, item) in items.iter().enumerate() {
        if !item.is_registry() {
            continue;
        }
        let segs: Vec<&str> = item.path.split('\\').filter(|s| !s.is_empty()).collect();
        if segs.is_empty() {
            continue;
        }
        let mut cursor = &mut roots;
        let mut acc = String::new();
        for (depth, seg) in segs.iter().enumerate() {
            if depth > 0 {
                acc.push('\\');
            }
            acc.push_str(seg);
            let node = cursor
                .entry(seg.to_ascii_lowercase())
                .or_insert_with(|| RegTreeNode {
                    full_path: acc.clone(),
                    label: (*seg).to_string(),
                    ..Default::default()
                });
            node.descendant_item_indices.push(idx);
            if depth + 1 == segs.len() {
                node.trace_item_idx = Some(idx);
            }
            cursor = &mut node.children;
        }
    }
    roots
}

#[allow(clippy::too_many_arguments)]
fn draw_reg_tree_nodes(
    ui: &mut egui::Ui,
    nodes: &BTreeMap<String, RegTreeNode>,
    depth: usize,
    items: &[TraceItem],
    is_cleanup_plan: bool,
    expanded: &mut HashSet<String>,
    selected_node: &mut Option<String>,
    checked_ids: &mut HashSet<String>,
    palette: ThemePalette,
) {
    for node in nodes.values() {
        let has_children = !node.children.is_empty();
        let is_exp = expanded.contains(&node.full_path);
        let is_sel = selected_node.as_deref() == Some(node.full_path.as_str());
        let rw = ui.available_width();
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(rw, 24.0), egui::Sense::click());
        let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);

        if is_sel {
            ui.painter().rect_filled(rect, CornerRadius::same(5), palette.bg_row_selected);
        } else if resp.hovered() {
            ui.painter().rect_filled(rect, CornerRadius::same(5), palette.bg_row_hover);
        }

        let indent = rect.left() + 8.0 + (depth as f32) * 14.0;
        let chev_rect = Rect::from_center_size(egui::pos2(indent + 6.0, rect.center().y), egui::vec2(16.0, 20.0));
        let mut cursor_x = chev_rect.right() + 2.0;

        let chev_clicked = if has_children {
            let cr = ui
                .interact(chev_rect, ui.make_persistent_id(("tr_chev", &node.full_path)), egui::Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            icons::paint_chevron(ui.painter(), chev_rect.center(), is_exp, palette.text_muted);
            cr.clicked()
        } else {
            false
        };

        // Optional checkbox in cleanup plan mode
        let mut chk_clicked = false;
        if is_cleanup_plan && !node.descendant_item_indices.is_empty() {
            let c_rect = Rect::from_center_size(egui::pos2(cursor_x + 9.0, rect.center().y), egui::vec2(18.0, 18.0));
            let c_resp = ui
                .interact(c_rect, ui.make_persistent_id(("tr_chk", &node.full_path)), egui::Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            let all_checked = node
                .descendant_item_indices
                .iter()
                .all(|&i| checked_ids.contains(&items[i].id));
            icons::paint_checkbox(
                ui.painter(),
                c_rect.center(),
                all_checked,
                true,
                if c_resp.hovered() { 1.0 } else { 0.0 },
                palette,
            );
            chk_clicked = c_resp.clicked();
            if chk_clicked {
                if all_checked {
                    for &i in &node.descendant_item_indices {
                        checked_ids.remove(&items[i].id);
                    }
                } else {
                    for &i in &node.descendant_item_indices {
                        checked_ids.insert(items[i].id.clone());
                    }
                }
            }
            cursor_x = c_rect.right() + 6.0;
        }

        // Confidence dot for direct matched node
        if let Some(t_idx) = node.trace_item_idx {
            let dot_col = match items[t_idx].confidence {
                TraceConfidence::High => palette.success,
                TraceConfidence::Medium => palette.warning,
                TraceConfidence::Low => palette.text_muted,
            };
            ui.painter().circle_filled(egui::pos2(cursor_x + 4.0, rect.center().y), 3.0_f32, dot_col);
            cursor_x += 12.0;
        } else {
            icons::paint_registry_icon(ui.painter(), egui::pos2(cursor_x + 5.0, rect.center().y), 10.5, palette.text_muted);
            cursor_x += 14.0;
        }

        let lbl_col = if is_sel {
            palette.text_primary
        } else if node.trace_item_idx.is_some() {
            palette.text_secondary
        } else {
            palette.text_muted
        };
        let g = layout_single_line_ellipsis(
            ui.painter(),
            &node.label,
            if node.trace_item_idx.is_some() { font_semibold(11.8) } else { font_regular(11.8) },
            lbl_col,
            (rect.right() - cursor_x - 6.0).max(20.0),
        );
        ui.painter().galley(egui::pos2(cursor_x, rect.center().y - g.size().y * 0.5), g, lbl_col);

        if chev_clicked {
            if !expanded.remove(&node.full_path) {
                expanded.insert(node.full_path.clone());
            }
        } else if !chk_clicked && resp.clicked() {
            *selected_node = Some(node.full_path.clone());
            if has_children && !is_exp {
                expanded.insert(node.full_path.clone());
            }
        }

        if has_children && expanded.contains(&node.full_path) {
            draw_reg_tree_nodes(
                ui,
                &node.children,
                depth + 1,
                items,
                is_cleanup_plan,
                expanded,
                selected_node,
                checked_ids,
                palette,
            );
        }
    }
}

fn confidence_color(c: TraceConfidence, palette: ThemePalette) -> Color32 {
    match c {
        TraceConfidence::High => palette.success,
        TraceConfidence::Medium => palette.warning,
        TraceConfidence::Low => palette.text_muted,
    }
}

const MAX_LAZY_DIR_CHILDREN: usize = 400;

fn read_dir_children_cached(
    cache: &mut HashMap<String, Vec<FsChildEntry>>,
    dir: &Path,
) -> Vec<FsChildEntry> {
    let key = dir.to_string_lossy().to_ascii_lowercase();
    if let Some(existing) = cache.get(&key) {
        return existing.clone();
    }
    let mut entries = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            #[cfg(target_os = "windows")]
            {
                use std::os::windows::fs::MetadataExt;
                if (meta.file_attributes() & 0x0400) != 0 {
                    continue;
                }
            }
            let is_dir = meta.is_dir();
            let bytes = if is_dir { 0 } else { meta.len() };
            let name = entry.file_name().to_string_lossy().into_owned();
            entries.push(FsChildEntry {
                path: p,
                name,
                is_dir,
                bytes,
            });
        }
    }
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    cache.insert(key, entries.clone());
    entries
}

#[derive(Default)]
struct FsTreeNode {
    full_path: String,
    label: String,
    children: BTreeMap<String, FsTreeNode>,
    trace_item_idx: Option<usize>,
    descendant_item_indices: Vec<usize>,
}

fn build_fs_tree(items: &[TraceItem]) -> BTreeMap<String, FsTreeNode> {
    let mut roots: BTreeMap<String, FsTreeNode> = BTreeMap::new();
    for (idx, item) in items.iter().enumerate() {
        let segs: Vec<String> = match item.kind {
            TraceKind::Folder | TraceKind::File | TraceKind::Shortcut => item
                .path
                .split(['\\', '/'])
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect(),
            TraceKind::Service => vec!["Службы Windows".to_string(), item.path.clone()],
            TraceKind::ScheduledTask => {
                vec!["Задачи планировщика".to_string(), item.path.clone()]
            }
            _ => continue,
        };
        if segs.is_empty() {
            continue;
        }
        let mut cursor = &mut roots;
        let mut acc = String::new();
        for (depth, seg) in segs.iter().enumerate() {
            if depth > 0 {
                acc.push('\\');
            }
            acc.push_str(seg);
            let node = cursor
                .entry(seg.to_ascii_lowercase())
                .or_insert_with(|| FsTreeNode {
                    full_path: acc.clone(),
                    label: seg.clone(),
                    ..Default::default()
                });
            node.descendant_item_indices.push(idx);
            if depth + 1 == segs.len() {
                node.trace_item_idx = Some(idx);
            }
            cursor = &mut node.children;
        }
    }
    roots
}

#[allow(clippy::too_many_arguments)]
fn draw_lazy_fs_entries(
    ui: &mut egui::Ui,
    dir_path: &Path,
    depth: usize,
    expanded: &mut HashSet<String>,
    children_cache: &mut HashMap<String, Vec<FsChildEntry>>,
    lang: Language,
    palette: ThemePalette,
) {
    let children = read_dir_children_cached(children_cache, dir_path);
    let shown = children.len().min(MAX_LAZY_DIR_CHILDREN);
    for entry in children.iter().take(shown) {
        let full_str = entry.path.to_string_lossy().into_owned();
        let rw = ui.available_width();
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(rw, 22.0), egui::Sense::click());
        let resp = if entry.is_dir {
            resp.on_hover_cursor(egui::CursorIcon::PointingHand)
        } else {
            resp
        };
        if resp.hovered() {
            ui.painter()
                .rect_filled(rect, CornerRadius::same(4), palette.bg_row_hover);
        }

        let indent = rect.left() + 8.0 + (depth as f32) * 14.0;
        let chev_rect = Rect::from_center_size(
            egui::pos2(indent + 6.0, rect.center().y),
            egui::vec2(14.0, 18.0),
        );
        let is_exp = expanded.contains(&full_str);
        if entry.is_dir {
            icons::paint_chevron(ui.painter(), chev_rect.center(), is_exp, palette.text_muted);
        }
        let icon_x = chev_rect.right() + 7.0;
        if entry.is_dir {
            icons::paint_folder_icon(
                ui.painter(),
                egui::pos2(icon_x, rect.center().y),
                11.5,
                palette.warning,
            );
        } else {
            let dot = Rect::from_center_size(
                egui::pos2(icon_x, rect.center().y),
                egui::vec2(7.0, 9.0),
            );
            ui.painter()
                .rect_stroke(dot, CornerRadius::same(1), Stroke::new(1.0_f32, palette.text_muted), StrokeKind::Inside);
        }

        let right_txt = if entry.is_dir {
            String::new()
        } else {
            format_bytes_lang(entry.bytes, lang)
        };
        let right_w = if right_txt.is_empty() { 0.0 } else { 68.0 };
        if !right_txt.is_empty() {
            let rg = layout_single_line_ellipsis(
                ui.painter(),
                &right_txt,
                font_regular(10.5),
                palette.text_muted,
                right_w,
            );
            ui.painter().galley(
                egui::pos2(rect.right() - 8.0 - rg.size().x, rect.center().y - rg.size().y * 0.5),
                rg,
                palette.text_muted,
            );
        }

        let text_x = icon_x + 11.0;
        let g = layout_single_line_ellipsis(
            ui.painter(),
            &entry.name,
            font_regular(11.3),
            if entry.is_dir {
                palette.text_secondary
            } else {
                palette.text_muted
            },
            (rect.right() - text_x - right_w - 8.0).max(20.0),
        );
        ui.painter().galley(
            egui::pos2(text_x, rect.center().y - g.size().y * 0.5),
            g,
            palette.text_secondary,
        );

        if entry.is_dir && resp.clicked() {
            if !expanded.remove(&full_str) {
                expanded.insert(full_str.clone());
            }
        }
        if entry.is_dir && expanded.contains(&full_str) && depth < 10 {
            draw_lazy_fs_entries(
                ui,
                &entry.path,
                depth + 1,
                expanded,
                children_cache,
                lang,
                palette,
            );
        }
    }
    if children.len() > MAX_LAZY_DIR_CHILDREN {
        let extra = children.len() - MAX_LAZY_DIR_CHILDREN;
        let rw = ui.available_width();
        let (rect, _) = ui.allocate_exact_size(egui::vec2(rw, 20.0), egui::Sense::hover());
        let indent = rect.left() + 26.0 + (depth as f32) * 14.0;
        let txt = match lang {
            Language::Ru => format!("… ещё элементов: {extra}"),
            Language::En => format!("… {extra} more items"),
        };
        ui.painter().text(
            egui::pos2(indent, rect.center().y),
            egui::Align2::LEFT_CENTER,
            txt,
            font_regular(10.8),
            palette.text_muted,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_fs_tree_nodes(
    ui: &mut egui::Ui,
    nodes: &BTreeMap<String, FsTreeNode>,
    depth: usize,
    items: &[TraceItem],
    is_cleanup_plan: bool,
    expanded: &mut HashSet<String>,
    children_cache: &mut HashMap<String, Vec<FsChildEntry>>,
    checked_ids: &mut HashSet<String>,
    lang: Language,
    palette: ThemePalette,
) {
    for node in nodes.values() {
        let matched_item = node.trace_item_idx.map(|i| &items[i]);
        let is_real_folder = matched_item
            .map(|it| it.kind == TraceKind::Folder && Path::new(&it.path).is_dir())
            .unwrap_or(false);
        let has_children = !node.children.is_empty() || is_real_folder;
        let is_exp = expanded.contains(&node.full_path);

        let rw = ui.available_width();
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(rw, 24.0), egui::Sense::click());
        let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
        if resp.hovered() {
            ui.painter()
                .rect_filled(rect, CornerRadius::same(5), palette.bg_row_hover);
        }

        let indent = rect.left() + 8.0 + (depth as f32) * 14.0;
        let chev_rect = Rect::from_center_size(
            egui::pos2(indent + 6.0, rect.center().y),
            egui::vec2(16.0, 20.0),
        );
        let mut cursor_x = chev_rect.right() + 2.0;
        let chev_clicked = if has_children {
            let cr = ui
                .interact(
                    chev_rect,
                    ui.make_persistent_id(("fs_chev", &node.full_path)),
                    egui::Sense::click(),
                )
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            icons::paint_chevron(ui.painter(), chev_rect.center(), is_exp, palette.text_muted);
            cr.clicked()
        } else {
            false
        };

        let mut chk_clicked = false;
        if is_cleanup_plan && !node.descendant_item_indices.is_empty() {
            let c_rect = Rect::from_center_size(
                egui::pos2(cursor_x + 9.0, rect.center().y),
                egui::vec2(18.0, 18.0),
            );
            let c_resp = ui
                .interact(
                    c_rect,
                    ui.make_persistent_id(("fs_chk", &node.full_path)),
                    egui::Sense::click(),
                )
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            let all_checked = node
                .descendant_item_indices
                .iter()
                .all(|&i| checked_ids.contains(&items[i].id));
            icons::paint_checkbox(
                ui.painter(),
                c_rect.center(),
                all_checked,
                true,
                if c_resp.hovered() { 1.0 } else { 0.0 },
                palette,
            );
            chk_clicked = c_resp.clicked();
            if chk_clicked {
                if all_checked {
                    for &i in &node.descendant_item_indices {
                        checked_ids.remove(&items[i].id);
                    }
                } else {
                    for &i in &node.descendant_item_indices {
                        checked_ids.insert(items[i].id.clone());
                    }
                }
            }
            cursor_x = c_rect.right() + 6.0;
        }

        // Node icon + confidence dot
        if let Some(it) = matched_item {
            let icon_col = confidence_color(it.confidence, palette);
            match it.kind {
                TraceKind::Folder => icons::paint_folder_icon(
                    ui.painter(),
                    egui::pos2(cursor_x + 6.0, rect.center().y),
                    12.5,
                    icon_col,
                ),
                TraceKind::Shortcut | TraceKind::File => {
                    ui.painter().circle_filled(
                        egui::pos2(cursor_x + 5.0, rect.center().y),
                        3.5_f32,
                        icon_col,
                    );
                }
                TraceKind::Service | TraceKind::ScheduledTask => {
                    icons::paint_gear_icon(
                        ui.painter(),
                        egui::pos2(cursor_x + 6.0, rect.center().y),
                        11.5,
                        icon_col,
                    );
                }
                _ => {}
            }
            cursor_x += 16.0;
        } else {
            icons::paint_folder_icon(
                ui.painter(),
                egui::pos2(cursor_x + 6.0, rect.center().y),
                12.0,
                palette.text_muted,
            );
            cursor_x += 16.0;
        }

        let right_txt = if let Some(it) = matched_item {
            let tag = match it.kind {
                TraceKind::Folder => tr(lang, "Папка", "Folder"),
                TraceKind::Shortcut => tr(lang, "Ярлык", "Shortcut"),
                TraceKind::Service => tr(lang, "Служба", "Service"),
                TraceKind::ScheduledTask => tr(lang, "Задача", "Task"),
                _ => "",
            };
            if it.size_bytes > 0 {
                format!("{tag} • {} ({})", format_bytes_lang(it.size_bytes, lang), it.file_count)
            } else {
                tag.to_string()
            }
        } else {
            String::new()
        };
        let right_w = if right_txt.is_empty() { 0.0 } else { 155.0 };
        if !right_txt.is_empty() {
            let rg = layout_single_line_ellipsis(
                ui.painter(),
                &right_txt,
                font_regular(10.8),
                palette.text_muted,
                right_w,
            );
            ui.painter().galley(
                egui::pos2(rect.right() - 8.0 - rg.size().x, rect.center().y - rg.size().y * 0.5),
                rg,
                palette.text_muted,
            );
        }

        let lbl_col = if matched_item.is_some() {
            palette.text_primary
        } else {
            palette.text_secondary
        };
        let g = layout_single_line_ellipsis(
            ui.painter(),
            &node.label,
            if matched_item.is_some() {
                font_semibold(11.8)
            } else {
                font_regular(11.8)
            },
            lbl_col,
            (rect.right() - cursor_x - right_w - 10.0).max(20.0),
        );
        ui.painter().galley(
            egui::pos2(cursor_x, rect.center().y - g.size().y * 0.5),
            g,
            lbl_col,
        );

        if has_children && (chev_clicked || (!chk_clicked && resp.clicked())) {
            if !expanded.remove(&node.full_path) {
                expanded.insert(node.full_path.clone());
            }
        }

        if has_children && expanded.contains(&node.full_path) {
            if !node.children.is_empty() {
                draw_fs_tree_nodes(
                    ui,
                    &node.children,
                    depth + 1,
                    items,
                    is_cleanup_plan,
                    expanded,
                    children_cache,
                    checked_ids,
                    lang,
                    palette,
                );
            }
            if let Some(it) = matched_item {
                if it.kind == TraceKind::Folder {
                    draw_lazy_fs_entries(
                        ui,
                        Path::new(&it.path),
                        depth + 1,
                        expanded,
                        children_cache,
                        lang,
                        palette,
                    );
                }
            }
        }
    }
}

/// Reg Organizer-style 2-tab «Следы программы в системе» modal (Preview & Cleanup Plan).
pub fn render_traces_modal(app: &mut TrixApp, ctx: &egui::Context, palette: ThemePalette) {
    let Some(mut state) = app.traces_modal.take() else {
        return;
    };
    let lang = app.config.language;
    let screen = ctx.screen_rect();
    let (modal_w, modal_h) = fit_modal_size(screen, 920.0, 620.0, 300.0, 260.0);

    let mut is_open = true;
    let mut close_clicked = false;
    let mut trigger_cleanup = false;
    let mut open_reg_err: Option<String> = None;

    egui::Window::new(tr(
        lang,
        "Следы программы в системе",
        "Program Traces in System",
    ))
    .id(egui::Id::new("program_traces_modal"))
    .collapsible(false)
    .resizable(false)
    .constrain_to(screen.shrink(12.0))
    .open(&mut is_open)
    .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
    .fixed_size([modal_w, modal_h])
    .max_width(modal_w)
    .max_height(modal_h)
    .frame(
        egui::Frame::new()
            .fill(palette.bg_card)
            .stroke(Stroke::new(1.0_f32, palette.border))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(16)),
    )
    .show(ctx, |ui| {
        let inner_w = (modal_w - 32.0).max(240.0);
        ui.set_width(inner_w);
        ui.set_max_width(inner_w);

        // Header line (ellipsized app name + counts, wrapping onto 2 lines when narrow)
        let counts_str = state.report.as_ref().map(|rep| match lang {
            Language::Ru => format!(
                "Реестр: {} (ключей: {}, парам.: {})  •  Диски: {}  •  {}",
                rep.registry_count,
                rep.registry_keys_count,
                rep.registry_values_count,
                rep.disk_count,
                format_bytes_lang(rep.total_bytes, lang)
            ),
            Language::En => format!(
                "Registry: {} (keys: {}, vals: {})  •  Disk: {}  •  {}",
                rep.registry_count,
                rep.registry_keys_count,
                rep.registry_values_count,
                rep.disk_count,
                format_bytes_lang(rep.total_bytes, lang)
            ),
        });
        if inner_w < 600.0 {
            let ng = layout_single_line_ellipsis(
                ui.painter(),
                &state.app_name,
                font_bold(15.5),
                palette.text_primary,
                inner_w,
            );
            let (nr, nresp) = ui.allocate_exact_size(
                egui::vec2(inner_w, ng.size().y.max(20.0)),
                egui::Sense::hover(),
            );
            ui.painter().galley(nr.min, ng, palette.text_primary);
            nresp.on_hover_text(&state.app_name);
            if let Some(s) = counts_str {
                ui.add(
                    egui::Label::new(
                        RichText::new(s)
                            .font(font_semibold(11.3))
                            .color(palette.text_secondary),
                    )
                    .wrap(),
                );
            }
        } else {
            ui.horizontal(|ui| {
                let counts_reserve = if counts_str.is_some() { 340.0 } else { 0.0 };
                let name_max = (inner_w - counts_reserve).max(120.0);
                let ng = layout_single_line_ellipsis(
                    ui.painter(),
                    &state.app_name,
                    font_bold(16.0),
                    palette.text_primary,
                    name_max,
                );
                let (nr, nresp) = ui.allocate_exact_size(
                    egui::vec2(ng.size().x.min(name_max), 22.0),
                    egui::Sense::hover(),
                );
                ui.painter().galley(
                    egui::pos2(nr.left(), nr.center().y - ng.size().y * 0.5),
                    ng,
                    palette.text_primary,
                );
                nresp.on_hover_text(&state.app_name);

                if let Some(s) = counts_str {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(s)
                                .font(font_semibold(11.5))
                                .color(palette.text_secondary),
                        );
                    });
                }
            });
        }

        ui.add_space(8.0);

        if state.loading {
            ui.allocate_ui_with_layout(
                egui::vec2(inner_w, (modal_h - 140.0).max(120.0)),
                egui::Layout::centered_and_justified(egui::Direction::TopDown),
                |ui| {
                    ui.label(
                        RichText::new(tr(
                            lang,
                            "Сканируем реестр, папки, ярлыки, службы и задачи планировщика...",
                            "Scanning registry, folders, shortcuts, services, and scheduled tasks...",
                        ))
                        .font(font_regular(13.0))
                        .color(palette.text_muted),
                    );
                },
            );
            return;
        }

        let Some(ref report) = state.report else {
            return;
        };

        let reg_count = report.registry_count;
        let fs_items: Vec<TraceItem> = report
            .items
            .iter()
            .filter(|i| !i.is_registry())
            .cloned()
            .collect();
        let fs_count = fs_items.len();

        // Tabs + Expand/Collapse + Filter row
        ui.horizontal(|ui| {
            for (tab, label) in [
                (
                    TracesModalTab::Registry,
                    match lang {
                        Language::Ru => format!("Реестр ({reg_count})"),
                        Language::En => format!("Registry ({reg_count})"),
                    },
                ),
                (
                    TracesModalTab::FileSystem,
                    match lang {
                        Language::Ru => format!("Файловая система ({fs_count})"),
                        Language::En => format!("File system ({fs_count})"),
                    },
                ),
            ] {
                let active = state.active_tab == tab;
                let r = ui
                    .add(
                        egui::Button::new(
                            RichText::new(label)
                                .font(font_semibold(12.0))
                                .color(if active {
                                    palette.accent_hover
                                } else {
                                    palette.text_secondary
                                }),
                        )
                        .fill(if active {
                            Color32::from_rgba_unmultiplied(
                                palette.accent.r(),
                                palette.accent.g(),
                                palette.accent.b(),
                                34,
                            )
                        } else {
                            palette.bg_elevated
                        })
                        .stroke(Stroke::new(
                            1.0_f32,
                            if active {
                                palette.accent
                            } else {
                                palette.border_subtle
                            },
                        ))
                        .corner_radius(CornerRadius::same(7))
                        .min_size(egui::vec2(0.0, 28.0)),
                    )
                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                if r.clicked() {
                    state.active_tab = tab;
                }
            }

            let is_expanded_many = match state.active_tab {
                TracesModalTab::Registry => state.expanded_nodes.len() >= 12,
                TracesModalTab::FileSystem => !state.fs_expanded_nodes.is_empty(),
            };
            let exp_btn = ui
                .add(
                    egui::Button::new(
                        RichText::new(if is_expanded_many {
                            tr(lang, "Свернуть", "Collapse")
                        } else {
                            tr(lang, "Развернуть все", "Expand all")
                        })
                        .font(font_regular(11.3))
                        .color(palette.text_secondary),
                    )
                    .fill(Color32::TRANSPARENT)
                    .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                    .corner_radius(CornerRadius::same(6))
                    .min_size(egui::vec2(0.0, 28.0)),
                )
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            if exp_btn.clicked() {
                match state.active_tab {
                    TracesModalTab::Registry => {
                        if is_expanded_many {
                            state.expanded_nodes.clear();
                        } else {
                            for it in &report.items {
                                if it.is_registry() {
                                    let segs: Vec<&str> =
                                        it.path.split('\\').filter(|s| !s.is_empty()).collect();
                                    let mut acc = String::new();
                                    for (i, seg) in segs.iter().enumerate() {
                                        if i > 0 {
                                            acc.push('\\');
                                        }
                                        acc.push_str(seg);
                                        state.expanded_nodes.insert(acc.clone());
                                    }
                                }
                            }
                        }
                    }
                    TracesModalTab::FileSystem => {
                        if is_expanded_many {
                            state.fs_expanded_nodes.clear();
                        } else {
                            for it in &fs_items {
                                if matches!(
                                    it.kind,
                                    TraceKind::Folder | TraceKind::File | TraceKind::Shortcut
                                ) {
                                    let segs: Vec<&str> = it
                                        .path
                                        .split(['\\', '/'])
                                        .filter(|s| !s.is_empty())
                                        .collect();
                                    let mut acc = String::new();
                                    for (i, seg) in segs.iter().enumerate() {
                                        if i > 0 {
                                            acc.push('\\');
                                        }
                                        acc.push_str(seg);
                                        state.fs_expanded_nodes.insert(acc.clone());
                                    }
                                }
                            }
                        }
                    }
                }
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_sized(
                    [180.0, 28.0],
                    egui::TextEdit::singleline(&mut state.search_query)
                        .font(font_regular(11.8))
                        .hint_text(tr(lang, "Фильтр...", "Filter..."))
                        .margin(Margin::symmetric(8, 5)),
                );
            });
        });

        ui.add_space(8.0);
        let q = state.search_query.trim().to_lowercase();
        let body_h = (modal_h - 170.0).max(160.0);

        match state.active_tab {
            TracesModalTab::Registry => {
                let filtered_items: Vec<TraceItem> = report
                    .items
                    .iter()
                    .filter(|i| {
                        i.is_registry()
                            && (q.is_empty()
                                || i.path.to_lowercase().contains(&q)
                                || i.reason(lang).to_lowercase().contains(&q))
                    })
                    .cloned()
                    .collect();
                let tree = build_reg_tree(&filtered_items);

                let gap = 10.0_f32;
                let stack_reg = inner_w < 540.0;
                let (left_w, left_h, right_w, right_h) = if stack_reg {
                    let top_h = ((body_h - gap) * 0.48).max(90.0);
                    let bot_h = (body_h - gap - top_h).max(90.0);
                    (inner_w, top_h, inner_w, bot_h)
                } else {
                    let lw = ((inner_w - gap) * 0.45).clamp(140.0, (inner_w - gap - 140.0).max(140.0));
                    let rw = (inner_w - gap - lw).max(120.0);
                    (lw, body_h, rw, body_h)
                };

                let mut draw_left_pane = |ui: &mut egui::Ui| -> Option<String> {
                    ui.allocate_ui_with_layout(
                        egui::vec2(left_w, left_h),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.set_max_width(left_w);
                            egui::Frame::new()
                                .fill(palette.bg_canvas)
                                .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::same(6))
                                .show(ui, |ui| {
                                    let li_w = (left_w - 14.0).max(100.0);
                                    let li_h = (left_h - 14.0).max(70.0);
                                    ui.set_width(li_w);
                                    ui.set_max_width(li_w);
                                    ui.set_height(li_h);
                                    if tree.is_empty() {
                                        ui.centered_and_justified(|ui| {
                                            ui.label(
                                                RichText::new(tr(
                                                    lang,
                                                    "Следов в реестре не найдено.",
                                                    "No registry traces found.",
                                                ))
                                                .color(palette.text_muted),
                                            );
                                        });
                                    } else {
                                        egui::ScrollArea::vertical()
                                            .id_salt("traces_reg_tree_scroll")
                                            .max_height(li_h)
                                            .auto_shrink([false, false])
                                            .show(ui, |ui| {
                                                ui.set_width(li_w - 8.0);
                                                draw_reg_tree_nodes(
                                                    ui,
                                                    &tree,
                                                    0,
                                                    &filtered_items,
                                                    state.is_cleanup_plan,
                                                    &mut state.expanded_nodes,
                                                    &mut state.selected_reg_node,
                                                    &mut state.checked_trace_ids,
                                                    palette,
                                                );
                                            });
                                    }
                                });
                        },
                    );
                    state.selected_reg_node.clone()
                };

                let draw_right_pane = |ui: &mut egui::Ui, sel_path: Option<&str>| {
                    ui.allocate_ui_with_layout(
                        egui::vec2(right_w, right_h),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.set_max_width(right_w);
                            egui::Frame::new()
                                .fill(palette.bg_canvas)
                                .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::same(10))
                                .show(ui, |ui| {
                                    let ri_w = (right_w - 22.0).max(100.0);
                                    let ri_h = (right_h - 22.0).max(70.0);
                                    ui.set_width(ri_w);
                                    ui.set_max_width(ri_w);
                                    ui.set_height(ri_h);

                                    let sel_item = sel_path.and_then(|sp| {
                                        report
                                            .items
                                            .iter()
                                            .find(|it| it.path.eq_ignore_ascii_case(sp))
                                    });

                                    if let Some(it) = sel_item {
                                        let cc = confidence_color(it.confidence, palette);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(format!(
                                                    "● {} — {}",
                                                    it.confidence.label(lang),
                                                    it.reason(lang)
                                                ))
                                                .font(font_semibold(11.5))
                                                .color(cc),
                                            )
                                            .wrap(),
                                        );
                                        ui.add_space(3.0);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&it.path)
                                                    .font(font_regular(10.8))
                                                    .color(palette.text_muted),
                                            )
                                            .wrap(),
                                        );
                                        ui.add_space(8.0);

                                        let tw = ri_w;
                                        let c1_w = tw * 0.30;
                                        let c2_w = tw * 0.48;
                                        let c3_w = (tw - c1_w - c2_w).max(50.0);
                                        let (hr, _) = ui.allocate_exact_size(
                                            egui::vec2(tw, 24.0),
                                            egui::Sense::hover(),
                                        );
                                        ui.painter().rect_filled(
                                            hr,
                                            CornerRadius::same(4),
                                            palette.bg_elevated,
                                        );
                                        let h1 = layout_single_line_ellipsis(
                                            ui.painter(),
                                            tr(lang, "Название параметра", "Name"),
                                            font_semibold(11.0),
                                            palette.text_muted,
                                            c1_w - 8.0,
                                        );
                                        let h2 = layout_single_line_ellipsis(
                                            ui.painter(),
                                            tr(lang, "Значение параметра", "Value"),
                                            font_semibold(11.0),
                                            palette.text_muted,
                                            c2_w - 8.0,
                                        );
                                        let h3 = layout_single_line_ellipsis(
                                            ui.painter(),
                                            tr(lang, "Тип", "Type"),
                                            font_semibold(11.0),
                                            palette.text_muted,
                                            c3_w - 8.0,
                                        );
                                        ui.painter().galley(
                                            egui::pos2(hr.left() + 6.0, hr.center().y - h1.size().y * 0.5),
                                            h1,
                                            palette.text_muted,
                                        );
                                        ui.painter().galley(
                                            egui::pos2(hr.left() + c1_w + 6.0, hr.center().y - h2.size().y * 0.5),
                                            h2,
                                            palette.text_muted,
                                        );
                                        ui.painter().galley(
                                            egui::pos2(hr.left() + c1_w + c2_w + 6.0, hr.center().y - h3.size().y * 0.5),
                                            h3,
                                            palette.text_muted,
                                        );

                                        egui::ScrollArea::vertical()
                                            .id_salt("traces_reg_params_scroll")
                                            .max_height((ri_h - 86.0).max(50.0))
                                            .auto_shrink([false, false])
                                            .show(ui, |ui| {
                                                ui.set_width(tw - 6.0);
                                                if it.reg_params.is_empty() {
                                                    ui.add_space(8.0);
                                                    ui.label(
                                                        RichText::new(tr(
                                                            lang,
                                                            "В этом разделе нет прямых параметров (только подразделы).",
                                                            "No direct values (subkeys only).",
                                                        ))
                                                        .font(font_regular(11.5))
                                                        .color(palette.text_muted),
                                                    );
                                                }
                                                for (i, p) in it.reg_params.iter().enumerate() {
                                                    let (rr, _) = ui.allocate_exact_size(
                                                        egui::vec2(tw - 6.0, 24.0),
                                                        egui::Sense::hover(),
                                                    );
                                                    if i % 2 == 1 {
                                                        ui.painter().rect_filled(
                                                            rr,
                                                            CornerRadius::same(3),
                                                            Color32::from_rgba_unmultiplied(
                                                                255,
                                                                255,
                                                                255,
                                                                if palette.is_dark { 6 } else { 0 },
                                                            ),
                                                        );
                                                    }
                                                    let g1 = layout_single_line_ellipsis(
                                                        ui.painter(),
                                                        &p.name,
                                                        font_regular(11.2),
                                                        palette.text_primary,
                                                        c1_w - 10.0,
                                                    );
                                                    let g2 = layout_single_line_ellipsis(
                                                        ui.painter(),
                                                        &p.value,
                                                        font_regular(11.2),
                                                        palette.text_secondary,
                                                        c2_w - 10.0,
                                                    );
                                                    let g3 = layout_single_line_ellipsis(
                                                        ui.painter(),
                                                        &p.reg_type,
                                                        font_regular(10.8),
                                                        palette.text_muted,
                                                        c3_w - 12.0,
                                                    );
                                                    ui.painter().galley(
                                                        egui::pos2(rr.left() + 6.0, rr.center().y - g1.size().y * 0.5),
                                                        g1,
                                                        palette.text_primary,
                                                    );
                                                    ui.painter().galley(
                                                        egui::pos2(rr.left() + c1_w + 6.0, rr.center().y - g2.size().y * 0.5),
                                                        g2,
                                                        palette.text_secondary,
                                                    );
                                                    ui.painter().galley(
                                                        egui::pos2(rr.left() + c1_w + c2_w + 6.0, rr.center().y - g3.size().y * 0.5),
                                                        g3,
                                                        palette.text_muted,
                                                    );
                                                }
                                            });
                                    } else {
                                        ui.centered_and_justified(|ui| {
                                            ui.label(
                                                RichText::new(tr(
                                                    lang,
                                                    "Выберите раздел реестра слева, чтобы посмотреть параметры.",
                                                    "Select a registry key on the left to inspect its values.",
                                                ))
                                                .font(font_regular(12.0))
                                                .color(palette.text_muted),
                                            );
                                        });
                                    }
                                });
                        },
                    );
                };
                if stack_reg {
                    let sel_path = draw_left_pane(ui);
                    ui.add_space(gap);
                    draw_right_pane(ui, sel_path.as_deref());
                } else {
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        let sel_path = draw_left_pane(ui);
                        draw_right_pane(ui, sel_path.as_deref());
                    });
                }
            }
            TracesModalTab::FileSystem => {
                let filtered_fs: Vec<TraceItem> = fs_items
                    .into_iter()
                    .filter(|i| {
                        q.is_empty()
                            || i.path.to_lowercase().contains(&q)
                            || i.reason(lang).to_lowercase().contains(&q)
                    })
                    .collect();
                let fs_tree = build_fs_tree(&filtered_fs);

                egui::Frame::new()
                    .fill(palette.bg_canvas)
                    .stroke(Stroke::new(1.0_f32, palette.border_subtle))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(8))
                    .show(ui, |ui| {
                        let fi_w = (inner_w - 18.0).max(200.0);
                        let fi_h = (body_h - 18.0).max(120.0);
                        ui.set_width(fi_w);
                        ui.set_max_width(fi_w);
                        ui.set_height(fi_h);
                        if fs_tree.is_empty() {
                            ui.centered_and_justified(|ui| {
                                ui.label(
                                    RichText::new(tr(
                                        lang,
                                        "Файлы, ярлыки и службы не найдены.",
                                        "No files, shortcuts, or services found.",
                                    ))
                                    .color(palette.text_muted),
                                );
                            });
                        } else {
                            egui::ScrollArea::vertical()
                                .id_salt("traces_fs_tree_scroll")
                                .max_height(fi_h)
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    ui.set_width(fi_w - 8.0);
                                    draw_fs_tree_nodes(
                                        ui,
                                        &fs_tree,
                                        0,
                                        &filtered_fs,
                                        state.is_cleanup_plan,
                                        &mut state.fs_expanded_nodes,
                                        &mut state.fs_children_cache,
                                        &mut state.checked_trace_ids,
                                        lang,
                                        palette,
                                    );
                                });
                        }
                    });
            }
        }

        ui.add_space(10.0);

        // Footer with "Показать условные обозначения" link (Screen 3!)
        ui.horizontal(|ui| {
            let legend_btn = ui
                .add(
                    egui::Button::new(
                        RichText::new(tr(
                            lang,
                            "Показать условные обозначения",
                            "Show legend",
                        ))
                        .font(font_regular(11.5))
                        .color(palette.accent_hover),
                    )
                    .frame(false),
                )
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            if legend_btn.clicked() {
                state.show_legend = !state.show_legend;
            }

            if state.is_cleanup_plan {
                let checked_count = report
                    .items
                    .iter()
                    .filter(|i| state.checked_trace_ids.contains(&i.id))
                    .count();
                ui.add_space(10.0);
                let note = match lang {
                    Language::Ru => format!(
                        "Выбрано: {checked_count} из {} • файлы в Корзину • автобэкап реестра",
                        report.items.len()
                    ),
                    Language::En => format!(
                        "Selected: {checked_count} of {} • files to Recycle Bin • registry backup",
                        report.items.len()
                    ),
                };
                ui.label(
                    RichText::new(note)
                        .font(font_regular(11.0))
                        .color(palette.text_muted),
                );

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let del_btn = ui
                        .add_enabled(
                            checked_count > 0,
                            egui::Button::new(
                                RichText::new(tr(lang, "Удалить выбранные", "Remove selected"))
                                    .font(font_semibold(12.2))
                                    .color(Color32::WHITE),
                            )
                            .fill(if checked_count > 0 {
                                palette.danger
                            } else {
                                palette.bg_elevated
                            })
                            .corner_radius(CornerRadius::same(7))
                            .min_size(egui::vec2(138.0, 28.0)),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                    if del_btn.clicked() {
                        trigger_cleanup = true;
                    }
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(tr(lang, "Пропустить", "Skip"))
                                    .font(font_semibold(12.2))
                                    .color(palette.text_secondary),
                            )
                            .fill(palette.bg_elevated)
                            .corner_radius(CornerRadius::same(7))
                            .min_size(egui::vec2(92.0, 28.0)),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        close_clicked = true;
                    }
                });
            } else {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("OK")
                                    .font(font_semibold(12.2))
                                    .color(Color32::WHITE),
                            )
                            .fill(palette.accent)
                            .corner_radius(CornerRadius::same(7))
                            .min_size(egui::vec2(84.0, 28.0)),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        close_clicked = true;
                    }
                    if let Some(ref sel_path) = state.selected_reg_node {
                        if state.active_tab == TracesModalTab::Registry {
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(tr(
                                            lang,
                                            "Открыть в Regedit",
                                            "Open in Regedit",
                                        ))
                                        .font(font_semibold(11.8))
                                        .color(palette.text_secondary),
                                    )
                                    .fill(palette.bg_elevated)
                                    .stroke(Stroke::new(1.0_f32, palette.border))
                                    .corner_radius(CornerRadius::same(7))
                                    .min_size(egui::vec2(0.0, 28.0)),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                if let Err(err) = open_in_regedit(sel_path) {
                                    open_reg_err = Some(err);
                                }
                            }
                        }
                    }
                });
            }
        });
    });

    // Optional Legend popup window (Reg Organizer style, Screen 3!)
    if state.show_legend && is_open && !close_clicked {
        let mut legend_open = true;
        let mut legend_close = false;
        egui::Window::new(tr(lang, "Условные обозначения", "Legend"))
            .id(egui::Id::new("traces_legend_modal"))
            .collapsible(false)
            .resizable(false)
            .constrain(true)
            .open(&mut legend_open)
            .anchor(egui::Align2::LEFT_BOTTOM, egui::vec2(32.0, -32.0))
            .fixed_size([310.0, 0.0])
            .frame(
                egui::Frame::new()
                    .fill(palette.bg_card)
                    .stroke(Stroke::new(1.0_f32, palette.border))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(14)),
            )
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(tr(lang, "Уверенность привязки", "Confidence level"))
                        .font(font_semibold(11.8))
                        .color(palette.text_primary),
                );
                ui.add_space(4.0);
                for (col, txt) in [
                    (
                        palette.success,
                        tr(
                            lang,
                            "Высокая — отмечается по умолчанию",
                            "High — pre-selected by default",
                        ),
                    ),
                    (
                        palette.warning,
                        tr(
                            lang,
                            "Средняя — проверьте перед удалением",
                            "Medium — verify before removing",
                        ),
                    ),
                    (
                        palette.text_muted,
                        tr(lang, "Низкая — косвенный след", "Low — indirect match"),
                    ),
                ] {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("●").color(col));
                        ui.label(
                            RichText::new(txt)
                                .font(font_regular(11.3))
                                .color(palette.text_secondary),
                        );
                    });
                }
                ui.add_space(8.0);
                ui.separator();
                ui.add_space(6.0);
                ui.label(
                    RichText::new(tr(lang, "Объекты на дереве", "Tree objects"))
                        .font(font_semibold(11.8))
                        .color(palette.text_primary),
                );
                ui.add_space(4.0);
                for (kind_tag, desc) in [
                    (
                        "reg",
                        tr(
                            lang,
                            "Раздел / параметр реестра (HKCU / HKLM)",
                            "Registry key / value (HKCU / HKLM)",
                        ),
                    ),
                    (
                        "dir",
                        tr(
                            lang,
                            "Папка программы или AppData (нажмите ▸)",
                            "Program / AppData folder (click ▸ to expand)",
                        ),
                    ),
                    (
                        "file",
                        tr(lang, "Файл / ярлык .lnk", "File / .lnk shortcut"),
                    ),
                    (
                        "svc",
                        tr(
                            lang,
                            "Служба Windows / задача планировщика",
                            "Windows service / scheduled task",
                        ),
                    ),
                ] {
                    ui.horizontal(|ui| {
                        let (r, _) =
                            ui.allocate_exact_size(egui::vec2(16.0, 16.0), egui::Sense::hover());
                        match kind_tag {
                            "reg" => icons::paint_registry_icon(
                                ui.painter(),
                                r.center(),
                                12.0,
                                palette.accent_hover,
                            ),
                            "dir" => icons::paint_folder_icon(
                                ui.painter(),
                                r.center(),
                                12.0,
                                palette.warning,
                            ),
                            "file" => {
                                ui.painter()
                                    .circle_filled(r.center(), 3.2_f32, palette.success);
                            }
                            _ => icons::paint_gear_icon(
                                ui.painter(),
                                r.center(),
                                11.5,
                                palette.warning,
                            ),
                        }
                        ui.label(
                            RichText::new(desc)
                                .font(font_regular(11.3))
                                .color(palette.text_secondary),
                        );
                    });
                }
                ui.add_space(10.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(
                            egui::Button::new(tr(lang, "Закрыть", "Close"))
                                .corner_radius(CornerRadius::same(6)),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        legend_close = true;
                    }
                });
            });
        if !legend_open || legend_close {
            state.show_legend = false;
        }
    }

    if let Some(err) = open_reg_err {
        app.push_toast(false, err);
    }

    if trigger_cleanup {
        if let Some(rep) = state.report {
            app.cleanup_target_app_id = Some(state.app_id.clone());
            app.start_trace_cleanup(rep.items, state.checked_trace_ids, ctx);
        }
        return;
    }

    if is_open && !close_clicked {
        app.traces_modal = Some(state);
    } else {
        let mut deferred_saved = false;
        if let (Some(defer_app), Some(rep)) = (state.defer_on_skip_app, state.report) {
            let _ = save_deferred_leftover(&defer_app, &rep);
            app.uninstall_queue_removed_any = true;
            deferred_saved = true;
            app.push_toast(
                true,
                tr(
                    lang,
                    "Программа оставлена в списке со значком следов — хвосты можно подчистить позже.",
                    "App kept in the list with a traces badge — you can clean leftovers later.",
                )
                .to_string(),
            );
        }
        if state.advance_queue_on_close && app.uninstall_queue_total > 0 {
            app.uninstall_queue_done += 1;
            app.process_next_in_uninstall_queue(ctx);
        } else if deferred_saved {
            app.start_load_apps(ctx);
        }
    }
}
