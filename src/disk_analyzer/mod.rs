pub mod dialogs;
pub mod duplicates;
pub mod file_kb;
pub mod file_ops;
pub mod lookup;
pub mod mft_scanner;
pub mod model;
pub mod renderer;
pub mod safety;
pub mod smart_uninstall;
pub mod snapshots;
pub mod volumes;
pub mod walk_scanner;
pub mod watcher;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwapOption;
use eframe::egui;

use crate::config::{MapColorScheme, ScanPerfProfile};
use crate::i18n::{format_bytes_lang, tr, Language, SizeUnit};
use crate::tweaks::cleanup::is_running_as_admin;

pub use duplicates::{DuplicateDeleteReport, DuplicateProgress, DuplicateReport};
pub use file_kb::{
    clear_kb_overlay, combine_risk, detect_path_masquerading, install_verified_kb_overlay,
    kb_overlay_info, lookup_file_knowledge, CyberVerdict, DeletionSafety,
    KB_DATA_VERSION, KB_SCHEMA_VERSION,
};
pub use file_ops::{
    clipboard_has_files, format_node_details_clipboard, open_cmd_in_dir, set_clipboard_files,
    show_in_explorer, ClipboardFileOp,
};
pub use lookup::{
    open_https_url, DefenderVerdict, LocalFileInspection, LookupEvent, LookupKind, LookupResult,
    SignatureStatus,
};
pub use smart_uninstall::{
    SmartAnalysisEvent, SmartExecEvent, SmartExecReport, SmartRemovalMode, SmartUninstallPlan,
};
pub use model::{
    ext_description, format_unix_datetime, MapMode, ScanEngine, ScanProfile, ScanSnapshot,
    ScanTarget, SizeMode, NO_NODE,
};
pub use renderer::{HitArc, MapRendererHandle, RenderOutput, RenderRequest};
pub use safety::{classify_path_safety, PathSafety};
pub use snapshots::{DiffKind, DiffReport};
pub use volumes::{list_analyzer_volumes, query_volume_space, VolumeEntry};
pub use watcher::{FsWatchEngine, FsWatchStatus, LiveFsEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeSortCol {
    Name,
    Percent,
    LogicalSize,
    PhysicalSize,
    Items,
    Files,
    Dirs,
    Modified,
    Attrs,
}

impl TreeSortCol {
    pub const ALL_DEFAULT: [TreeSortCol; 9] = [
        TreeSortCol::Name,
        TreeSortCol::Percent,
        TreeSortCol::LogicalSize,
        TreeSortCol::PhysicalSize,
        TreeSortCol::Items,
        TreeSortCol::Files,
        TreeSortCol::Dirs,
        TreeSortCol::Modified,
        TreeSortCol::Attrs,
    ];

    pub fn idx(self) -> usize {
        match self {
            TreeSortCol::Name => 0,
            TreeSortCol::Percent => 1,
            TreeSortCol::LogicalSize => 2,
            TreeSortCol::PhysicalSize => 3,
            TreeSortCol::Items => 4,
            TreeSortCol::Files => 5,
            TreeSortCol::Dirs => 6,
            TreeSortCol::Modified => 7,
            TreeSortCol::Attrs => 8,
        }
    }

    pub fn header_label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (TreeSortCol::Name, Language::Ru) => "Папка / Файл",
            (TreeSortCol::Name, Language::En) => "Folder / File",
            (TreeSortCol::Percent, Language::Ru) => "Процент от...",
            (TreeSortCol::Percent, Language::En) => "% of parent",
            (TreeSortCol::LogicalSize, Language::Ru) => "Размер",
            (TreeSortCol::LogicalSize, Language::En) => "Size",
            (TreeSortCol::PhysicalSize, Language::Ru) => "На диске",
            (TreeSortCol::PhysicalSize, Language::En) => "Allocated",
            (TreeSortCol::Items, Language::Ru) => "Элементы",
            (TreeSortCol::Items, Language::En) => "Items",
            (TreeSortCol::Files, Language::Ru) => "Файлы",
            (TreeSortCol::Files, Language::En) => "Files",
            (TreeSortCol::Dirs, Language::Ru) => "Папки",
            (TreeSortCol::Dirs, Language::En) => "Folders",
            (TreeSortCol::Modified, Language::Ru) => "Изменено",
            (TreeSortCol::Modified, Language::En) => "Modified",
            (TreeSortCol::Attrs, Language::Ru) => "Атрибуты",
            (TreeSortCol::Attrs, Language::En) => "Attributes",
        }
    }

    pub fn is_right_aligned(self) -> bool {
        matches!(
            self,
            TreeSortCol::Percent
                | TreeSortCol::LogicalSize
                | TreeSortCol::PhysicalSize
                | TreeSortCol::Items
                | TreeSortCol::Files
                | TreeSortCol::Dirs
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtSortCol {
    Ext,
    FileType,
    Percent,
    LogicalSize,
    PhysicalSize,
    Files,
}

impl ExtSortCol {
    pub const ALL_DEFAULT: [ExtSortCol; 6] = [
        ExtSortCol::Ext,
        ExtSortCol::FileType,
        ExtSortCol::Percent,
        ExtSortCol::LogicalSize,
        ExtSortCol::PhysicalSize,
        ExtSortCol::Files,
    ];

    pub fn idx(self) -> usize {
        match self {
            ExtSortCol::Ext => 0,
            ExtSortCol::FileType => 1,
            ExtSortCol::Percent => 2,
            ExtSortCol::LogicalSize => 3,
            ExtSortCol::PhysicalSize => 4,
            ExtSortCol::Files => 5,
        }
    }

    pub fn header_label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (ExtSortCol::Ext, Language::Ru) => "Расширение",
            (ExtSortCol::Ext, Language::En) => "Extension",
            (ExtSortCol::FileType, Language::Ru) => "Тип файлов",
            (ExtSortCol::FileType, Language::En) => "File type",
            (ExtSortCol::Percent, Language::Ru) => "Процент",
            (ExtSortCol::Percent, Language::En) => "Percent",
            (ExtSortCol::LogicalSize, Language::Ru) => "Размер",
            (ExtSortCol::LogicalSize, Language::En) => "Size",
            (ExtSortCol::PhysicalSize, Language::Ru) => "На диске",
            (ExtSortCol::PhysicalSize, Language::En) => "Allocated",
            (ExtSortCol::Files, Language::Ru) => "Файлы",
            (ExtSortCol::Files, Language::En) => "Files",
        }
    }

    pub fn is_right_aligned(self) -> bool {
        matches!(
            self,
            ExtSortCol::Percent
                | ExtSortCol::LogicalSize
                | ExtSortCol::PhysicalSize
                | ExtSortCol::Files
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapRenderKey {
    pub snap_ptr: usize,
    pub root_node: u32,
    pub width: u32,
    pub height: u32,
    pub dpi_bits: u32,
    pub mode: MapMode,
    pub size_mode: SizeMode,
    pub is_dark: bool,
    pub filter_query: String,
    pub filter_ext: Option<u16>,
    pub show_labels: bool,
    pub show_free_space: bool,
    pub size_unit: SizeUnit,
    pub lang: Language,
    pub color_scheme: MapColorScheme,
}

enum ScanDoneMsg {
    Finished(Result<(Arc<ScanSnapshot>, Option<ScanProfile>, Option<watcher::UsnBaseline>), String>),
}

enum DialogResult {
    ScanTarget(Option<ScanTarget>),
    AddMultiFolder(Option<PathBuf>),
    SaveSnapshotZst(Option<PathBuf>),
    LoadSnapshotZst(Option<PathBuf>),
    ExportCsv(Option<(u32, PathBuf)>),
    ImportKbOverlay(Option<PathBuf>),
}

enum FileOpDone {
    Deleted {
        node_id: u32,
        live_volume_free: Option<u64>,
        res: Result<file_ops::DeleteOutcome, String>,
    },
    Pasted {
        res: Result<(usize, u64), String>,
    },
    ExportedCsv {
        name: String,
        res: Result<(usize, u64), String>,
    },
}

#[derive(Debug, Clone)]
pub struct DiskContextMenuState {
    pub node_id: u32,
    pub pos: [f32; 2],
    #[allow(dead_code)]
    pub from_map: bool,
}

#[derive(Debug, Clone)]
pub struct PendingDeleteModal {
    pub node_id: u32,
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub permanent: bool,
    pub warning: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SmartUninstallModalState {
    pub target_node_id: u32,
    pub target_path: PathBuf,
    pub is_analyzing: bool,
    pub status_text: String,
    pub plan: Option<SmartUninstallPlan>,
    pub checked_ids: HashSet<String>,
    pub mode: SmartRemovalMode,
    pub kill_procs: bool,
    pub filter_tab: u8, // 0=All, 1=FS, 2=Registry, 3=Services/Tasks
    pub is_executing: bool,
    pub exec_report: Option<SmartExecReport>,
    pub error: Option<String>,
}

enum SnapIoMsg {
    Saved(Result<(String, u64), String>),
    Loaded(Result<(Arc<ScanSnapshot>, u64, String), String>),
}

enum DupMsg {
    Progress(DuplicateProgress),
    Done(DuplicateReport),
}

#[derive(Debug, Clone)]
pub struct DiskLookupState {
    pub kind: LookupKind,
    pub target_name: String,
    pub target_path: String,
    pub is_dir: bool,
    pub is_running: bool,
    pub status_text: String,
    pub result: Option<LookupResult>,
    pub started_at: Instant,
}

pub struct DiskAnalyzerController {
    pub volumes: Vec<VolumeEntry>,
    pub selected_target: Option<ScanTarget>,
    pub target_menu_open: bool,
    pub disk_settings_menu_open: bool,
    pub loupe_menu_open: bool,
    pub lookup_state: Option<DiskLookupState>,
    lookup_cancel: Arc<AtomicBool>,
    lookup_rx: Option<Receiver<LookupEvent>>,

    // Automatic fast 100% offline inspection for the selected file
    pub local_inspect_cache: HashMap<(String, u64, u32), LocalFileInspection>,
    pub active_local_inspect: Option<LocalFileInspection>,
    pub local_inspect_loading_path: Option<String>,
    local_inspect_cancel: Arc<AtomicBool>,
    local_inspect_rx: Option<Receiver<((String, u64, u32), LocalFileInspection)>>,
    last_inspected_node: Option<(usize, u32)>,

    // Optional verified KB overlay import modal
    pub kb_import_modal_open: bool,
    pub kb_import_path: String,
    pub kb_import_sha256: String,
    pub kb_import_error: Option<String>,

    // Rich context menu, delete confirmation, file ops & Smart Uninstall
    pub context_menu: Option<DiskContextMenuState>,
    pub pending_delete: Option<PendingDeleteModal>,
    pub file_op_busy: bool,
    pub session_recycled_bytes: u64,
    pub session_permanently_freed_bytes: u64,
    file_op_rx: Option<Receiver<FileOpDone>>,
    pub smart_modal: Option<SmartUninstallModalState>,
    smart_analysis_rx: Option<Receiver<SmartAnalysisEvent>>,
    smart_exec_rx: Option<Receiver<SmartExecEvent>>,

    pub live_snapshot: Arc<ArcSwapOption<ScanSnapshot>>,
    pub active_snapshot: Option<Arc<ScanSnapshot>>,
    last_snap_ptr: usize,

    pub is_scanning: bool,
    pub scan_perf_profile: ScanPerfProfile,
    pub last_scan_profile: Option<ScanProfile>,
    pub scan_progress_records: Arc<AtomicU64>,
    pub scan_cancel: Arc<AtomicBool>,
    pub scan_started_at: Option<Instant>,
    pub scan_error: Option<String>,
    scan_done_rx: Option<Receiver<ScanDoneMsg>>,
    watcher: Option<watcher::FsWatcherHandle>,
    pub watch_status: FsWatchStatus,
    file_index_map: HashMap<u64, u32>,
    watch_root_path: Option<PathBuf>,

    pub current_root_node: u32,
    pub selected_node: Option<u32>,
    pub hovered_node: Option<u32>,
    pub expanded_dirs: HashSet<u32>,
    pub scroll_to_selected_row: bool,
    pub filter_query: String,
    pub focus_search_requested: bool,
    pub filter_ext: Option<u16>,
    pub map_mode: MapMode,
    pub size_mode: SizeMode,
    pub split_vertical_ratio: f32,
    pub split_horizontal_ratio: f32,

    // Interactive WizTree-style columns (sortable, resizable, reorderable)
    pub tree_sort_col: TreeSortCol,
    pub tree_sort_asc: bool,
    pub tree_col_order: Vec<TreeSortCol>,
    pub tree_col_widths: [f32; 9],
    pub ext_sort_col: ExtSortCol,
    pub ext_sort_asc: bool,
    pub ext_col_order: Vec<ExtSortCol>,
    pub ext_col_widths: [f32; 6],

    renderer: Option<MapRendererHandle>,
    render_gen: u64,
    pub last_render_key: Option<MapRenderKey>,
    pub is_rendering_map: bool,
    pub map_texture: Option<egui::TextureHandle>,
    pub last_render_output: Option<RenderOutput>,
    pub sunburst_anim_start: Option<Instant>,

    // Multi-select modal
    pub multi_select_modal_open: bool,
    pub multi_checked_drives: HashSet<char>,
    pub multi_extra_folders: Vec<PathBuf>,

    // Snapshots / Diff modal
    pub snapshots_modal_open: bool,
    pub baseline_snapshot: Option<Arc<ScanSnapshot>>,
    pub baseline_created_unix: u64,
    pub diff_report: Option<DiffReport>,
    pub diff_show_dirs: bool,
    pub diff_filter_kind: Option<DiffKind>,
    pub diff_search: String,
    pub snap_io_busy: bool,
    snap_io_rx: Option<Receiver<SnapIoMsg>>,

    // Duplicates modal
    pub duplicates_modal_open: bool,
    pub dup_min_size: u64,
    pub dup_scanning: bool,
    pub dup_cancel: Arc<AtomicBool>,
    pub dup_progress: DuplicateProgress,
    pub dup_report: Option<DuplicateReport>,
    pub dup_checked_paths: HashSet<PathBuf>,
    pub dup_deleting: bool,
    dup_rx: Option<Receiver<DupMsg>>,
    dup_del_rx: Option<Receiver<DuplicateDeleteReport>>,

    dialog_tx: Sender<DialogResult>,
    dialog_rx: Receiver<DialogResult>,
    pub dialog_open: bool,
}

impl Default for DiskAnalyzerController {
    fn default() -> Self {
        let (dialog_tx, dialog_rx) = mpsc::channel();
        let mut expanded = HashSet::new();
        expanded.insert(0);
        Self {
            volumes: Vec::new(),
            selected_target: None,
            target_menu_open: false,
            disk_settings_menu_open: false,
            loupe_menu_open: false,
            lookup_state: None,
            lookup_cancel: Arc::new(AtomicBool::new(false)),
            lookup_rx: None,
            local_inspect_cache: HashMap::new(),
            active_local_inspect: None,
            local_inspect_loading_path: None,
            local_inspect_cancel: Arc::new(AtomicBool::new(false)),
            local_inspect_rx: None,
            last_inspected_node: None,
            kb_import_modal_open: false,
            kb_import_path: String::new(),
            kb_import_sha256: String::new(),
            kb_import_error: None,
            context_menu: None,
            pending_delete: None,
            file_op_busy: false,
            session_recycled_bytes: 0,
            session_permanently_freed_bytes: 0,
            file_op_rx: None,
            smart_modal: None,
            smart_analysis_rx: None,
            smart_exec_rx: None,
            live_snapshot: Arc::new(ArcSwapOption::empty()),
            active_snapshot: None,
            last_snap_ptr: 0,
            is_scanning: false,
            scan_perf_profile: ScanPerfProfile::Auto,
            last_scan_profile: None,
            scan_progress_records: Arc::new(AtomicU64::new(0)),
            scan_cancel: Arc::new(AtomicBool::new(false)),
            scan_started_at: None,
            scan_error: None,
            scan_done_rx: None,
            watcher: None,
            watch_status: FsWatchStatus::Inactive,
            file_index_map: HashMap::new(),
            watch_root_path: None,
            current_root_node: 0,
            selected_node: None,
            hovered_node: None,
            expanded_dirs: expanded,
            scroll_to_selected_row: false,
            filter_query: String::new(),
            focus_search_requested: false,
            filter_ext: None,
            map_mode: MapMode::Classic,
            size_mode: SizeMode::Physical,
            split_vertical_ratio: 0.50,
            split_horizontal_ratio: 0.62,
            tree_sort_col: TreeSortCol::PhysicalSize,
            tree_sort_asc: false,
            tree_col_order: TreeSortCol::ALL_DEFAULT.to_vec(),
            tree_col_widths: [240.0, 96.0, 82.0, 82.0, 74.0, 68.0, 64.0, 118.0, 62.0],
            ext_sort_col: ExtSortCol::PhysicalSize,
            ext_sort_asc: false,
            ext_col_order: ExtSortCol::ALL_DEFAULT.to_vec(),
            ext_col_widths: [84.0, 132.0, 74.0, 78.0, 78.0, 66.0],
            renderer: None,
            render_gen: 0,
            last_render_key: None,
            is_rendering_map: false,
            map_texture: None,
            last_render_output: None,
            sunburst_anim_start: None,
            multi_select_modal_open: false,
            multi_checked_drives: HashSet::new(),
            multi_extra_folders: Vec::new(),
            snapshots_modal_open: false,
            baseline_snapshot: None,
            baseline_created_unix: 0,
            diff_report: None,
            diff_show_dirs: false,
            diff_filter_kind: None,
            diff_search: String::new(),
            snap_io_busy: false,
            snap_io_rx: None,
            duplicates_modal_open: false,
            dup_min_size: 1024 * 1024,
            dup_scanning: false,
            dup_cancel: Arc::new(AtomicBool::new(false)),
            dup_progress: DuplicateProgress::default(),
            dup_report: None,
            dup_checked_paths: HashSet::new(),
            dup_deleting: false,
            dup_rx: None,
            dup_del_rx: None,
            dialog_tx,
            dialog_rx,
            dialog_open: false,
        }
    }
}

impl DiskAnalyzerController {
    pub fn refresh_volumes(&mut self, lang: Language) {
        self.volumes = list_analyzer_volumes(lang);
        if self.selected_target.is_none() {
            let pick = self
                .volumes
                .iter()
                .find(|v| v.letter.eq_ignore_ascii_case(&'C') && v.is_ready)
                .or_else(|| self.volumes.iter().find(|v| v.is_ready));
            if let Some(v) = pick {
                self.selected_target = Some(ScanTarget::Volume {
                    letter: v.letter,
                    label: v.label.clone(),
                    fs: v.fs.clone(),
                    total_bytes: v.total_bytes,
                    free_bytes: v.free_bytes,
                    is_removable: v.is_removable,
                });
            }
        }
    }

    pub fn ensure_renderer(&mut self, ctx: &egui::Context) {
        if self.renderer.is_none() {
            let ctx_bg = ctx.clone();
            self.renderer = Some(MapRendererHandle::spawn(move || {
                ctx_bg.request_repaint();
            }));
        }
    }

    pub fn stop_watcher(&mut self) {
        if let Some(mut w) = self.watcher.take() {
            w.stop();
        }
        self.file_index_map.clear();
        self.watch_root_path = None;
        self.watch_status = FsWatchStatus::Inactive;
    }

    pub fn cancel_scan(&mut self) {
        self.scan_cancel.store(true, Ordering::Relaxed);
        self.stop_watcher();
    }

    pub fn trigger_sunburst_anim(&mut self, reduced_motion: bool) {
        self.sunburst_anim_start = (!reduced_motion).then(Instant::now);
    }

    pub fn is_sunburst_animating(&self) -> bool {
        self.map_mode == MapMode::Sunburst
            && self
                .sunburst_anim_start
                .is_some_and(|t| t.elapsed().as_secs_f32() < 0.36)
    }

    pub fn is_smart_busy(&self) -> bool {
        self.smart_modal
            .as_ref()
            .is_some_and(|m| m.is_analyzing || m.is_executing)
    }

    pub fn request_export_csv(&mut self, node_id: u32, lang: Language, ctx: &egui::Context) {
        if self.dialog_open || self.file_op_busy {
            return;
        }
        let Some(ref snap) = self.active_snapshot else {
            return;
        };
        let raw_name = snap.node_name(node_id);
        let safe_stem: String = if raw_name.is_empty() {
            "disk_export".to_string()
        } else {
            raw_name
                .chars()
                .map(|c| {
                    if c.is_alphanumeric() || matches!(c, '-' | '_' | '.') {
                        c
                    } else {
                        '_'
                    }
                })
                .collect()
        };
        let def_name = format!("{safe_stem}.csv");
        self.dialog_open = true;
        let tx = self.dialog_tx.clone();
        let ctx_bg = ctx.clone();
        let title = tr(lang, "Экспортировать ветку в CSV", "Export branch to CSV").to_string();
        thread::spawn(move || {
            let chosen = dialogs::pick_save_file(
                &title,
                &def_name,
                "csv",
                &[("CSV Files (*.csv)", "*.csv")],
            )
            .map(|p| (node_id, p));
            let _ = tx.send(DialogResult::ExportCsv(chosen));
            ctx_bg.request_repaint();
        });
    }

    pub fn request_delete_node(
        &mut self,
        node_id: u32,
        permanent: bool,
        lang: Language,
        ctx: &egui::Context,
    ) -> Option<(bool, String)> {
        if self.file_op_busy || node_id == 0 {
            return None;
        }
        let Some(ref snap) = self.active_snapshot else {
            return None;
        };
        let node = snap.nodes.get(node_id as usize)?;
        let path_s = snap.node_path(node_id);
        let path = PathBuf::from(&path_s);
        if let Some(reason) = file_ops::is_delete_blocked(&path) {
            return Some((false, reason));
        }
        let name = {
            let n = snap.node_name(node_id);
            if n.is_empty() {
                path_s.clone()
            } else {
                n.to_string()
            }
        };
        let safety = classify_path_safety(&path_s);
        let warn = match safety {
            PathSafety::Safe => None,
            PathSafety::Caution {
                reason_ru,
                reason_en,
            }
            | PathSafety::Blocked {
                reason_ru,
                reason_en,
            } => Some(tr(lang, reason_ru, reason_en).to_string()),
        };

        if permanent || warn.is_some() {
            self.pending_delete = Some(PendingDeleteModal {
                node_id,
                name,
                path: path_s,
                is_dir: node.is_dir(),
                size_bytes: node.size(self.size_mode),
                permanent,
                warning: warn,
            });
            return None;
        }

        self.spawn_delete(node_id, path, false, ctx);
        None
    }

    pub fn confirm_pending_delete(&mut self, ctx: &egui::Context) {
        let Some(pd) = self.pending_delete.take() else {
            return;
        };
        self.spawn_delete(pd.node_id, PathBuf::from(pd.path), pd.permanent, ctx);
    }

    fn spawn_delete(&mut self, node_id: u32, path: PathBuf, permanent: bool, ctx: &egui::Context) {
        if self.file_op_busy {
            return;
        }
        self.file_op_busy = true;
        let (tx, rx) = mpsc::channel();
        self.file_op_rx = Some(rx);
        let ctx_bg = ctx.clone();
        thread::Builder::new()
            .name("trix-file-del".into())
            .spawn(move || {
                let res = if permanent {
                    file_ops::delete_permanently_fast(&path)
                } else {
                    file_ops::delete_to_recycle_bin(&path)
                };
                let live_volume_free = file_ops::query_volume_free_bytes(&path.to_string_lossy());
                let _ = tx.send(FileOpDone::Deleted {
                    node_id,
                    live_volume_free,
                    res,
                });
                ctx_bg.request_repaint();
            })
            .expect("spawn delete worker");
        ctx.request_repaint();
    }

    pub fn start_paste_into_dir(&mut self, dest_dir: PathBuf, ctx: &egui::Context) {
        if self.file_op_busy {
            return;
        }
        let Some((sources, op)) = file_ops::get_clipboard_files() else {
            return;
        };
        self.file_op_busy = true;
        let (tx, rx) = mpsc::channel();
        self.file_op_rx = Some(rx);
        let ctx_bg = ctx.clone();
        thread::Builder::new()
            .name("trix-file-paste".into())
            .spawn(move || {
                let res = file_ops::paste_files_into_dir(&sources, op, &dest_dir);
                let _ = tx.send(FileOpDone::Pasted { res });
                ctx_bg.request_repaint();
            })
            .expect("spawn paste worker");
        ctx.request_repaint();
    }

    pub fn start_smart_uninstall_analysis(
        &mut self,
        node_id: u32,
        lang: Language,
        ctx: &egui::Context,
    ) -> Option<(bool, String)> {
        let Some(ref snap) = self.active_snapshot else {
            return None;
        };
        let path_s = snap.node_path(node_id);
        let target_path = PathBuf::from(&path_s);
        if let Err(e) = smart_uninstall::validate_smart_target(&target_path, lang) {
            return Some((false, e));
        }
        self.smart_modal = Some(SmartUninstallModalState {
            target_node_id: node_id,
            target_path: target_path.clone(),
            is_analyzing: true,
            status_text: tr(lang, "Запуск глубокого анализа...", "Starting deep analysis...")
                .to_string(),
            plan: None,
            checked_ids: HashSet::new(),
            mode: SmartRemovalMode::ForceFullWithTraces,
            kill_procs: true,
            filter_tab: 0,
            is_executing: false,
            exec_report: None,
            error: None,
        });
        let (tx, rx) = mpsc::channel();
        self.smart_analysis_rx = Some(rx);
        let ctx_bg = ctx.clone();
        thread::Builder::new()
            .name("trix-smart-analyze".into())
            .spawn(move || {
                let on_prog = |msg: String| {
                    let _ = tx.send(SmartAnalysisEvent::Progress(msg));
                    ctx_bg.request_repaint();
                };
                let res = smart_uninstall::analyze_smart_uninstall(&target_path, lang, &on_prog);
                let _ = tx.send(SmartAnalysisEvent::Ready(res));
                ctx_bg.request_repaint();
            })
            .expect("spawn smart analyze");
        ctx.request_repaint();
        None
    }

    pub fn execute_smart_uninstall_modal(&mut self, lang: Language, ctx: &egui::Context) {
        let Some(ref mut st) = self.smart_modal else {
            return;
        };
        if st.is_executing || st.is_analyzing {
            return;
        }
        let Some(plan) = st.plan.clone() else {
            return;
        };
        let checked = st.checked_ids.clone();
        let mode = st.mode;
        let kill_procs = st.kill_procs;
        st.is_executing = true;
        st.error = None;
        st.status_text = tr(lang, "Выполнение умного удаления...", "Executing Smart Uninstall...")
            .to_string();

        let (tx, rx) = mpsc::channel();
        self.smart_exec_rx = Some(rx);
        let ctx_bg = ctx.clone();
        thread::Builder::new()
            .name("trix-smart-exec".into())
            .spawn(move || {
                let on_prog = |msg: String| {
                    let _ = tx.send(SmartExecEvent::Progress(msg));
                    ctx_bg.request_repaint();
                };
                let res = smart_uninstall::execute_smart_uninstall(
                    &plan, &checked, mode, kill_procs, lang, &on_prog,
                );
                let _ = tx.send(SmartExecEvent::Done(res));
                ctx_bg.request_repaint();
            })
            .expect("spawn smart exec");
        ctx.request_repaint();
    }

    pub fn recolor_active_snapshot(&mut self, scheme: MapColorScheme) {
        if let Some(ref mut arc) = self.active_snapshot {
            let snap = Arc::make_mut(arc);
            snap.apply_ranked_colors(scheme);
            self.last_render_key = None;
        }
    }

    pub fn open_multi_select_modal(&mut self, lang: Language) {
        self.target_menu_open = false;
        self.refresh_volumes(lang);
        if self.multi_checked_drives.is_empty() {
            if let Some(ScanTarget::Volume { letter, .. }) = self.selected_target {
                self.multi_checked_drives.insert(letter);
            }
        }
        self.multi_select_modal_open = true;
    }

    pub fn request_add_multi_folder(&mut self, lang: Language, ctx: &egui::Context) {
        if self.dialog_open {
            return;
        }
        self.dialog_open = true;
        let tx = self.dialog_tx.clone();
        let ctx_bg = ctx.clone();
        let title = tr(
            lang,
            "Добавить папку к анализу",
            "Add folder to analysis",
        )
        .to_string();
        thread::spawn(move || {
            let picked = dialogs::pick_single_folder(&title);
            let _ = tx.send(DialogResult::AddMultiFolder(picked));
            ctx_bg.request_repaint();
        });
    }

    pub fn request_pick_folder(&mut self, lang: Language, multi: bool, ctx: &egui::Context) {
        if self.dialog_open {
            return;
        }
        self.dialog_open = true;
        self.target_menu_open = false;
        let tx = self.dialog_tx.clone();
        let ctx_bg = ctx.clone();
        let title = if multi {
            tr(lang, "Выберите папки для анализа", "Select folders to analyze").to_string()
        } else {
            tr(lang, "Выберите папку для анализа", "Select folder to analyze").to_string()
        };
        thread::spawn(move || {
            let chosen = if multi {
                let list = dialogs::pick_multiple_folders(&title);
                if list.is_empty() {
                    None
                } else if list.len() == 1 {
                    Some(ScanTarget::Folder(list[0].clone()))
                } else {
                    Some(ScanTarget::MultiFolders(list))
                }
            } else {
                dialogs::pick_single_folder(&title).map(ScanTarget::Folder)
            };
            let _ = tx.send(DialogResult::ScanTarget(chosen));
            ctx_bg.request_repaint();
        });
    }

    pub fn request_pick_mft_file(&mut self, lang: Language, ctx: &egui::Context) {
        if self.dialog_open {
            return;
        }
        self.dialog_open = true;
        self.target_menu_open = false;
        let tx = self.dialog_tx.clone();
        let ctx_bg = ctx.clone();
        let title = tr(lang, "Выберите дамп $MFT", "Select $MFT dump file").to_string();
        thread::spawn(move || {
            let chosen = dialogs::pick_file(
                &title,
                &[
                    ("MFT Dump (*$MFT;*.mft;*.bin)", "*$MFT*;*.mft;*.bin"),
                    ("All files (*.*)", "*.*"),
                ],
            )
            .map(ScanTarget::MftFile);
            let _ = tx.send(DialogResult::ScanTarget(chosen));
            ctx_bg.request_repaint();
        });
    }

    pub fn request_pick_csv_file(&mut self, lang: Language, ctx: &egui::Context) {
        if self.dialog_open {
            return;
        }
        self.dialog_open = true;
        self.target_menu_open = false;
        let tx = self.dialog_tx.clone();
        let ctx_bg = ctx.clone();
        let title = tr(lang, "Выберите CSV-файл скана", "Select scan CSV file").to_string();
        thread::spawn(move || {
            let chosen = dialogs::pick_file(
                &title,
                &[("CSV Files (*.csv)", "*.csv"), ("All files (*.*)", "*.*")],
            )
            .map(ScanTarget::CsvFile);
            let _ = tx.send(DialogResult::ScanTarget(chosen));
            ctx_bg.request_repaint();
        });
    }

    pub fn capture_baseline_from_current(&mut self) {
        if let Some(ref snap) = self.active_snapshot {
            self.baseline_snapshot = Some(snap.clone());
            self.baseline_created_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            self.recompute_diff();
        }
    }

    pub fn recompute_diff(&mut self) {
        if let (Some(ref before), Some(ref after)) = (&self.baseline_snapshot, &self.active_snapshot)
        {
            self.diff_report = Some(snapshots::compute_diff(before, after, self.size_mode));
        } else {
            self.diff_report = None;
        }
    }

    pub fn request_save_snapshot_zst(&mut self, lang: Language, ctx: &egui::Context) {
        if self.dialog_open || self.snap_io_busy || self.active_snapshot.is_none() {
            return;
        }
        self.dialog_open = true;
        let tx = self.dialog_tx.clone();
        let ctx_bg = ctx.clone();
        let title = tr(
            lang,
            "Сохранить снимок скана (.zst)",
            "Save scan snapshot (.zst)",
        )
        .to_string();
        let def_name = format!(
            "trix_snapshot_{}.zst",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        );
        thread::spawn(move || {
            let chosen = dialogs::pick_save_file(
                &title,
                &def_name,
                "zst",
                &[("Trix Snapshot (*.zst)", "*.zst")],
            );
            let _ = tx.send(DialogResult::SaveSnapshotZst(chosen));
            ctx_bg.request_repaint();
        });
    }

    pub fn request_load_snapshot_zst(&mut self, lang: Language, ctx: &egui::Context) {
        if self.dialog_open || self.snap_io_busy {
            return;
        }
        self.dialog_open = true;
        let tx = self.dialog_tx.clone();
        let ctx_bg = ctx.clone();
        let title = tr(
            lang,
            "Загрузить снимок «До» (.zst)",
            "Load baseline snapshot (.zst)",
        )
        .to_string();
        thread::spawn(move || {
            let chosen = dialogs::pick_file(
                &title,
                &[("Trix Snapshot (*.zst)", "*.zst"), ("All files (*.*)", "*.*")],
            );
            let _ = tx.send(DialogResult::LoadSnapshotZst(chosen));
            ctx_bg.request_repaint();
        });
    }

    pub fn start_duplicate_scan(&mut self, ctx: &egui::Context) {
        let Some(snap) = self.active_snapshot.clone() else {
            return;
        };
        if self.dup_scanning {
            self.cancel_duplicate_scan();
            return;
        }
        self.dup_scanning = true;
        self.dup_report = None;
        self.dup_checked_paths.clear();
        self.dup_progress = DuplicateProgress::default();
        let cancel = Arc::new(AtomicBool::new(false));
        self.dup_cancel = cancel.clone();
        let min_size = self.dup_min_size;
        let (tx, rx) = mpsc::channel();
        self.dup_rx = Some(rx);
        let ctx_bg = ctx.clone();

        thread::Builder::new()
            .name("trix-dup-finder".into())
            .spawn(move || {
                let rep = duplicates::find_duplicates_7stage(&snap, min_size, &cancel, &|p| {
                    let _ = tx.send(DupMsg::Progress(p));
                    ctx_bg.request_repaint();
                });
                let _ = tx.send(DupMsg::Done(rep));
                ctx_bg.request_repaint();
            })
            .expect("spawn dup finder");
        ctx.request_repaint();
    }

    pub fn cancel_duplicate_scan(&mut self) {
        self.dup_cancel.store(true, Ordering::Relaxed);
    }

    pub fn cancel_lookup(&mut self) {
        self.lookup_cancel.store(true, Ordering::Relaxed);
        if let Some(ref mut st) = self.lookup_state {
            st.is_running = false;
        }
        self.lookup_rx = None;
    }

    pub fn close_lookup(&mut self) {
        self.lookup_cancel.store(true, Ordering::Relaxed);
        self.lookup_rx = None;
        self.lookup_state = None;
    }

    pub fn start_lookup(&mut self, kind: LookupKind, lang: Language, ctx: &egui::Context) {
        let Some(node_id) = self.selected_node else {
            return;
        };
        let Some(ref snap) = self.active_snapshot else {
            return;
        };
        let Some(node) = snap.nodes.get(node_id as usize) else {
            return;
        };
        let is_dir = node.is_dir();
        if kind == LookupKind::VirusCheck && is_dir {
            return;
        }
        let name = snap.node_name(node_id).to_string();
        let path = snap.node_path(node_id);
        let display_name = if name.is_empty() { path.clone() } else { name };

        self.lookup_cancel.store(true, Ordering::Relaxed);
        let cancel = Arc::new(AtomicBool::new(false));
        self.lookup_cancel = cancel.clone();
        self.loupe_menu_open = false;

        let init_status = match kind {
            LookupKind::VirusCheck => tr(lang, "Подготовка проверки...", "Preparing scan..."),
            LookupKind::WebSearch => tr(lang, "Подготовка поиска...", "Preparing lookup..."),
        }
        .to_string();

        self.lookup_state = Some(DiskLookupState {
            kind,
            target_name: display_name.clone(),
            target_path: path.clone(),
            is_dir,
            is_running: true,
            status_text: init_status,
            result: None,
            started_at: Instant::now(),
        });

        let (tx, rx) = mpsc::channel();
        self.lookup_rx = Some(rx);
        let ctx_bg = ctx.clone();

        thread::Builder::new()
            .name("trix-file-lookup".into())
            .spawn(move || {
                let on_progress = |msg: String| {
                    let _ = tx.send(LookupEvent::Progress(msg));
                    ctx_bg.request_repaint();
                };
                let res = match kind {
                    LookupKind::VirusCheck => {
                        lookup::run_virus_check(display_name, path, lang, &cancel, &on_progress)
                    }
                    LookupKind::WebSearch => {
                        lookup::run_web_lookup(display_name, path, is_dir, lang, &on_progress)
                    }
                };
                let _ = tx.send(LookupEvent::Done(res));
                ctx_bg.request_repaint();
            })
            .expect("spawn file lookup thread");
        ctx.request_repaint();
    }

    pub fn auto_select_excess_duplicates(&mut self) {
        self.dup_checked_paths.clear();
        if let Some(ref rep) = self.dup_report {
            for grp in &rep.groups {
                // First file is preserved (safest + oldest); mark remaining non-blocked copies
                for f in grp.files.iter().skip(1) {
                    if !f.safety.is_blocked() {
                        self.dup_checked_paths.insert(f.path.clone());
                    }
                }
            }
        }
    }

    pub fn start_delete_checked_duplicates(&mut self, ctx: &egui::Context) {
        if self.dup_deleting || self.dup_checked_paths.is_empty() {
            return;
        }
        let mut batch: Vec<(PathBuf, u64)> = Vec::new();
        if let Some(ref rep) = self.dup_report {
            for grp in &rep.groups {
                for f in &grp.files {
                    if self.dup_checked_paths.contains(&f.path) {
                        batch.push((f.path.clone(), grp.file_size));
                    }
                }
            }
        }
        if batch.is_empty() {
            return;
        }
        self.dup_deleting = true;
        let (tx, rx) = mpsc::channel();
        self.dup_del_rx = Some(rx);
        let ctx_bg = ctx.clone();
        thread::spawn(move || {
            let res = duplicates::recycle_duplicate_paths(&batch);
            let _ = tx.send(res);
            ctx_bg.request_repaint();
        });
        ctx.request_repaint();
    }

    pub fn start_scan(
        &mut self,
        target: ScanTarget,
        lang: Language,
        color_scheme: MapColorScheme,
        ctx: &egui::Context,
    ) {
        if self.is_scanning {
            self.cancel_scan();
        }
        self.stop_watcher();
        self.last_scan_profile = None;
        self.ensure_renderer(ctx);
        self.selected_target = Some(target.clone());
        self.target_menu_open = false;
        self.is_scanning = true;
        self.scan_error = None;
        self.scan_started_at = Some(Instant::now());
        self.current_root_node = 0;
        self.selected_node = None;
        self.hovered_node = None;
        self.session_recycled_bytes = 0;
        self.session_permanently_freed_bytes = 0;
        self.filter_ext = None;
        self.expanded_dirs.clear();
        self.expanded_dirs.insert(0);
        self.last_render_key = None;
        self.live_snapshot.store(None);

        let cancel = Arc::new(AtomicBool::new(false));
        let prog = Arc::new(AtomicU64::new(0));
        self.scan_cancel = cancel.clone();
        self.scan_progress_records = prog.clone();

        let (done_tx, done_rx) = mpsc::channel();
        self.scan_done_rx = Some(done_rx);

        let live_slot = self.live_snapshot.clone();
        let label = target.display_label(lang);
        let perf_profile = self.scan_perf_profile;
        let is_admin = is_running_as_admin();
        let ctx_bg = ctx.clone();

        thread::Builder::new()
            .name("trix-disk-scanner".into())
            .spawn(move || {
                let on_tick = || {
                    ctx_bg.request_repaint();
                };
                let scan_one_volume =
                    |vol_letter: char,
                     vol_lbl: String,
                     vol_fs: String,
                     tot: u64,
                     free: u64,
                     slot: &Arc<ArcSwapOption<ScanSnapshot>>|
                     -> Result<(Arc<ScanSnapshot>, ScanProfile, Option<watcher::UsnBaseline>), String> {
                        let is_ntfs = vol_fs.eq_ignore_ascii_case("NTFS");
                        if is_admin && is_ntfs {
                            match mft_scanner::scan_ntfs_volume(
                                vol_letter,
                                vol_lbl.clone(),
                                tot,
                                free,
                                perf_profile,
                                color_scheme,
                                slot,
                                &cancel,
                                &prog,
                                &on_tick,
                            ) {
                                Ok(out) => Ok((out.snapshot, out.profile, out.usn_baseline)),
                                Err(_) if !cancel.load(Ordering::Relaxed) => {
                                    let root = PathBuf::from(format!("{vol_letter}:\\"));
                                    walk_scanner::scan_folders_parallel(
                                        vec![root],
                                        vol_lbl,
                                        tot,
                                        free,
                                        perf_profile,
                                        color_scheme,
                                        slot,
                                        &cancel,
                                        &prog,
                                        &on_tick,
                                    )
                                    .map(|out| (out.snapshot, out.profile, None))
                                }
                                Err(e) => Err(e),
                            }
                        } else {
                            let root = PathBuf::from(format!("{vol_letter}:\\"));
                            walk_scanner::scan_folders_parallel(
                                vec![root],
                                vol_lbl,
                                tot,
                                free,
                                perf_profile,
                                color_scheme,
                                slot,
                                &cancel,
                                &prog,
                                &on_tick,
                            )
                            .map(|out| (out.snapshot, out.profile, None))
                        }
                    };

                let final_res: Result<
                    (Arc<ScanSnapshot>, Option<ScanProfile>, Option<watcher::UsnBaseline>),
                    String,
                > = match target {
                    ScanTarget::Volume {
                        letter,
                        fs,
                        total_bytes,
                        free_bytes,
                        ..
                    } => scan_one_volume(
                        letter,
                        label.clone(),
                        fs,
                        total_bytes,
                        free_bytes,
                        &live_slot,
                    )
                    .map(|(snap, prof, usn)| (snap, Some(prof), usn)),
                    ScanTarget::Folder(p) => {
                        let (tot, free) = query_volume_space(&p);
                        walk_scanner::scan_folders_parallel(
                            vec![p],
                            label,
                            tot,
                            free,
                            perf_profile,
                            color_scheme,
                            &live_slot,
                            &cancel,
                            &prog,
                            &on_tick,
                        )
                        .map(|out| (out.snapshot, Some(out.profile), None))
                    }
                    ScanTarget::MultiFolders(list) => {
                        let (tot, free) = list
                            .first()
                            .map(|p| query_volume_space(p))
                            .unwrap_or((0, 0));
                        walk_scanner::scan_folders_parallel(
                            list,
                            label,
                            tot,
                            free,
                            perf_profile,
                            color_scheme,
                            &live_slot,
                            &cancel,
                            &prog,
                            &on_tick,
                        )
                        .map(|out| (out.snapshot, Some(out.profile), None))
                    }
                    ScanTarget::MultiTargets { volumes, folders } => {
                        let mut parts = Vec::with_capacity(volumes.len() + folders.len());
                        let sub_slot: Arc<ArcSwapOption<ScanSnapshot>> =
                            Arc::new(ArcSwapOption::empty());
                        for vol in volumes {
                            if cancel.load(Ordering::Relaxed) {
                                break;
                            }
                            let vl = if vol.label.is_empty() {
                                format!("[{}:]", vol.letter)
                            } else {
                                format!("[{}:] {}", vol.letter, vol.label)
                            };
                            if let Ok((arc, _, _)) = scan_one_volume(
                                vol.letter,
                                vl,
                                vol.fs,
                                vol.total_bytes,
                                vol.free_bytes,
                                &sub_slot,
                            ) {
                                sub_slot.store(None);
                                let s = Arc::try_unwrap(arc).unwrap_or_else(|a| (*a).clone());
                                parts.push(s);
                                let merged_live =
                                    model::merge_snapshots(parts.clone(), label.clone(), color_scheme);
                                live_slot.store(Some(Arc::new(merged_live)));
                                on_tick();
                            }
                        }
                        for folder in folders {
                            if cancel.load(Ordering::Relaxed) {
                                break;
                            }
                            let (tot, free) = query_volume_space(&folder);
                            let fl = folder
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .filter(|s| !s.is_empty())
                                .unwrap_or_else(|| folder.to_string_lossy().into_owned());
                            if let Ok(out) = walk_scanner::scan_folders_parallel(
                                vec![folder],
                                fl,
                                tot,
                                free,
                                perf_profile,
                                color_scheme,
                                &sub_slot,
                                &cancel,
                                &prog,
                                &on_tick,
                            ) {
                                sub_slot.store(None);
                                let s =
                                    Arc::try_unwrap(out.snapshot).unwrap_or_else(|a| (*a).clone());
                                parts.push(s);
                                let merged_live =
                                    model::merge_snapshots(parts.clone(), label.clone(), color_scheme);
                                live_slot.store(Some(Arc::new(merged_live)));
                                on_tick();
                            }
                        }
                        if parts.is_empty() {
                            Err(tr(
                                lang,
                                "Не удалось просканировать выбранные цели.",
                                "Failed to scan selected targets.",
                            )
                            .to_string())
                        } else {
                            Ok((
                                Arc::new(model::merge_snapshots(parts, label, color_scheme)),
                                None,
                                None,
                            ))
                        }
                    }
                    ScanTarget::MftFile(p) => mft_scanner::scan_mft_file(
                        &p,
                        perf_profile,
                        color_scheme,
                        &live_slot,
                        &cancel,
                        &prog,
                        &on_tick,
                    )
                    .map(|out| (out.snapshot, Some(out.profile), None)),
                    ScanTarget::CsvFile(p) => model::import_csv_snapshot(&p).map(|mut snap| {
                        snap.apply_ranked_colors(color_scheme);
                        let arc = Arc::new(snap);
                        live_slot.store(Some(arc.clone()));
                        (arc, None, None)
                    }),
                };
                let _ = done_tx.send(ScanDoneMsg::Finished(final_res));
                ctx_bg.request_repaint();
            })
            .expect("spawn disk scanner thread");
        ctx.request_repaint();
    }

    pub fn request_map_render(&mut self, key: MapRenderKey, bg_rgb: [u8; 3], ctx: &egui::Context) {
        if self.last_render_key.as_ref() == Some(&key) {
            return;
        }
        let Some(snap) = self.active_snapshot.clone() else {
            return;
        };
        self.ensure_renderer(ctx);
        self.render_gen = self.render_gen.wrapping_add(1);
        self.last_render_key = Some(key.clone());
        self.is_rendering_map = true;
        if let Some(ref r) = self.renderer {
            r.request(RenderRequest {
                generation: self.render_gen,
                snapshot: snap,
                root_node: key.root_node,
                width: key.width,
                height: key.height,
                dpi_scale: f32::from_bits(key.dpi_bits),
                mode: key.mode,
                size_mode: key.size_mode,
                is_dark: key.is_dark,
                bg_rgb,
                filter_query: key.filter_query,
                filter_ext: key.filter_ext,
                show_labels: key.show_labels,
                show_free_space: key.show_free_space,
                size_unit: key.size_unit,
                lang: key.lang,
                color_scheme: key.color_scheme,
            });
        }
    }

    pub fn poll(
        &mut self,
        lang: Language,
        color_scheme: MapColorScheme,
        auto_scan_on_select: bool,
        reduced_motion: bool,
        ctx: &egui::Context,
    ) -> Option<(bool, String)> {
        let mut toast: Option<(bool, String)> = None;

        // 1. Native picker dialog results
        if let Ok(res) = self.dialog_rx.try_recv() {
            self.dialog_open = false;
            match res {
                DialogResult::ScanTarget(Some(target)) => {
                    if auto_scan_on_select {
                        self.start_scan(target, lang, color_scheme, ctx);
                    } else {
                        self.selected_target = Some(target);
                    }
                }
                DialogResult::ScanTarget(None) => {}
                DialogResult::AddMultiFolder(Some(p)) => {
                    if !self.multi_extra_folders.contains(&p) {
                        self.multi_extra_folders.push(p);
                    }
                }
                DialogResult::AddMultiFolder(None) => {}
                DialogResult::SaveSnapshotZst(Some(path)) => {
                    if let Some(snap) = self.active_snapshot.clone() {
                        self.snap_io_busy = true;
                        let (tx, rx) = mpsc::channel();
                        self.snap_io_rx = Some(rx);
                        let ctx_bg = ctx.clone();
                        thread::spawn(move || {
                            let name = path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| "snapshot.zst".to_string());
                            let r = snapshots::save_snapshot_zst(&snap, &path)
                                .map(|sz| (name, sz));
                            let _ = tx.send(SnapIoMsg::Saved(r));
                            ctx_bg.request_repaint();
                        });
                    }
                }
                DialogResult::SaveSnapshotZst(None) => {}
                DialogResult::LoadSnapshotZst(Some(path)) => {
                    self.snap_io_busy = true;
                    let (tx, rx) = mpsc::channel();
                    self.snap_io_rx = Some(rx);
                    let ctx_bg = ctx.clone();
                    thread::spawn(move || {
                        let name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "snapshot.zst".to_string());
                        let r = snapshots::load_snapshot_zst(&path, color_scheme)
                            .map(|(s, ts)| (Arc::new(s), ts, name));
                        let _ = tx.send(SnapIoMsg::Loaded(r));
                        ctx_bg.request_repaint();
                    });
                }
                DialogResult::LoadSnapshotZst(None) => {}
                DialogResult::ExportCsv(Some((node_id, path))) => {
                    if let Some(snap) = self.active_snapshot.clone() {
                        self.file_op_busy = true;
                        let (tx, rx) = mpsc::channel();
                        self.file_op_rx = Some(rx);
                        let ctx_bg = ctx.clone();
                        let name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "export.csv".to_string());
                        thread::spawn(move || {
                            let res = file_ops::export_subtree_to_csv(&snap, node_id, &path);
                            let _ = tx.send(FileOpDone::ExportedCsv { name, res });
                            ctx_bg.request_repaint();
                        });
                    }
                }
                DialogResult::ExportCsv(None) => {}
                DialogResult::ImportKbOverlay(Some(path)) => {
                    self.kb_import_path = path.to_string_lossy().into_owned();
                    self.kb_import_error = None;
                }
                DialogResult::ImportKbOverlay(None) => {}
            }
        }

        // 2. Snapshot save/load background results
        if let Some(ref rx) = self.snap_io_rx {
            if let Ok(msg) = rx.try_recv() {
                self.snap_io_busy = false;
                self.snap_io_rx = None;
                match msg {
                    SnapIoMsg::Saved(Ok((name, sz))) => {
                        let sz_s = format_bytes_lang(sz, lang);
                        toast = Some((
                            true,
                            match lang {
                                Language::Ru => format!("Снимок сохранён: {name} ({sz_s})."),
                                Language::En => format!("Snapshot saved: {name} ({sz_s})."),
                            },
                        ));
                    }
                    SnapIoMsg::Saved(Err(e)) => toast = Some((false, e)),
                    SnapIoMsg::Loaded(Ok((snap, ts, name))) => {
                        self.baseline_snapshot = Some(snap);
                        self.baseline_created_unix = ts;
                        self.recompute_diff();
                        toast = Some((
                            true,
                            match lang {
                                Language::Ru => format!("Снимок «До» загружен: {name}."),
                                Language::En => format!("Baseline snapshot loaded: {name}."),
                            },
                        ));
                    }
                    SnapIoMsg::Loaded(Err(e)) => toast = Some((false, e)),
                }
            }
        }

        // 3. Duplicate finder background messages
        let mut dup_finished = false;
        if let Some(ref rx) = self.dup_rx {
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    DupMsg::Progress(p) => self.dup_progress = p,
                    DupMsg::Done(rep) => {
                        let grp_cnt = rep.groups.len();
                        let wasted_s = format_bytes_lang(rep.wasted_bytes, lang);
                        self.dup_report = Some(rep);
                        self.dup_scanning = false;
                        dup_finished = true;
                        toast = Some((
                            true,
                            match lang {
                                Language::Ru => {
                                    format!("Найдено групп дубликатов: {grp_cnt} (лишнее: {wasted_s}).")
                                }
                                Language::En => {
                                    format!("Found {grp_cnt} duplicate groups (wasted: {wasted_s}).")
                                }
                            },
                        ));
                    }
                }
            }
        }
        if dup_finished {
            self.dup_rx = None;
        }

        // 3b. File virus check / web lookup background messages
        let mut lookup_finished = false;
        if let Some(ref rx) = self.lookup_rx {
            while let Ok(ev) = rx.try_recv() {
                if let Some(ref mut st) = self.lookup_state {
                    match ev {
                        LookupEvent::Progress(msg) => st.status_text = msg,
                        LookupEvent::Done(res) => {
                            st.is_running = false;
                            st.result = Some(res);
                            lookup_finished = true;
                        }
                    }
                }
            }
        }
        if lookup_finished {
            self.lookup_rx = None;
        }

        // 3c. Background offline local file inspection
        let mut inspect_done = false;
        if let Some(ref rx) = self.local_inspect_rx {
            while let Ok((cache_key, insp)) = rx.try_recv() {
                if self.local_inspect_cache.len() >= 256 {
                    self.local_inspect_cache.clear();
                }
                let matches_active = self.active_snapshot.as_ref().zip(self.selected_node).is_some_and(
                    |(snap, nid)| snap.node_path(nid).eq_ignore_ascii_case(&insp.path),
                );
                if matches_active {
                    self.active_local_inspect = Some(insp.clone());
                    self.local_inspect_loading_path = None;
                }
                self.local_inspect_cache.insert(cache_key, insp);
                inspect_done = true;
            }
        }
        if inspect_done {
            self.local_inspect_rx = None;
        }
        self.ensure_local_inspection_for_selected(lang, ctx);

        // 4. Duplicate Recycle Bin delete result
        if let Some(ref rx) = self.dup_del_rx {
            if let Ok(rep) = rx.try_recv() {
                self.dup_deleting = false;
                self.dup_del_rx = None;
                // Drop deleted paths from report in place
                let removed = self.dup_checked_paths.clone();
                if let Some(ref mut report) = self.dup_report {
                    let mut new_groups = Vec::new();
                    let mut tot_files = 0usize;
                    let mut tot_wasted = 0u64;
                    for mut g in std::mem::take(&mut report.groups) {
                        g.files.retain(|f| f.path.exists() || !removed.contains(&f.path));
                        if g.files.len() >= 2 {
                            tot_files += g.files.len();
                            tot_wasted = tot_wasted.saturating_add(g.wasted_bytes());
                            new_groups.push(g);
                        }
                    }
                    report.groups = new_groups;
                    report.total_duplicate_files = tot_files;
                    report.wasted_bytes = tot_wasted;
                }
                self.dup_checked_paths.retain(|p| p.exists());
                let freed_s = format_bytes_lang(rep.freed_bytes, lang);
                toast = Some((
                    rep.failed == 0,
                    match lang {
                        Language::Ru => format!(
                            "В Корзину: {} ({freed_s}, место занято до очистки Корзины). Заблокировано: {}. Ошибок: {}.",
                            rep.recycled, rep.blocked, rep.failed
                        ),
                        Language::En => format!(
                            "Recycled: {} ({freed_s}, space remains used until Recycle Bin is emptied). Blocked: {}. Failed: {}.",
                            rep.recycled, rep.blocked, rep.failed
                        ),
                    },
                ));
            }
        }

        // 4b. Background file operations (Recycle Bin, Shift+Del, Paste, CSV export)
        if let Some(ref rx) = self.file_op_rx {
            if let Ok(done) = rx.try_recv() {
                self.file_op_busy = false;
                self.file_op_rx = None;
                match done {
                    FileOpDone::Deleted {
                        node_id,
                        live_volume_free,
                        res,
                    } => match res {
                        Ok(outcome) => {
                            if let Some(ref mut arc) = self.active_snapshot {
                                let snap = Arc::make_mut(arc);
                                snap.apply_node_state(node_id, outcome.state);
                                if let Some(free) = live_volume_free {
                                    if !snap.root_path.starts_with('[') {
                                        snap.volume_free_bytes = free;
                                    }
                                }
                            }
                            match outcome.state {
                                model::FileNodeState::MovedToRecycleBin => {
                                    self.session_recycled_bytes = self
                                        .session_recycled_bytes
                                        .saturating_add(outcome.moved_to_recycle_bytes);
                                }
                                model::FileNodeState::PermanentlyDeleted => {
                                    self.session_permanently_freed_bytes = self
                                        .session_permanently_freed_bytes
                                        .saturating_add(outcome.physically_freed_bytes);
                                }
                                _ => {}
                            }
                            if self.selected_node == Some(node_id)
                                && outcome.state != model::FileNodeState::Unconfirmed
                            {
                                self.selected_node = None;
                            }
                            self.last_render_key = None;
                            let (ok, msg) = match outcome.state {
                                model::FileNodeState::PermanentlyDeleted => {
                                    let fs =
                                        format_bytes_lang(outcome.physically_freed_bytes, lang);
                                    (
                                        true,
                                        match lang {
                                            Language::Ru => format!(
                                                "Удалено безвозвратно: {} ({fs} физически освобождено).",
                                                outcome.removed_items
                                            ),
                                            Language::En => format!(
                                                "Permanently deleted: {} ({fs} physically freed).",
                                                outcome.removed_items
                                            ),
                                        },
                                    )
                                }
                                model::FileNodeState::MovedToRecycleBin => {
                                    let fs =
                                        format_bytes_lang(outcome.moved_to_recycle_bytes, lang);
                                    (
                                        true,
                                        match lang {
                                            Language::Ru => format!(
                                                "Перемещено в Корзину: {fs} — место на диске остаётся занятым до очистки Корзины."
                                            ),
                                            Language::En => format!(
                                                "Moved to Recycle Bin: {fs} — disk space remains used until Recycle Bin is emptied."
                                            ),
                                        },
                                    )
                                }
                                model::FileNodeState::Unavailable => (
                                    true,
                                    match lang {
                                        Language::Ru => {
                                            "Файл или папка больше недоступны на диске.".to_string()
                                        }
                                        Language::En => {
                                            "File or folder is no longer available on disk."
                                                .to_string()
                                        }
                                    },
                                ),
                                model::FileNodeState::Unconfirmed => (
                                    false,
                                    outcome.warning.unwrap_or_else(|| {
                                        match lang {
                                            Language::Ru => {
                                                "Удаление не подтверждено: объект остался на диске."
                                                    .to_string()
                                            }
                                            Language::En => {
                                                "Deletion unconfirmed: object remains on disk."
                                                    .to_string()
                                            }
                                        }
                                    }),
                                ),
                                _ => (
                                    true,
                                    match lang {
                                        Language::Ru => "Убрано из исходной папки.".to_string(),
                                        Language::En => "Removed from source folder.".to_string(),
                                    },
                                ),
                            };
                            toast = Some((ok, msg));
                        }
                        Err(e) => toast = Some((false, e)),
                    },
                    FileOpDone::Pasted { res } => match res {
                        Ok((cnt, bytes)) => {
                            let bs = format_bytes_lang(bytes, lang);
                            toast = Some((
                                true,
                                match lang {
                                    Language::Ru => format!(
                                        "Вставлено объектов: {cnt} ({bs}). Нажмите «Обновить», чтобы увидеть на карте."
                                    ),
                                    Language::En => format!(
                                        "Pasted {cnt} items ({bs}). Refresh to update the treemap."
                                    ),
                                },
                            ));
                        }
                        Err(e) => toast = Some((false, e)),
                    },
                    FileOpDone::ExportedCsv { name, res } => match res {
                        Ok((rows, bytes)) => {
                            let bs = format_bytes_lang(bytes, lang);
                            toast = Some((
                                true,
                                match lang {
                                    Language::Ru => {
                                        format!("CSV сохранён: {name} ({rows} строк, {bs}).")
                                    }
                                    Language::En => {
                                        format!("CSV exported: {name} ({rows} rows, {bs}).")
                                    }
                                },
                            ));
                        }
                        Err(e) => toast = Some((false, e)),
                    },
                }
            }
        }

        // 4c. Smart Uninstall analysis & execution events
        let mut sa_done = false;
        if let Some(ref rx) = self.smart_analysis_rx {
            while let Ok(ev) = rx.try_recv() {
                if let Some(ref mut st) = self.smart_modal {
                    match ev {
                        SmartAnalysisEvent::Progress(msg) => st.status_text = msg,
                        SmartAnalysisEvent::Ready(res) => {
                            st.is_analyzing = false;
                            sa_done = true;
                            match res {
                                Ok(plan) => {
                                    st.checked_ids.clear();
                                    for it in &plan.items {
                                        if it.confidence
                                            == crate::uninstaller::traces::TraceConfidence::High
                                        {
                                            st.checked_ids.insert(it.id.clone());
                                        }
                                    }
                                    st.mode = if plan.matched_app.is_some()
                                        || plan.local_uninstaller.is_some()
                                    {
                                        SmartRemovalMode::OfficialThenTraces
                                    } else {
                                        SmartRemovalMode::ForceFullWithTraces
                                    };
                                    st.plan = Some(plan);
                                }
                                Err(e) => st.error = Some(e),
                            }
                        }
                    }
                }
            }
        }
        if sa_done {
            self.smart_analysis_rx = None;
        }

        let mut se_done = false;
        if let Some(ref rx) = self.smart_exec_rx {
            while let Ok(ev) = rx.try_recv() {
                if let Some(ref mut st) = self.smart_modal {
                    match ev {
                        SmartExecEvent::Progress(msg) => st.status_text = msg,
                        SmartExecEvent::Done(res) => {
                            st.is_executing = false;
                            se_done = true;
                            match res {
                                Ok(rep) => {
                                    let removed_primary = st.mode != SmartRemovalMode::TracesOnly
                                        && !st.target_path.exists();
                                    let nid = st.target_node_id;
                                    if removed_primary {
                                        if let Some(ref mut arc) = self.active_snapshot {
                                            Arc::make_mut(arc).apply_node_state(
                                                nid,
                                                model::FileNodeState::MovedToRecycleBin,
                                            );
                                        }
                                        self.session_recycled_bytes = self
                                            .session_recycled_bytes
                                            .saturating_add(rep.cleanup.freed_bytes);
                                        if self.selected_node == Some(nid) {
                                            self.selected_node = None;
                                        }
                                        self.last_render_key = None;
                                    }
                                    let fs = format_bytes_lang(rep.cleanup.freed_bytes, lang);
                                    toast = Some((
                                        true,
                                        match lang {
                                            Language::Ru => format!(
                                                "Умное удаление завершено: в Корзину {}, реестр {} ({fs}, место освободится после очистки Корзины).",
                                                rep.cleanup.files_recycled,
                                                rep.cleanup.reg_deleted
                                            ),
                                            Language::En => format!(
                                                "Smart Uninstall done: recycled {}, registry {} ({fs}, space frees after emptying Recycle Bin).",
                                                rep.cleanup.files_recycled,
                                                rep.cleanup.reg_deleted
                                            ),
                                        },
                                    ));
                                    st.exec_report = Some(rep);
                                }
                                Err(e) => st.error = Some(e),
                            }
                        }
                    }
                }
            }
        }
        if se_done {
            self.smart_exec_rx = None;
        }

        // 5. Pull latest lock-free ArcSwap snapshot (~100ms updates strictly while scanning!)
        if self.is_scanning {
            let loaded = self.live_snapshot.load_full();
            if let Some(snap) = loaded {
                let ptr = Arc::as_ptr(&snap) as usize;
                if ptr != self.last_snap_ptr {
                    self.last_snap_ptr = ptr;
                    let max_id = snap.nodes.len().saturating_sub(1) as u32;
                    if self.current_root_node > max_id {
                        self.current_root_node = 0;
                    }
                    if self.selected_node.is_some_and(|s| s > max_id) {
                        self.selected_node = None;
                    }
                    self.active_snapshot = Some(snap);
                }
            }
        }

        // 6. Scan completion
        if let Some(ref rx) = self.scan_done_rx {
            if let Ok(ScanDoneMsg::Finished(res)) = rx.try_recv() {
                self.is_scanning = false;
                self.scan_done_rx = None;
                self.live_snapshot.store(None);
                self.stop_watcher();
                match res {
                    Ok((snap, profile, usn_baseline)) => {
                        let ptr = Arc::as_ptr(&snap) as usize;
                        self.last_snap_ptr = ptr;
                        self.last_scan_profile = profile;
                        let should_watch = snap.is_complete
                            && !snap.is_cancelled
                            && snap.scan_engine != ScanEngine::CsvImport
                            && !snap.target_label.starts_with("MFT: ")
                            && !snap.root_path.starts_with('[');
                        if should_watch {
                            if let Some(baseline) = usn_baseline {
                                let mut map = HashMap::with_capacity(snap.nodes.len());
                                for (i, n) in snap.nodes.iter().enumerate() {
                                    if n.file_index != 0 {
                                        if !n.is_hardlink_dup() {
                                            map.insert(n.file_index, i as u32);
                                        } else {
                                            map.entry(n.file_index).or_insert(i as u32);
                                        }
                                    }
                                }
                                self.file_index_map = map;
                                self.watch_root_path =
                                    Some(PathBuf::from(format!("{}:\\", baseline.letter)));
                                let w = watcher::spawn_usn_watcher(baseline, ctx);
                                self.watch_status = FsWatchStatus::Active {
                                    engine: w.engine,
                                    label: w.label.clone(),
                                };
                                self.watcher = Some(w);
                            } else {
                                let root_dir = PathBuf::from(&snap.root_path);
                                if root_dir.is_dir() {
                                    self.watch_root_path = Some(root_dir.clone());
                                    let w = watcher::spawn_dir_watcher(root_dir, ctx);
                                    self.watch_status = FsWatchStatus::Active {
                                        engine: w.engine,
                                        label: w.label.clone(),
                                    };
                                    self.watcher = Some(w);
                                }
                            }
                        }
                        self.active_snapshot = Some(snap);
                        self.last_render_key = None;
                        if self.baseline_snapshot.is_some() {
                            self.recompute_diff();
                        }
                        if self.map_mode == MapMode::Sunburst {
                            self.trigger_sunburst_anim(reduced_motion);
                        }
                    }
                    Err(err) => {
                        self.last_scan_profile = None;
                        self.scan_error = Some(err.clone());
                        toast = Some((false, err));
                    }
                }
            }
        }

        // 6b. Incremental live filesystem events (USN Journal / ReadDirectoryChangesW).
        // Baseline `.zst` snapshots are NEVER mutated here — only `active_snapshot` updates.
        let mut watch_stopped: Option<FsWatchStatus> = None;
        let mut live_events = Vec::new();
        if let Some(ref w) = self.watcher {
            for _ in 0..64 {
                match w.rx.try_recv() {
                    Ok(ev) => live_events.push(ev),
                    Err(_) => break,
                }
            }
        }
        if !live_events.is_empty() {
            let mut any_changed = false;
            let mut refresh_vol_free = false;
            for ev in live_events {
                match ev {
                    LiveFsEvent::Usn(changes) => {
                        if let Some(ref mut arc) = self.active_snapshot {
                            let snap = Arc::make_mut(arc);
                            for ch in changes {
                                match ch {
                                    watcher::UsnChange::Created {
                                        file_index,
                                        parent_index,
                                        name,
                                        is_dir,
                                    } => {
                                        if let Some(&pnid) = self.file_index_map.get(&parent_index)
                                        {
                                            let full = PathBuf::from(snap.node_path(pnid)).join(&name);
                                            if let Some((log, phys, mtime)) =
                                                watcher::query_live_file_stats(&full)
                                            {
                                                if let Some(nid) = snap.add_live_child(
                                                    pnid,
                                                    &name,
                                                    is_dir,
                                                    log,
                                                    phys,
                                                    mtime,
                                                    file_index,
                                                    color_scheme,
                                                ) {
                                                    self.file_index_map.insert(file_index, nid);
                                                    any_changed = true;
                                                    refresh_vol_free = true;
                                                }
                                            }
                                        }
                                    }
                                    watcher::UsnChange::Deleted {
                                        file_index,
                                        parent_index,
                                        name,
                                    } => {
                                        let target_nid = self
                                            .file_index_map
                                            .get(&file_index)
                                            .copied()
                                            .or_else(|| {
                                                self.file_index_map.get(&parent_index).and_then(
                                                    |&pnid| {
                                                        snap.node_children(pnid)
                                                            .iter()
                                                            .copied()
                                                            .find(|&cid| {
                                                                snap.node_name(cid)
                                                                    .eq_ignore_ascii_case(&name)
                                                            })
                                                    },
                                                )
                                            });
                                        if let Some(nid) = target_nid {
                                            let st = if snap
                                                .nodes
                                                .get(nid as usize)
                                                .is_some_and(|n| n.is_hardlink_dup())
                                            {
                                                model::FileNodeState::RemovedFromSource
                                            } else {
                                                model::FileNodeState::PermanentlyDeleted
                                            };
                                            snap.apply_node_state(nid, st);
                                            any_changed = true;
                                            refresh_vol_free = true;
                                        }
                                    }
                                    watcher::UsnChange::Renamed {
                                        file_index,
                                        new_name,
                                    } => {
                                        if let Some(&nid) = self.file_index_map.get(&file_index) {
                                            snap.rename_live_node(nid, &new_name, color_scheme);
                                            any_changed = true;
                                        }
                                    }
                                    watcher::UsnChange::Moved {
                                        file_index,
                                        new_parent_index,
                                        new_name,
                                    } => {
                                        if let Some(&nid) = self.file_index_map.get(&file_index) {
                                            if let Some(&new_pnid) =
                                                self.file_index_map.get(&new_parent_index)
                                            {
                                                if snap.move_live_node(
                                                    nid,
                                                    new_pnid,
                                                    &new_name,
                                                    color_scheme,
                                                ) {
                                                    any_changed = true;
                                                    refresh_vol_free = true;
                                                }
                                            } else if new_name.starts_with("$R")
                                                && new_name.len() >= 8
                                            {
                                                snap.apply_node_state(
                                                    nid,
                                                    model::FileNodeState::MovedToRecycleBin,
                                                );
                                                any_changed = true;
                                                refresh_vol_free = true;
                                            }
                                        }
                                    }
                                    watcher::UsnChange::MovedToRecycleBin { file_index } => {
                                        if let Some(&nid) = self.file_index_map.get(&file_index) {
                                            snap.apply_node_state(
                                                nid,
                                                model::FileNodeState::MovedToRecycleBin,
                                            );
                                            any_changed = true;
                                            refresh_vol_free = true;
                                        }
                                    }
                                    watcher::UsnChange::SizeChanged { file_index } => {
                                        if let Some(&nid) = self.file_index_map.get(&file_index) {
                                            let full = PathBuf::from(snap.node_path(nid));
                                            if let Some((log, phys, mtime)) =
                                                watcher::query_live_file_stats(&full)
                                            {
                                                snap.update_live_file_size(nid, log, phys, mtime);
                                                any_changed = true;
                                                refresh_vol_free = true;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    LiveFsEvent::Path(changes) => {
                        let root_opt = self.watch_root_path.clone();
                        if let (Some(ref mut arc), Some(root_dir)) =
                            (&mut self.active_snapshot, root_opt)
                        {
                            let snap = Arc::make_mut(arc);
                            let split_rel = |rel: &str| -> (String, String) {
                                let clean = rel.trim().trim_matches(['\\', '/']);
                                match clean.rfind(['\\', '/']) {
                                    Some(i) => (
                                        clean[..i].to_string(),
                                        clean[i + 1..].to_string(),
                                    ),
                                    None => (String::new(), clean.to_string()),
                                }
                            };
                            for ch in changes {
                                match ch {
                                    watcher::PathChange::Created { rel_path } => {
                                        let (par_rel, name) = split_rel(&rel_path);
                                        if !name.is_empty() {
                                            if let Some(pnid) = snap.find_node_by_rel_path(&par_rel)
                                            {
                                                let full = root_dir.join(&rel_path);
                                                if let Some((log, phys, mtime)) =
                                                    watcher::query_live_file_stats(&full)
                                                {
                                                    let is_dir = full.is_dir();
                                                    if snap
                                                        .add_live_child(
                                                            pnid,
                                                            &name,
                                                            is_dir,
                                                            log,
                                                            phys,
                                                            mtime,
                                                            0,
                                                            color_scheme,
                                                        )
                                                        .is_some()
                                                    {
                                                        any_changed = true;
                                                        refresh_vol_free = true;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    watcher::PathChange::Deleted { rel_path } => {
                                        if let Some(nid) = snap.find_node_by_rel_path(&rel_path) {
                                            snap.apply_node_state(
                                                nid,
                                                model::FileNodeState::RemovedFromSource,
                                            );
                                            any_changed = true;
                                            refresh_vol_free = true;
                                        }
                                    }
                                    watcher::PathChange::Renamed {
                                        old_rel_path,
                                        new_rel_path,
                                    } => {
                                        if let Some(nid) = snap.find_node_by_rel_path(&old_rel_path)
                                        {
                                            let upper = new_rel_path.to_ascii_uppercase();
                                            if upper.contains("$RECYCLE.BIN") {
                                                snap.apply_node_state(
                                                    nid,
                                                    model::FileNodeState::MovedToRecycleBin,
                                                );
                                                any_changed = true;
                                                refresh_vol_free = true;
                                            } else {
                                                let (new_par_rel, new_name) =
                                                    split_rel(&new_rel_path);
                                                if let Some(new_pnid) =
                                                    snap.find_node_by_rel_path(&new_par_rel)
                                                {
                                                    if snap.move_live_node(
                                                        nid,
                                                        new_pnid,
                                                        &new_name,
                                                        color_scheme,
                                                    ) {
                                                        any_changed = true;
                                                    }
                                                } else if !new_name.is_empty() {
                                                    snap.rename_live_node(
                                                        nid,
                                                        &new_name,
                                                        color_scheme,
                                                    );
                                                    any_changed = true;
                                                }
                                            }
                                        }
                                    }
                                    watcher::PathChange::SizeChanged { rel_path } => {
                                        if let Some(nid) = snap.find_node_by_rel_path(&rel_path) {
                                            let full = root_dir.join(&rel_path);
                                            if let Some((log, phys, mtime)) =
                                                watcher::query_live_file_stats(&full)
                                            {
                                                snap.update_live_file_size(nid, log, phys, mtime);
                                                any_changed = true;
                                                refresh_vol_free = true;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    LiveFsEvent::WatchLost {
                        reason_ru,
                        reason_en,
                    } => {
                        watch_stopped = Some(FsWatchStatus::Lost {
                            reason_ru,
                            reason_en,
                        });
                    }
                    LiveFsEvent::WatchUnavailable {
                        reason_ru,
                        reason_en,
                    } => {
                        watch_stopped = Some(FsWatchStatus::Unavailable {
                            reason_ru,
                            reason_en,
                        });
                    }
                }
            }
            if refresh_vol_free {
                if let Some(ref mut arc) = self.active_snapshot {
                    if !arc.root_path.starts_with('[') {
                        if let Some(free) = file_ops::query_volume_free_bytes(&arc.root_path) {
                            Arc::make_mut(arc).volume_free_bytes = free;
                        }
                    }
                }
            }
            if any_changed {
                self.last_render_key = None;
            }
            if let Some(st) = watch_stopped {
                self.stop_watcher();
                self.watch_status = st;
            }
        }

        // 7. Finished background map texture upload
        if let Some(ref r) = self.renderer {
            if let Some(out) = r.try_recv_latest() {
                let image = egui::ColorImage::from_rgba_unmultiplied(
                    [out.width as usize, out.height as usize],
                    &out.rgba,
                );
                if let Some(ref mut tex) = self.map_texture {
                    tex.set(image, egui::TextureOptions::NEAREST);
                } else {
                    self.map_texture = Some(ctx.load_texture(
                        "disk_analyzer_map_tex",
                        image,
                        egui::TextureOptions::NEAREST,
                    ));
                }
                if out.generation >= self.render_gen {
                    self.is_rendering_map = false;
                }
                self.last_render_output = Some(out);
            }
        }

        toast
    }

    pub fn is_local_inspect_busy(&self) -> bool {
        self.local_inspect_rx.is_some()
    }

    pub fn open_kb_import_dialog(&mut self, lang: Language) {
        if self.dialog_open {
            return;
        }
        self.dialog_open = true;
        let tx = self.dialog_tx.clone();
        let title = tr(
            lang,
            "Выберите пакет базы знаний (.trixkb.zst / .zst)",
            "Choose knowledge base bundle (.trixkb.zst / .zst)",
        )
        .to_string();
        thread::spawn(move || {
            let p = dialogs::pick_file(
                &title,
                &[("Trix KB bundle (*.zst)", "*.zst"), ("All files (*.*)", "*.*")],
            );
            let _ = tx.send(DialogResult::ImportKbOverlay(p));
        });
    }

    /// Triggers a single fast 100% offline inspection (SHA-256, PE meta, embedded + .cat signature,
    /// KB, masquerading checks) when the user selects a different file. Zero idle CPU & zero network.
    pub fn ensure_local_inspection_for_selected(&mut self, lang: Language, ctx: &egui::Context) {
        let Some(ref snap) = self.active_snapshot else {
            self.active_local_inspect = None;
            self.local_inspect_loading_path = None;
            self.last_inspected_node = None;
            return;
        };
        let Some(node_id) = self.selected_node else {
            self.active_local_inspect = None;
            self.local_inspect_loading_path = None;
            self.last_inspected_node = None;
            return;
        };
        let snap_ptr = Arc::as_ptr(snap) as usize;
        if self.last_inspected_node == Some((snap_ptr, node_id)) {
            return;
        }
        self.last_inspected_node = Some((snap_ptr, node_id));
        let Some(node) = snap.nodes.get(node_id as usize) else {
            self.active_local_inspect = None;
            self.local_inspect_loading_path = None;
            return;
        };
        if node.is_dir() {
            self.local_inspect_cancel.store(true, Ordering::Relaxed);
            self.local_inspect_rx = None;
            self.active_local_inspect = None;
            self.local_inspect_loading_path = None;
            return;
        }
        let path = snap.node_path(node_id);
        let name = snap.node_name(node_id).to_string();
        let display_name = if name.is_empty() { path.clone() } else { name };
        let size_bytes = node.logical_size;
        let cache_key = (path.to_lowercase(), size_bytes, node.modified_unix);

        if let Some(cached) = self.local_inspect_cache.get(&cache_key) {
            self.local_inspect_cancel.store(true, Ordering::Relaxed);
            self.local_inspect_rx = None;
            self.active_local_inspect = Some(cached.clone());
            self.local_inspect_loading_path = None;
            return;
        }

        self.local_inspect_cancel.store(true, Ordering::Relaxed);
        let cancel = Arc::new(AtomicBool::new(false));
        self.local_inspect_cancel = cancel.clone();
        self.active_local_inspect = None;
        self.local_inspect_loading_path = Some(path.clone());

        let (tx, rx) = mpsc::channel();
        self.local_inspect_rx = Some(rx);
        let ctx_bg = ctx.clone();
        thread::Builder::new()
            .name("trix-local-inspect".into())
            .spawn(move || {
                let insp = lookup::inspect_local_file_offline(
                    display_name,
                    path,
                    size_bytes,
                    false,
                    lang,
                    &cancel,
                );
                if !cancel.load(Ordering::Relaxed) {
                    let _ = tx.send((cache_key, insp));
                    ctx_bg.request_repaint();
                }
            })
            .expect("spawn local file inspector");
        ctx.request_repaint();
    }

    pub fn drill_down(&mut self, node_id: u32, reduced_motion: bool) {
        let is_dir = self
            .active_snapshot
            .as_ref()
            .and_then(|s| s.nodes.get(node_id as usize))
            .is_some_and(|n| n.is_dir());
        if is_dir {
            self.current_root_node = node_id;
            self.selected_node = Some(node_id);
            self.expanded_dirs.insert(node_id);
            self.last_render_key = None;
            if self.map_mode == MapMode::Sunburst {
                self.trigger_sunburst_anim(reduced_motion);
            }
        }
    }

    pub fn navigate_up(&mut self, reduced_motion: bool) {
        if let Some(ref snap) = self.active_snapshot {
            if let Some(n) = snap.nodes.get(self.current_root_node as usize) {
                if n.parent != NO_NODE && n.parent != self.current_root_node {
                    self.current_root_node = n.parent;
                    self.selected_node = Some(n.parent);
                    self.expanded_dirs.insert(n.parent);
                    self.last_render_key = None;
                    if self.map_mode == MapMode::Sunburst {
                        self.trigger_sunburst_anim(reduced_motion);
                    }
                }
            }
        }
    }

    pub fn select_and_reveal(&mut self, node_id: u32) {
        self.selected_node = Some(node_id);
        if let Some(ref snap) = self.active_snapshot {
            for anc in snap.ancestors(node_id) {
                self.expanded_dirs.insert(anc);
            }
        }
    }

    /// Collapses every unrelated branch in the top tree, expands only the path to `node_id`
    /// (plus `node_id` itself if it is a folder), and requests auto-scrolling to that row.
    pub fn focus_node_in_tree(&mut self, node_id: u32) {
        self.selected_node = Some(node_id);
        self.expanded_dirs.clear();
        self.expanded_dirs.insert(self.current_root_node);
        if let Some(ref snap) = self.active_snapshot {
            for anc in snap.ancestors(node_id) {
                if snap.nodes.get(anc as usize).is_some_and(|n| n.is_dir()) {
                    self.expanded_dirs.insert(anc);
                }
            }
        }
        self.scroll_to_selected_row = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk_analyzer::model::{node_flags, ExtRegistry, FileNode, ScanEngine, StringPool};

    #[test]
    fn focus_node_in_tree_collapses_unrelated_branches() {
        let mut pool = StringPool::default();
        let (r, rl) = pool.push("D:");
        let (a, al) = pool.push("Alpha");
        let (b, bl) = pool.push("Beta");
        let (f, fl) = pool.push("file.bin");
        let mut ext = ExtRegistry::default();
        let eid = ext.intern("file.bin");
        ext.add_file(eid, 100, 100);
        let mut snap = ScanSnapshot {
            target_label: "D:".into(),
            root_path: "D:\\".into(),
            scan_engine: ScanEngine::NtfsMft,
            is_complete: true,
            is_cancelled: false,
            error: None,
            elapsed_ms: 1,
            scanned_files: 1,
            scanned_dirs: 2,
            skipped_errors: 0,
            cloud_placeholders: 0,
            hardlink_dups: 0,
            volume_total_bytes: 1000,
            volume_free_bytes: 500,
            nodes: vec![
                FileNode {
                    parent: NO_NODE,
                    name_off: r,
                    name_len: rl,
                    flags: node_flags::DIR,
                    ..Default::default()
                },
                FileNode {
                    parent: 0,
                    name_off: a,
                    name_len: al,
                    flags: node_flags::DIR,
                    ..Default::default()
                },
                FileNode {
                    parent: 0,
                    name_off: b,
                    name_len: bl,
                    flags: node_flags::DIR,
                    ..Default::default()
                },
                FileNode {
                    parent: 2,
                    name_off: f,
                    name_len: fl,
                    ext_id: eid,
                    logical_size: 100,
                    physical_size: 100,
                    ..Default::default()
                },
            ],
            children: Vec::new(),
            strings: pool,
            ext_stats: ext.stats,
            ext_order_phys: Vec::new(),
            ext_order_log: Vec::new(),
        };
        snap.finalize_tree();

        let mut ctrl = DiskAnalyzerController::default();
        ctrl.active_snapshot = Some(Arc::new(snap));
        ctrl.expanded_dirs.insert(1); // Alpha open
        ctrl.expanded_dirs.insert(2); // Beta open

        ctrl.focus_node_in_tree(3); // Click file inside Beta
        assert_eq!(ctrl.selected_node, Some(3));
        assert!(ctrl.scroll_to_selected_row);
        assert!(ctrl.expanded_dirs.contains(&0));
        assert!(ctrl.expanded_dirs.contains(&2));
        assert!(!ctrl.expanded_dirs.contains(&1), "unrelated Alpha branch must collapse");
    }

    #[test]
    fn completed_multi_drive_scan_is_not_overwritten_by_stale_live_snapshot() {
        let make_snap = |lbl: &str, bytes: u64| {
            let mut pool = StringPool::default();
            let (r, rl) = pool.push(lbl);
            let (f, fl) = pool.push("x.bin");
            let mut ext = ExtRegistry::default();
            let eid = ext.intern("x.bin");
            ext.add_file(eid, bytes, bytes);
            let mut s = ScanSnapshot {
                target_label: lbl.into(),
                root_path: format!("{lbl}\\"),
                scan_engine: ScanEngine::NtfsMft,
                is_complete: true,
                is_cancelled: false,
                error: None,
                elapsed_ms: 1,
                scanned_files: 1,
                scanned_dirs: 0,
                skipped_errors: 0,
                cloud_placeholders: 0,
                hardlink_dups: 0,
                volume_total_bytes: bytes,
                volume_free_bytes: 0,
                nodes: vec![
                    FileNode {
                        parent: NO_NODE,
                        name_off: r,
                        name_len: rl,
                        flags: node_flags::DIR,
                        ..Default::default()
                    },
                    FileNode {
                        parent: 0,
                        name_off: f,
                        name_len: fl,
                        ext_id: eid,
                        logical_size: bytes,
                        physical_size: bytes,
                        ..Default::default()
                    },
                ],
                children: Vec::new(),
                strings: pool,
                ext_stats: ext.stats,
                ext_order_phys: Vec::new(),
                ext_order_log: Vec::new(),
            };
            s.finalize_tree();
            s
        };

        let stale_single = Arc::new(make_snap("D:", 100));
        let merged = Arc::new(model::merge_snapshots(
            vec![make_snap("C:", 200), make_snap("D:", 100)],
            "[C:, D:]".into(),
            MapColorScheme::ClassicWiz,
        ));

        let mut ctrl = DiskAnalyzerController::default();
        ctrl.is_scanning = false;
        ctrl.live_snapshot.store(Some(stale_single));
        ctrl.active_snapshot = Some(merged.clone());

        let ctx = egui::Context::default();
        let _ = ctrl.poll(Language::Ru, MapColorScheme::ClassicWiz, false, true, &ctx);
        let kept = ctrl.active_snapshot.as_ref().expect("merged snapshot kept");
        assert_eq!(kept.target_label, "[C:, D:]");
        assert_eq!(kept.root_size(SizeMode::Physical), 300);
    }
}
