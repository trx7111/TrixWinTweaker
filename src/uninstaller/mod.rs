pub mod icons_extract;
pub mod inventory;
pub mod leftovers;
pub mod runner;
pub mod traces;

#[allow(unused_imports)]
pub use icons_extract::extract_app_icon_rgba;
#[allow(unused_imports)]
pub use inventory::{
    open_in_regedit, open_web_search, scan_installed_apps, InstalledApp, InstallerKind,
    LeftoverOrigin,
};
#[allow(unused_imports)]
pub use leftovers::{
    deferred_entry_for_app_id, remove_deferred_leftover, save_deferred_leftover,
};
#[allow(unused_imports)]
pub use runner::{
    build_uninstall_command, detect_uninstall_cancelled, execute_trace_cleanup,
    run_command_in_job_object, run_command_in_job_object_opts, run_uninstall_command_reliable,
    run_uninstall_command_reliable_opts, TraceCleanupReport,
};
#[allow(unused_imports)]
pub use traces::{scan_app_traces, AppTracesReport, TraceConfidence, TraceItem, TraceKind};
