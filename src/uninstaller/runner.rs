use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::tweaks::registry_cleanup::{
    capture_backup_entries, execute_targets, save_last_backup, RegTarget,
};
use crate::uninstaller::inventory::{extract_exe_path, InstalledApp, InstallerKind};
use crate::uninstaller::traces::{
    is_hard_blocked_fs_path, is_hard_blocked_reg_path, TraceItem, TraceKind,
};

#[derive(Debug, Clone)]
pub struct TraceCleanupReport {
    pub reg_deleted: usize,
    pub files_recycled: usize,
    pub reboot_scheduled: usize,
    pub services_removed: usize,
    pub tasks_removed: usize,
    pub skipped: usize,
    pub freed_bytes: u64,
    pub backup_saved: bool,
}

fn hidden_cmd(program: &str) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

/// Repairs broken MSI `MsiExec /I{GUID}` uninstall commands into `/X{GUID}`.
fn fix_msi_install_switch(cmd: &str) -> String {
    let low = cmd.to_ascii_lowercase();
    if !low.contains("msiexec") {
        return cmd.to_string();
    }
    // Replace `/i` or `-i` before whitespace or `{` with `/X`
    let mut out = cmd.to_string();
    for needle in ["/I{", "/i{", "-I{", "-i{", "/I ", "/i ", "-I ", "-i "] {
        if let Some(pos) = out.find(needle) {
            let suffix = &needle[2..];
            out.replace_range(pos..pos + needle.len(), &format!("/X{suffix}"));
            break;
        }
    }
    out
}

/// Builds the exact command line to execute for a given app and mode.
pub fn build_uninstall_command(app: &InstalledApp, fast_silent: bool) -> Option<String> {
    if app.installer_kind == InstallerKind::Leftover {
        return None;
    }
    if fast_silent {
        if let Some(ref quiet) = app.quiet_uninstall_string {
            let q = fix_msi_install_switch(quiet.trim());
            if !q.is_empty() {
                return Some(q);
            }
        }
        if app.installer_kind == InstallerKind::Msi {
            if let Some(ref code) = app.product_code {
                return Some(format!("msiexec.exe /X{code} /qn /norestart"));
            }
        }
        let base = app.uninstall_string.as_deref()?.trim();
        if base.is_empty() {
            return None;
        }
        let fixed = fix_msi_install_switch(base);
        let low = fixed.to_ascii_lowercase();
        let cmd = match app.installer_kind {
            InstallerKind::Msi => {
                if !low.contains("/qn") && !low.contains("/quiet") {
                    format!("{fixed} /qn /norestart")
                } else {
                    fixed
                }
            }
            InstallerKind::InnoSetup => {
                if !low.contains("/verysilent") && !low.contains("/silent") {
                    format!("{fixed} /VERYSILENT /SUPPRESSMSGBOXES /NORESTART")
                } else {
                    fixed
                }
            }
            InstallerKind::Nsis => {
                if !low.contains(" /s") {
                    format!("{fixed} /S")
                } else {
                    fixed
                }
            }
            InstallerKind::Squirrel => {
                if !low.contains(" -s") && !low.contains("--silent") {
                    format!("{fixed} -s")
                } else {
                    fixed
                }
            }
            InstallerKind::WixBurn => {
                let mut s = fixed;
                if !low.contains("/uninstall") {
                    s.push_str(" /uninstall");
                }
                if !low.contains("/quiet") && !low.contains("/passive") {
                    s.push_str(" /quiet /norestart");
                }
                s
            }
            InstallerKind::StandardExe => fixed,
            InstallerKind::Leftover => return None,
        };
        return Some(cmd);
    }

    let raw = app.uninstall_string.as_deref()?.trim();
    if raw.is_empty() {
        return None;
    }
    Some(fix_msi_install_switch(raw))
}

#[cfg(target_os = "windows")]
pub fn run_command_in_job_object(cmd_line: &str, work_dir: Option<&Path>) -> Result<u32, String> {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::thread;
    use std::time::{Duration, Instant};

    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    const INFINITE: u32 = 0xFFFF_FFFF;
    const JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION: i32 = 1;

    struct HandleGuard(*mut c_void);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        lp_reserved: *mut u16,
        lp_desktop: *mut u16,
        lp_title: *mut u16,
        dw_x: u32,
        dw_y: u32,
        dw_x_size: u32,
        dw_y_size: u32,
        dw_x_count_chars: u32,
        dw_y_count_chars: u32,
        dw_fill_attribute: u32,
        dw_flags: u32,
        w_show_window: u16,
        cb_reserved2: u16,
        lp_reserved2: *mut u8,
        h_std_input: *mut c_void,
        h_std_output: *mut c_void,
        h_std_error: *mut c_void,
    }

    #[repr(C)]
    struct ProcessInformation {
        h_process: *mut c_void,
        h_thread: *mut c_void,
        dw_process_id: u32,
        dw_thread_id: u32,
    }

    #[repr(C)]
    struct JobObjectBasicAccountingInformation {
        total_user_time: i64,
        total_kernel_time: i64,
        this_period_total_user_time: i64,
        this_period_total_kernel_time: i64,
        total_page_fault_count: u32,
        total_processes: u32,
        active_processes: u32,
        total_terminated_processes: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(
            lp_job_attributes: *const c_void,
            lp_name: *const u16,
        ) -> *mut c_void;
        fn AssignProcessToJobObject(h_job: *mut c_void, h_process: *mut c_void) -> i32;
        fn QueryInformationJobObject(
            h_job: *mut c_void,
            info_class: i32,
            info: *mut c_void,
            info_len: u32,
            return_len: *mut u32,
        ) -> i32;
        fn CreateProcessW(
            lp_application_name: *const u16,
            lp_command_line: *mut u16,
            lp_process_attributes: *const c_void,
            lp_thread_attributes: *const c_void,
            b_inherit_handles: i32,
            dw_creation_flags: u32,
            lp_environment: *const c_void,
            lp_current_directory: *const u16,
            lp_startup_info: *const StartupInfoW,
            lp_process_information: *mut ProcessInformation,
        ) -> i32;
        fn ResumeThread(h_thread: *mut c_void) -> u32;
        fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
        fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }

    let mut wide_cmd: Vec<u16> = std::ffi::OsStr::new(cmd_line)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let wide_cwd: Option<Vec<u16>> = work_dir.filter(|d| d.is_dir()).map(|d| {
        d.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    });

    unsafe {
        let job = HandleGuard(CreateJobObjectW(ptr::null(), ptr::null()));
        let mut si: StartupInfoW = std::mem::zeroed();
        si.cb = size_of::<StartupInfoW>() as u32;
        let mut pi: ProcessInformation = std::mem::zeroed();

        let ok = CreateProcessW(
            ptr::null(),
            wide_cmd.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_SUSPENDED,
            ptr::null(),
            wide_cwd.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
            &si,
            &mut pi,
        );
        if ok == 0 {
            let err = GetLastError();
            return Err(format!("Не удалось запустить деинсталлятор (код {err}): {cmd_line}"));
        }

        let proc_guard = HandleGuard(pi.h_process);
        let thread_guard = HandleGuard(pi.h_thread);

        let assigned = if !job.0.is_null() {
            AssignProcessToJobObject(job.0, proc_guard.0) != 0
        } else {
            false
        };

        ResumeThread(thread_guard.0);

        WaitForSingleObject(proc_guard.0, INFINITE);
        let mut exit_code: u32 = 0;
        let _ = GetExitCodeProcess(proc_guard.0, &mut exit_code);

        if assigned {
            let deadline = Instant::now() + Duration::from_secs(15 * 60);
            while Instant::now() < deadline {
                let mut info: JobObjectBasicAccountingInformation = std::mem::zeroed();
                let mut ret_len: u32 = 0;
                let q_ok = QueryInformationJobObject(
                    job.0,
                    JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION,
                    (&mut info as *mut _) as *mut c_void,
                    size_of::<JobObjectBasicAccountingInformation>() as u32,
                    &mut ret_len,
                );
                if q_ok == 0 || info.active_processes == 0 {
                    break;
                }
                thread::sleep(Duration::from_millis(150));
            }
        }

        Ok(exit_code)
    }
}

#[cfg(not(target_os = "windows"))]
pub fn run_command_in_job_object(_cmd_line: &str, _work_dir: Option<&Path>) -> Result<u32, String> {
    Err("Доступно только в Windows".to_string())
}

/// Runs an uninstaller command inside a Job Object, retrying up to 8 times on MSI busy (code 1618)
/// and giving Windows a brief settling pause before scanning leftover traces or launching the next app.
pub fn run_uninstall_command_reliable(cmd_line: &str, work_dir: Option<&Path>) -> Result<u32, String> {
    const ERROR_INSTALL_ALREADY_RUNNING: u32 = 1618;
    const MAX_ATTEMPTS: usize = 8;

    let mut attempt = 0usize;
    loop {
        attempt += 1;
        let code = run_command_in_job_object(cmd_line, work_dir)?;
        if code == ERROR_INSTALL_ALREADY_RUNNING && attempt < MAX_ATTEMPTS {
            std::thread::sleep(std::time::Duration::from_millis(1500));
            continue;
        }
        if !is_cancel_exit_code(code) {
            std::thread::sleep(std::time::Duration::from_millis(350));
        }
        return Ok(code);
    }
}

pub fn is_cancel_exit_code(exit_code: u32) -> bool {
    exit_code == 1602 || exit_code == 1223
}

pub fn detect_uninstall_cancelled(app: &InstalledApp, exit_code: u32) -> bool {
    if app.registry_subkey.is_empty() {
        return false;
    }
    if is_cancel_exit_code(exit_code) {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        use winreg::enums::{
            HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
        };
        use winreg::RegKey;

        let h = if app.registry_hive == "HKLM" {
            HKEY_LOCAL_MACHINE
        } else {
            HKEY_CURRENT_USER
        };
        let flags = KEY_READ | if app.wow32 { KEY_WOW64_32KEY } else { KEY_WOW64_64KEY };
        let key_path = format!(
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{}",
            app.registry_subkey
        );
        let reg_still_exists = RegKey::predef(h)
            .open_subkey_with_flags(&key_path, flags)
            .is_ok();
        let files_still_exist = app
            .install_location
            .as_ref()
            .is_some_and(|p| p.is_dir())
            || app
                .uninstall_string
                .as_deref()
                .and_then(extract_exe_path)
                .is_some_and(|p| p.is_file());
        return reg_still_exists && files_still_exist;
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = app;
        false
    }
}

/// Safely moves a file or folder to the Windows Recycle Bin (`FO_DELETE` + `FOF_ALLOWUNDO`).
pub fn move_to_recycle_bin(path: &Path) -> bool {
    if is_hard_blocked_fs_path(path) || !path.exists() {
        return false;
    }
    #[cfg(target_os = "windows")]
    {
        use std::ffi::c_void;
        use std::os::windows::ffi::OsStrExt;
        use std::ptr;

        const FO_DELETE: u32 = 3;
        const FOF_SILENT: u16 = 0x0004;
        const FOF_NOCONFIRMATION: u16 = 0x0010;
        const FOF_ALLOWUNDO: u16 = 0x0040;
        const FOF_NOERRORUI: u16 = 0x0400;

        #[repr(C)]
        struct ShFileOpStructW {
            hwnd: *mut c_void,
            w_func: u32,
            p_from: *const u16,
            p_to: *const u16,
            f_flags: u16,
            f_any_operations_aborted: i32,
            h_name_mappings: *mut c_void,
            lpsz_progress_title: *const u16,
        }

        #[link(name = "shell32")]
        extern "system" {
            fn SHFileOperationW(lp_file_op: *mut ShFileOpStructW) -> i32;
        }

        // Double-null-terminated UTF-16 path list required by SHFileOperationW
        let mut from: Vec<u16> = path.as_os_str().encode_wide().collect();
        from.push(0);
        from.push(0);

        let mut op = ShFileOpStructW {
            hwnd: ptr::null_mut(),
            w_func: FO_DELETE,
            p_from: from.as_ptr(),
            p_to: ptr::null(),
            f_flags: FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI,
            f_any_operations_aborted: 0,
            h_name_mappings: ptr::null_mut(),
            lpsz_progress_title: ptr::null(),
        };

        let res = unsafe { SHFileOperationW(&mut op) };
        res == 0 && op.f_any_operations_aborted == 0 && !path.exists()
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

#[cfg(target_os = "windows")]
fn schedule_tree_delete_on_reboot(path: &Path) -> usize {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 0x0000_0004;

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }

    if is_hard_blocked_fs_path(path) || !path.exists() {
        return 0;
    }
    let mut scheduled = 0usize;
    let mut dirs_to_schedule = Vec::new();
    if path.is_file() {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        wide.push(0);
        if unsafe { MoveFileExW(wide.as_ptr(), ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) != 0 } {
            scheduled += 1;
        }
        return scheduled;
    }

    let mut stack = vec![path.to_path_buf()];
    while let Some(cur) = stack.pop() {
        if let Ok(entries) = fs::read_dir(&cur) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.is_file() {
                    let mut wide: Vec<u16> = p.as_os_str().encode_wide().collect();
                    wide.push(0);
                    if unsafe {
                        MoveFileExW(wide.as_ptr(), ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) != 0
                    } {
                        scheduled += 1;
                    }
                }
            }
        }
        dirs_to_schedule.push(cur);
    }
    // Schedule empty directories bottom-up after files
    for dir in dirs_to_schedule.into_iter().rev() {
        let mut wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
        wide.push(0);
        let _ = unsafe { MoveFileExW(wide.as_ptr(), ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
    }
    scheduled
}

fn split_reg_parent_and_name(subkey: &str) -> (String, String) {
    if let Some(pos) = subkey.rfind('\\') {
        (subkey[..pos].to_string(), subkey[pos + 1..].to_string())
    } else {
        (String::new(), subkey.to_string())
    }
}

pub fn execute_trace_cleanup(
    items: &[TraceItem],
    selected_ids: &HashSet<String>,
) -> TraceCleanupReport {
    let mut report = TraceCleanupReport {
        reg_deleted: 0,
        files_recycled: 0,
        reboot_scheduled: 0,
        services_removed: 0,
        tasks_removed: 0,
        skipped: 0,
        freed_bytes: 0,
        backup_saved: false,
    };

    // 1. Collect selected registry targets (skipping children whose parent key is already selected)
    let mut selected_key_prefixes: Vec<String> = Vec::new();
    for item in items {
        if item.kind == TraceKind::RegistryKey && selected_ids.contains(&item.id) {
            if let (Some(hive), Some(ref subkey)) = (item.hive, &item.subkey) {
                if !is_hard_blocked_reg_path(hive, subkey) {
                    selected_key_prefixes.push(format!(
                        "{}|{}|{}",
                        hive,
                        if item.wow32 { "32" } else { "64" },
                        subkey.to_ascii_lowercase()
                    ));
                }
            }
        }
    }
    selected_key_prefixes.sort_by_key(|s| s.len());
    let mut top_prefixes: Vec<String> = Vec::new();
    for p in selected_key_prefixes {
        let covered = top_prefixes.iter().any(|root| {
            p == *root || p.strip_prefix(root).is_some_and(|rest| rest.starts_with('\\'))
        });
        if !covered {
            top_prefixes.push(p);
        }
    }

    let mut reg_targets: Vec<RegTarget> = Vec::new();
    let mut seen_reg = HashSet::new();
    for item in items {
        if !selected_ids.contains(&item.id) {
            continue;
        }
        match item.kind {
            TraceKind::RegistryKey => {
                if let (Some(hive), Some(ref subkey)) = (item.hive, &item.subkey) {
                    if is_hard_blocked_reg_path(hive, subkey) {
                        report.skipped += 1;
                        continue;
                    }
                    let full_id = format!(
                        "{hive}|{}|{}",
                        if item.wow32 { "32" } else { "64" },
                        subkey.to_ascii_lowercase()
                    );
                    if !top_prefixes.iter().any(|t| *t == full_id) {
                        continue; // covered by parent key deletion
                    }
                    if seen_reg.insert(full_id) {
                        let (parent_path, subkey_name) = split_reg_parent_and_name(subkey);
                        reg_targets.push(RegTarget::DeleteKey {
                            hive,
                            parent_path,
                            subkey_name,
                            wow32: item.wow32,
                            est_bytes: item.size_bytes,
                            preview: item.path.clone(),
                        });
                    }
                }
            }
            TraceKind::RegistryValue => {
                if let (Some(hive), Some(ref subkey), Some(ref vname)) =
                    (item.hive, &item.subkey, &item.value_name)
                {
                    if is_hard_blocked_reg_path(hive, subkey) {
                        report.skipped += 1;
                        continue;
                    }
                    let key_id = format!(
                        "{hive}|{}|{}",
                        if item.wow32 { "32" } else { "64" },
                        subkey.to_ascii_lowercase()
                    );
                    let covered = top_prefixes.iter().any(|root| {
                        key_id == *root
                            || key_id
                                .strip_prefix(root)
                                .is_some_and(|rest| rest.starts_with('\\'))
                    });
                    if covered {
                        continue;
                    }
                    let uniq = format!("{key_id}|V|{}", vname.to_ascii_lowercase());
                    if seen_reg.insert(uniq) {
                        reg_targets.push(RegTarget::DeleteValue {
                            hive,
                            key_path: subkey.clone(),
                            wow32: item.wow32,
                            value_name: vname.clone(),
                            est_bytes: item.size_bytes,
                            preview: item.path.clone(),
                        });
                    }
                }
            }
            _ => {}
        }
    }

    if !reg_targets.is_empty() {
        let entries = capture_backup_entries(&reg_targets);
        if !entries.is_empty() && save_last_backup(entries).is_ok() {
            report.backup_saved = true;
        }
        let (deleted, freed, skipped) = execute_targets(&reg_targets);
        report.reg_deleted = deleted;
        report.freed_bytes = report.freed_bytes.saturating_add(freed);
        report.skipped += skipped;
    }

    // 2. Services, Scheduled Tasks, and Filesystem (Recycle Bin -> Reboot Queue)
    for item in items {
        if !selected_ids.contains(&item.id) {
            continue;
        }
        match item.kind {
            TraceKind::Service => {
                let _ = hidden_cmd("sc").args(["stop", &item.path]).output();
                if let Ok(out) = hidden_cmd("sc").args(["delete", &item.path]).output() {
                    if out.status.success() {
                        report.services_removed += 1;
                    } else {
                        report.skipped += 1;
                    }
                } else {
                    report.skipped += 1;
                }
            }
            TraceKind::ScheduledTask => {
                if let Ok(out) = hidden_cmd("schtasks")
                    .args(["/Delete", "/TN", &item.path, "/F"])
                    .output()
                {
                    if out.status.success() {
                        report.tasks_removed += 1;
                    } else {
                        report.skipped += 1;
                    }
                } else {
                    report.skipped += 1;
                }
            }
            TraceKind::Folder | TraceKind::File | TraceKind::Shortcut => {
                let p = Path::new(&item.path);
                if is_hard_blocked_fs_path(p) {
                    report.skipped += 1;
                    continue;
                }
                if !p.exists() {
                    continue;
                }
                if move_to_recycle_bin(p) {
                    report.files_recycled += item.file_count.max(1);
                    report.freed_bytes = report.freed_bytes.saturating_add(item.size_bytes);
                } else {
                    #[cfg(target_os = "windows")]
                    {
                        let sched = schedule_tree_delete_on_reboot(p);
                        if sched > 0 {
                            report.reboot_scheduled += sched;
                        } else {
                            report.skipped += 1;
                        }
                    }
                    #[cfg(not(target_os = "windows"))]
                    {
                        report.skipped += 1;
                    }
                }
            }
            TraceKind::RegistryKey | TraceKind::RegistryValue => {}
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn mk_app(kind: InstallerKind, uninst: Option<&str>, quiet: Option<&str>) -> InstalledApp {
        InstalledApp {
            id: "test".to_string(),
            name: "Demo".to_string(),
            version: "1.0".to_string(),
            publisher: "Acme".to_string(),
            install_date_raw: String::new(),
            install_date_display: "—".to_string(),
            size_bytes: 0,
            size_estimated: false,
            install_location: Some(PathBuf::from(r"C:\Apps\Demo")),
            uninstall_string: uninst.map(String::from),
            quiet_uninstall_string: quiet.map(String::from),
            display_icon: None,
            url_info_about: None,
            registry_hive: "HKCU",
            registry_subkey: "Demo".to_string(),
            wow32: false,
            regedit_path: String::new(),
            arch_label: "User",
            installer_kind: kind,
            product_code: Some("{12345678-1234-1234-1234-1234567890AB}".to_string()),
            is_system_component: false,
            is_leftover_only: false,
            leftover_origin: None,
        }
    }

    #[test]
    fn builds_msi_fix_and_silent_commands_by_installer_kind() {
        let msi = mk_app(
            InstallerKind::Msi,
            Some("MsiExec.exe /I{12345678-1234-1234-1234-1234567890AB}"),
            None,
        );
        assert_eq!(
            build_uninstall_command(&msi, false).as_deref(),
            Some("MsiExec.exe /X{12345678-1234-1234-1234-1234567890AB}")
        );
        assert_eq!(
            build_uninstall_command(&msi, true).as_deref(),
            Some("msiexec.exe /X{12345678-1234-1234-1234-1234567890AB} /qn /norestart")
        );

        let inno = mk_app(
            InstallerKind::InnoSetup,
            Some(r#""C:\Apps\Demo\unins000.exe""#),
            None,
        );
        assert_eq!(
            build_uninstall_command(&inno, true).as_deref(),
            Some(r#""C:\Apps\Demo\unins000.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART"#)
        );

        let nsis = mk_app(
            InstallerKind::Nsis,
            Some(r"C:\Apps\Demo\uninstall.exe"),
            None,
        );
        assert_eq!(
            build_uninstall_command(&nsis, true).as_deref(),
            Some(r"C:\Apps\Demo\uninstall.exe /S")
        );

        let sq = mk_app(
            InstallerKind::Squirrel,
            Some(r"C:\Apps\Demo\Update.exe --uninstall"),
            None,
        );
        assert_eq!(
            build_uninstall_command(&sq, true).as_deref(),
            Some(r"C:\Apps\Demo\Update.exe --uninstall -s")
        );

        let burn = mk_app(
            InstallerKind::WixBurn,
            Some(r#""C:\ProgramData\Package Cache\setup.exe" /uninstall"#),
            None,
        );
        assert_eq!(
            build_uninstall_command(&burn, true).as_deref(),
            Some(r#""C:\ProgramData\Package Cache\setup.exe" /uninstall /quiet /norestart"#)
        );

        let custom = mk_app(
            InstallerKind::StandardExe,
            Some(r"C:\Apps\Demo\Remove.exe"),
            None,
        );
        assert_eq!(
            build_uninstall_command(&custom, true).as_deref(),
            Some(r"C:\Apps\Demo\Remove.exe")
        );
    }

    #[test]
    fn detects_cancel_exit_codes() {
        assert!(is_cancel_exit_code(1602));
        assert!(is_cancel_exit_code(1223));
        assert!(!is_cancel_exit_code(0));
        assert!(!is_cancel_exit_code(1));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn runs_trivial_process_inside_job_object() {
        let code = run_command_in_job_object("cmd.exe /C exit 0", None)
            .expect("Job Object execution should succeed");
        assert_eq!(code, 0);
    }
}
