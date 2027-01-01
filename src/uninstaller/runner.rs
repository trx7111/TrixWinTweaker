use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::tweaks::registry_cleanup::{
    capture_backup_entries, execute_targets, save_last_backup_for_operation, RegTarget,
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
    pub backup_error: Option<String>,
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

fn normalize_button_caption(raw: &str) -> String {
    let stripped: String = raw.chars().filter(|&c| c != '&').collect();
    stripped
        .trim()
        .trim_end_matches(['>', '<', '.', '!', '?', '…', ' ', '\t', '\r', '\n'])
        .trim()
        .to_lowercase()
}

pub(crate) fn is_reboot_dialog_text(text: &str) -> bool {
    let low = text.to_lowercase();
    const REBOOT_MARKERS: &[&str] = &[
        "перезагруз",
        "перезапустить компьютер",
        "перезапустить сейчас",
        "требуется перезагрузка",
        "restart your computer",
        "restart the computer",
        "restart now",
        "restart windows",
        "reboot",
    ];
    REBOOT_MARKERS.iter().any(|m| low.contains(m))
}

pub(crate) fn classify_dialog_button(raw_caption: &str, is_reboot_dialog: bool) -> bool {
    let norm = normalize_button_caption(raw_caption);
    if norm.is_empty() {
        return false;
    }

    if is_reboot_dialog {
        const DEFER_BUTTONS: &[&str] = &[
            "нет",
            "no",
            "позже",
            "later",
            "перезагрузить позже",
            "restart later",
            "reboot later",
            "не перезагружать",
            "do not restart",
            "don't restart",
            "нет, я перезагружу компьютер позже",
            "no, i will restart the computer later",
            "отмена",
            "cancel",
            "закрыть",
            "close",
        ];
        return DEFER_BUTTONS.contains(&norm.as_str());
    }

    const REJECT_SUBSTRINGS: &[&str] = &[
        "отмен",
        "cancel",
        "назад",
        "back",
        "исправ",
        "repair",
        "измен",
        "modify",
        "change",
        "переустанов",
        "reinstall",
        "перезагруз",
        "restart",
        "reboot",
        "помощ",
        "help",
        "подробн",
        "details",
    ];
    if REJECT_SUBSTRINGS.iter().any(|bad| norm.contains(bad)) {
        return false;
    }

    const ALLOW_EXACT: &[&str] = &[
        // Russian
        "да",
        "да, удалить",
        "да для всех",
        "удалить",
        "удалить всё",
        "удалить все",
        "удалить программу",
        "деинсталлировать",
        "далее",
        "вперёд",
        "вперед",
        "ок",
        "готово",
        "завершить",
        "закрыть",
        "продолжить",
        "принять",
        "подтвердить",
        "начать",
        "начать удаление",
        "выполнить",
        // English
        "yes",
        "yes to all",
        "yes, uninstall",
        "yes, remove",
        "uninstall",
        "uninstall now",
        "remove",
        "remove all",
        "next",
        "ok",
        "finish",
        "done",
        "close",
        "continue",
        "accept",
        "confirm",
        "start",
        "proceed",
    ];
    if ALLOW_EXACT.contains(&norm.as_str()) {
        return true;
    }

    if (norm.starts_with("удалить ") || norm.starts_with("uninstall "))
        && !norm.contains("не ")
        && !norm.contains("don't")
        && !norm.contains("do not")
    {
        return true;
    }

    false
}

#[cfg(target_os = "windows")]
mod auto_click {
    use std::collections::{HashMap, HashSet};
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::time::{Duration, Instant};

    use super::{classify_dialog_button, is_reboot_dialog_text};

    const GWL_STYLE: i32 = -16;
    const BM_CLICK: u32 = 0x00F5;
    const JOB_OBJECT_BASIC_PROCESS_ID_LIST: i32 = 3;
    const TOP_WINDOW_COOLDOWN: Duration = Duration::from_millis(800);
    const CHILD_BUTTON_COOLDOWN: Duration = Duration::from_millis(1200);
    const MAX_COMBINED_TEXT_CHARS: usize = 4096;

    #[repr(C)]
    struct JobObjectBasicProcessIdList {
        number_of_assigned_processes: u32,
        number_of_process_ids_in_list: u32,
        process_id_list: [usize; 64],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn QueryInformationJobObject(
            h_job: *mut c_void,
            info_class: i32,
            info: *mut c_void,
            info_len: u32,
            return_len: *mut u32,
        ) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(
            lp_enum_func: unsafe extern "system" fn(*mut c_void, isize) -> i32,
            l_param: isize,
        ) -> i32;
        fn EnumChildWindows(
            h_wnd_parent: *mut c_void,
            lp_enum_func: unsafe extern "system" fn(*mut c_void, isize) -> i32,
            l_param: isize,
        ) -> i32;
        fn GetWindowThreadProcessId(hwnd: *mut c_void, lpdw_process_id: *mut u32) -> u32;
        fn IsWindowVisible(hwnd: *mut c_void) -> i32;
        fn IsWindowEnabled(hwnd: *mut c_void) -> i32;
        fn GetClassNameW(hwnd: *mut c_void, lp_class_name: *mut u16, n_max_count: i32) -> i32;
        fn GetWindowTextW(hwnd: *mut c_void, lp_string: *mut u16, n_max_count: i32) -> i32;
        fn GetWindowLongW(hwnd: *mut c_void, n_index: i32) -> i32;
        fn PostMessageW(hwnd: *mut c_void, msg: u32, w_param: usize, l_param: isize) -> i32;
    }

    pub(super) fn collect_job_pids(
        job: *mut c_void,
        assigned: bool,
        primary_pid: u32,
    ) -> HashSet<u32> {
        let mut pids = HashSet::new();
        pids.insert(primary_pid);
        if assigned && !job.is_null() {
            unsafe {
                let mut list: JobObjectBasicProcessIdList = std::mem::zeroed();
                let mut ret_len: u32 = 0;
                let ok = QueryInformationJobObject(
                    job,
                    JOB_OBJECT_BASIC_PROCESS_ID_LIST,
                    (&mut list as *mut _) as *mut c_void,
                    size_of::<JobObjectBasicProcessIdList>() as u32,
                    &mut ret_len,
                );
                if ok != 0 {
                    let count = (list.number_of_process_ids_in_list as usize).min(64);
                    for &raw_pid in &list.process_id_list[..count] {
                        if raw_pid != 0 {
                            pids.insert(raw_pid as u32);
                        }
                    }
                }
            }
        }
        pids
    }

    unsafe fn read_window_text(hwnd: *mut c_void) -> String {
        let mut buf = [0u16; 512];
        let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if len <= 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..len as usize])
    }

    unsafe fn read_window_class_lower(hwnd: *mut c_void) -> String {
        let mut buf = [0u16; 128];
        let len = GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if len <= 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..len as usize]).to_ascii_lowercase()
    }

    unsafe fn is_push_button_child(child: *mut c_void) -> bool {
        let cls = read_window_class_lower(child);
        if cls == "button" {
            let style = GetWindowLongW(child, GWL_STYLE) & 0x0F;
            // BS_PUSHBUTTON (0x00), BS_DEFPUSHBUTTON (0x01), BS_COMMANDLINK (0x0E), BS_DEFCOMMANDLINK (0x0F)
            matches!(style, 0x00 | 0x01 | 0x0E | 0x0F)
        } else {
            matches!(cls.as_str(), "tbutton" | "tnewbutton" | "tbitbtn")
        }
    }

    struct TopEnumCtx<'a> {
        allowed_pids: &'a HashSet<u32>,
        cooldowns: &'a mut HashMap<isize, Instant>,
        now: Instant,
    }

    struct ChildEnumCtx {
        combined_text: String,
        buttons: Vec<(isize, String)>,
    }

    unsafe extern "system" fn enum_child_cb(child: *mut c_void, l_param: isize) -> i32 {
        let ctx = &mut *(l_param as *mut ChildEnumCtx);
        if IsWindowVisible(child) == 0 {
            return 1;
        }
        let text = read_window_text(child);
        if !text.is_empty() && ctx.combined_text.len() < MAX_COMBINED_TEXT_CHARS {
            ctx.combined_text.push('\n');
            let remaining = MAX_COMBINED_TEXT_CHARS.saturating_sub(ctx.combined_text.len());
            for ch in text.chars() {
                if ch.len_utf8() > remaining
                    || ctx.combined_text.len() + ch.len_utf8() > MAX_COMBINED_TEXT_CHARS
                {
                    break;
                }
                ctx.combined_text.push(ch);
            }
        }
        if IsWindowEnabled(child) != 0 && !text.is_empty() && is_push_button_child(child) {
            ctx.buttons.push((child as isize, text));
        }
        1
    }

    unsafe extern "system" fn enum_top_cb(top_hwnd: *mut c_void, l_param: isize) -> i32 {
        let ctx = &mut *(l_param as *mut TopEnumCtx<'_>);
        if IsWindowVisible(top_hwnd) == 0 || IsWindowEnabled(top_hwnd) == 0 {
            return 1;
        }
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(top_hwnd, &mut pid);
        if !ctx.allowed_pids.contains(&pid) {
            return 1;
        }

        let top_key = top_hwnd as isize;
        if let Some(&last) = ctx.cooldowns.get(&top_key) {
            if ctx.now.duration_since(last) < TOP_WINDOW_COOLDOWN {
                return 1;
            }
        }

        let mut child_ctx = ChildEnumCtx {
            combined_text: read_window_text(top_hwnd),
            buttons: Vec::new(),
        };
        let child_ptr = (&mut child_ctx as *mut ChildEnumCtx) as isize;
        EnumChildWindows(top_hwnd, enum_child_cb, child_ptr);

        if child_ctx.buttons.is_empty() {
            return 1;
        }

        let is_reboot = is_reboot_dialog_text(&child_ctx.combined_text);
        for (child_key, caption) in child_ctx.buttons {
            if let Some(&last) = ctx.cooldowns.get(&child_key) {
                if ctx.now.duration_since(last) < CHILD_BUTTON_COOLDOWN {
                    continue;
                }
            }
            if classify_dialog_button(&caption, is_reboot) {
                let _ = PostMessageW(child_key as *mut c_void, BM_CLICK, 0, 0);
                ctx.cooldowns.insert(child_key, ctx.now);
                ctx.cooldowns.insert(top_key, ctx.now);
                break; // max 1 click per top-level dialog per tick
            }
        }
        1
    }

    pub(super) fn click_job_uninstaller_dialogs(
        allowed_pids: &HashSet<u32>,
        cooldowns: &mut HashMap<isize, Instant>,
    ) {
        if allowed_pids.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut top_ctx = TopEnumCtx {
            allowed_pids,
            cooldowns,
            now,
        };
        unsafe {
            EnumWindows(enum_top_cb, (&mut top_ctx as *mut TopEnumCtx<'_>) as isize);
        }
    }
}

#[cfg(target_os = "windows")]
#[allow(dead_code)]
pub fn run_command_in_job_object(cmd_line: &str, work_dir: Option<&Path>) -> Result<u32, String> {
    run_command_in_job_object_opts(cmd_line, work_dir, false)
}

#[cfg(target_os = "windows")]
pub fn run_command_in_job_object_opts(
    cmd_line: &str,
    work_dir: Option<&Path>,
    auto_click_dialogs: bool,
) -> Result<u32, String> {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::thread;
    use std::time::{Duration, Instant};

    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    const INFINITE: u32 = 0xFFFF_FFFF;
    const WAIT_OBJECT_0: u32 = 0;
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

        let mut exit_code: u32 = 0;
        if !auto_click_dialogs {
            WaitForSingleObject(proc_guard.0, INFINITE);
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
        } else {
            let started = Instant::now();
            let deadline = started + Duration::from_secs(15 * 60);
            let mut primary_exited = false;
            let mut next_click = started + Duration::from_millis(350);
            let mut cooldowns: HashMap<isize, Instant> = HashMap::new();

            while Instant::now() < deadline {
                if !primary_exited {
                    let wait = WaitForSingleObject(proc_guard.0, 200);
                    if wait == WAIT_OBJECT_0 {
                        primary_exited = true;
                        let _ = GetExitCodeProcess(proc_guard.0, &mut exit_code);
                    }
                } else {
                    if !assigned {
                        break;
                    }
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
                    thread::sleep(Duration::from_millis(200));
                }

                if Instant::now() >= next_click {
                    let pids = auto_click::collect_job_pids(job.0, assigned, pi.dw_process_id);
                    auto_click::click_job_uninstaller_dialogs(&pids, &mut cooldowns);
                    next_click = Instant::now() + Duration::from_millis(550);
                }
            }
        }

        Ok(exit_code)
    }
}

#[cfg(not(target_os = "windows"))]
#[allow(dead_code)]
pub fn run_command_in_job_object(cmd_line: &str, work_dir: Option<&Path>) -> Result<u32, String> {
    run_command_in_job_object_opts(cmd_line, work_dir, false)
}

#[cfg(not(target_os = "windows"))]
pub fn run_command_in_job_object_opts(
    _cmd_line: &str,
    _work_dir: Option<&Path>,
    _auto_click_dialogs: bool,
) -> Result<u32, String> {
    Err("Доступно только в Windows".to_string())
}

/// Runs an uninstaller command inside a Job Object, retrying up to 8 times on MSI busy (code 1618)
/// and giving Windows a brief settling pause before scanning leftover traces or launching the next app.
#[allow(dead_code)]
pub fn run_uninstall_command_reliable(cmd_line: &str, work_dir: Option<&Path>) -> Result<u32, String> {
    run_uninstall_command_reliable_opts(cmd_line, work_dir, false)
}

/// Runs an uninstaller command inside a Job Object with optional Job-scoped dialog auto-clicking.
pub fn run_uninstall_command_reliable_opts(
    cmd_line: &str,
    work_dir: Option<&Path>,
    auto_click_dialogs: bool,
) -> Result<u32, String> {
    const ERROR_INSTALL_ALREADY_RUNNING: u32 = 1618;
    const MAX_ATTEMPTS: usize = 8;

    let mut attempt = 0usize;
    loop {
        attempt += 1;
        let code = run_command_in_job_object_opts(cmd_line, work_dir, auto_click_dialogs)?;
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
        backup_error: None,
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
        if entries.is_empty() {
            report.backup_error = Some(
                "Не удалось прочитать выбранные записи реестра для бэкапа — удаление отменено."
                    .to_string(),
            );
            report.skipped += reg_targets.len();
        } else {
            match save_last_backup_for_operation(
                entries,
                "uninstall_traces",
                "Удаление следов программы",
            ) {
                Ok(_) => {
                    report.backup_saved = true;
                    let (deleted, freed, skipped) = execute_targets(&reg_targets);
                    report.reg_deleted = deleted;
                    report.freed_bytes = report.freed_bytes.saturating_add(freed);
                    report.skipped += skipped;
                }
                Err(err) => {
                    // Abort registry deletion if backup persistence failed.
                    report.backup_error = Some(err);
                    report.skipped += reg_targets.len();
                }
            }
        }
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
            extra_leftover_paths: Vec::new(),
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

    #[cfg(target_os = "windows")]
    #[test]
    fn runs_trivial_process_with_auto_click_enabled() {
        let code = run_command_in_job_object_opts("cmd.exe /C exit 0", None, true)
            .expect("Job Object execution with auto-click should succeed");
        assert_eq!(code, 0);
    }

    #[test]
    fn classifies_auto_click_buttons_and_blocks_reboot_dialogs() {
        assert_eq!(normalize_button_caption("&Next >"), "next");
        assert_eq!(normalize_button_caption("  &Да!  "), "да");
        assert_eq!(normalize_button_caption("&Uninstall..."), "uninstall");

        // Normal uninstall dialog buttons
        for ok in [
            "&Да",
            "Да, удалить",
            "Да для всех",
            "&Удалить",
            "Удалить программу",
            "Удалить всё",
            "Далее >",
            "ОК",
            "Готово",
            "Завершить",
            "Закрыть",
            "&Yes",
            "Yes to All",
            "Uninstall",
            "Uninstall Now",
            "Remove",
            "Next >",
            "OK",
            "Finish",
            "Done",
            "Close",
            "Continue",
            "Accept",
            "Proceed",
        ] {
            assert!(classify_dialog_button(ok, false), "expected allow for {ok:?}");
        }

        // Rejected buttons in normal dialogs
        for bad in [
            "Нет",
            "No",
            "Отмена",
            "Cancel",
            "< Назад",
            "Back",
            "Исправить",
            "Repair",
            "Изменить",
            "Modify",
            "Перезагрузить сейчас",
            "Restart now",
            "Справка",
            "Help",
            "Подробнее",
            "Details",
            "Не удалять",
            "Don't uninstall",
            "",
        ] {
            assert!(!classify_dialog_button(bad, false), "expected reject for {bad:?}");
        }

        // Reboot dialog detection
        assert!(is_reboot_dialog_text("Требуется перезагрузка компьютера для завершения удаления."));
        assert!(is_reboot_dialog_text("You must restart your computer to finish removing Demo."));
        assert!(is_reboot_dialog_text("Would you like to reboot now?"));
        assert!(!is_reboot_dialog_text("Вы действительно хотите удалить программу Demo?"));

        // Reboot dialog safety: ONLY defer/decline buttons are allowed
        for defer in [
            "&Нет",
            "No",
            "Позже",
            "Later",
            "Перезагрузить позже",
            "Restart later",
            "Нет, я перезагружу компьютер позже",
            "No, I will restart the computer later",
            "Отмена",
            "Cancel",
            "Закрыть",
        ] {
            assert!(classify_dialog_button(defer, true), "expected defer allow for {defer:?}");
        }
        for dangerous in ["Да", "Yes", "ОК", "OK", "Готово", "Finish", "Перезагрузить", "Restart"] {
            assert!(!classify_dialog_button(dangerous, true), "expected reboot block for {dangerous:?}");
        }
    }
}
