//! Launching the fetched executable.
//!
//! - macOS / Linux: replaces this process via `exec`, leaving no wrapper process behind.
//! - Windows: spawns a child process inheriting stdin/stdout/stderr, assigns self to a
//!   `KILL_ON_JOB_CLOSE` Job Object so all descendants terminate when we exit, and
//!   watches the parent (`gh.exe`) so we exit if the parent is forcibly terminated.

use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, ExitCode};

#[cfg(unix)]
pub fn run(exe: &Path, args: &[OsString]) -> ExitCode {
    use std::os::unix::process::CommandExt;
    let err = Command::new(exe).args(args).exec();
    eprintln!("gh dlx: failed to execute {}: {err}", exe.display());
    ExitCode::from(127)
}

#[cfg(windows)]
pub fn run(exe: &Path, args: &[OsString]) -> ExitCode {
    if let Err(e) = windows::kill_children_with_me() {
        // Descendants might outlive us, but we can still launch the executable
        eprintln!("gh dlx: warning: failed to configure Job Object: {e}");
    }
    windows::exit_when_parent_dies();

    let mut child = match Command::new(exe).args(args).spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("gh dlx: failed to execute {}: {e}", exe.display());
            return ExitCode::from(127);
        }
    };
    match child.wait() {
        // Exit directly because Windows exit codes are 32-bit while `ExitCode` only holds u8
        Ok(status) => std::process::exit(status.code().unwrap_or(1)),
        Err(e) => {
            eprintln!("gh dlx: failed to wait for child process: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::mem::{size_of, zeroed};

    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetProcessTimes, INFINITE, OpenProcess,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };

    /// The job handle is intentionally leaked so the OS closes it when this process exits (even on termination).
    pub fn kill_children_with_me() -> Result<(), String> {
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return Err(last_error("CreateJobObjectW"));
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) == 0
            {
                let e = last_error("SetInformationJobObject");
                CloseHandle(job);
                return Err(e);
            }
            if AssignProcessToJobObject(job, GetCurrentProcess()) == 0 {
                let e = last_error("AssignProcessToJobObject");
                CloseHandle(job);
                return Err(e);
            }
            // Intentionally keep `job` open until process exit
        }
        Ok(())
    }

    pub fn exit_when_parent_dies() {
        let Some(parent) = open_parent() else {
            return;
        };
        let parent = parent as usize; // Send across thread boundary
        std::thread::spawn(move || unsafe {
            if WaitForSingleObject(parent as HANDLE, INFINITE) == WAIT_OBJECT_0 {
                std::process::exit(1);
            }
        });
    }

    fn open_parent() -> Option<HANDLE> {
        unsafe {
            let ppid = parent_pid()?;
            let h = OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                ppid,
            );
            if h.is_null() {
                return None;
            }
            // Guard against PID reuse after the parent exited: a real parent must have been created before us
            match (creation_time(h), creation_time(GetCurrentProcess())) {
                (Some(p), Some(me)) if p <= me => Some(h),
                _ => {
                    CloseHandle(h);
                    None
                }
            }
        }
    }

    unsafe fn parent_pid() -> Option<u32> {
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap.is_null() || snap as isize == -1 {
                return None;
            }
            let me = GetCurrentProcessId();
            let mut entry: PROCESSENTRY32W = zeroed();
            entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            let mut found = None;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    if entry.th32ProcessID == me {
                        found = Some(entry.th32ParentProcessID);
                        break;
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
            found
        }
    }

    unsafe fn creation_time(h: HANDLE) -> Option<u64> {
        unsafe {
            let (mut c, mut e, mut k, mut u): (FILETIME, FILETIME, FILETIME, FILETIME) =
                (zeroed(), zeroed(), zeroed(), zeroed());
            if GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) == 0 {
                return None;
            }
            Some(((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64)
        }
    }

    fn last_error(what: &str) -> String {
        format!("{what}: {}", std::io::Error::last_os_error())
    }
}
