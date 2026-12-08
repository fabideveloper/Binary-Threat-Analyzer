use std::ffi::OsStr;
use std::io;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::null;
use std::time::Duration;

use windows_sys::Win32::Foundation::{ERROR_CANCELLED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

use crate::win::{raw, to_wide};

/// Starts `exe` as administrator through the UAC prompt and returns once it has started.
///
/// `args` is passed verbatim as the command line after the program name, so quote arguments
/// that contain spaces. `exe` must be an absolute path to an existing file, so that no search
/// path can substitute another program. Cancelling the prompt yields a readable error.
pub fn launch_elevated(exe: &Path, args: &str) -> Result<(), String> {
    shell_execute_as_admin(exe, args, SW_SHOWNORMAL, false).map(drop)
}

/// Like [`launch_elevated`], but hides the program's window, waits up to `timeout` for it to
/// exit and returns its exit code. Meant for console tools such as `bta-service install`.
pub fn run_elevated(exe: &Path, args: &str, timeout: Duration) -> Result<u32, String> {
    let process = shell_execute_as_admin(exe, args, SW_HIDE, true)?
        .ok_or_else(|| format!("{} started without a process handle", exe.display()))?;
    let millis = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX).min(INFINITE - 1);
    // SAFETY: `process` is a live process handle owned by us.
    match unsafe { WaitForSingleObject(raw(&process), millis) } {
        WAIT_OBJECT_0 => {}
        WAIT_TIMEOUT => {
            return Err(format!("{} is still running after {} seconds", exe.display(), timeout.as_secs()));
        }
        _ => return Err(format!("Waiting for {} failed: {}", exe.display(), io::Error::last_os_error())),
    }
    let mut code = 0;
    // SAFETY: as above; `code` receives the exit status.
    if unsafe { GetExitCodeProcess(raw(&process), &mut code) } == 0 {
        return Err(format!("Could not read the exit code of {}: {}", exe.display(), io::Error::last_os_error()));
    }
    Ok(code)
}

fn shell_execute_as_admin(exe: &Path, args: &str, show: i32, keep_process: bool) -> Result<Option<OwnedHandle>, String> {
    if !exe.is_absolute() {
        return Err(format!("{} is not an absolute path", exe.display()));
    }
    if !exe.is_file() {
        return Err(format!("{} does not exist", exe.display()));
    }
    let wide = |text: &OsStr| to_wide(text).map_err(|error| format!("Invalid argument: {error}"));
    let file = wide(exe.as_os_str())?;
    let parameters = wide(OsStr::new(args))?;
    let verb = wide(OsStr::new("runas"))?;
    let mut mask = SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    if keep_process {
        mask |= SEE_MASK_NOCLOSEPROCESS;
    }
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: mask,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: parameters.as_ptr(),
        nShow: show,
        ..Default::default()
    };
    let _com = ComApartment::enter();
    // SAFETY: every string in `info` is NUL-terminated and outlives the call.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            return Err("The administrator permission prompt was cancelled.".to_owned());
        }
        return Err(format!("Could not start {} as administrator: {error}", exe.display()));
    }
    if info.hProcess.is_null() {
        return Ok(None);
    }
    // SAFETY: with SEE_MASK_NOCLOSEPROCESS the caller owns the returned process handle.
    Ok(Some(unsafe { OwnedHandle::from_raw_handle(info.hProcess) }))
}

/// ShellExecuteEx may hand the request to shell extensions, which need COM on the calling thread.
struct ComApartment {
    initialized: bool,
}

impl ComApartment {
    fn enter() -> Self {
        // SAFETY: plain initialization; a thread already in another apartment just gets an error.
        let result = unsafe { CoInitializeEx(null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32) };
        Self { initialized: result >= 0 }
    }
}

impl Drop for ComApartment {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: balances the successful CoInitializeEx in `enter`.
            unsafe { CoUninitialize() };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_paths_are_refused_before_any_prompt() {
        let error = launch_elevated(Path::new("bta-service.exe"), "install").unwrap_err();
        assert!(error.contains("not an absolute path"), "{error}");
    }

    #[test]
    fn missing_programs_are_refused_before_any_prompt() {
        let missing = Path::new(env!("CARGO_MANIFEST_DIR")).join("does-not-exist").join("bta-service.exe");
        let error = run_elevated(&missing, "install", Duration::from_secs(1)).unwrap_err();
        assert!(error.contains("does not exist"), "{error}");
    }
}
