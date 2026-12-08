use std::io;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Condvar, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, SetConsoleCtrlHandler};
use windows_sys::core::BOOL;

use crate::host::{Host, Mode, Options};

/// Windows ends a console process about five seconds after its window is closed.
const CLOSE_GRACE: Duration = Duration::from_millis(4500);

static STOP_REQUESTS: OnceLock<Sender<()>> = OnceLock::new();
static FINISHED: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());

/// Runs the service in this console until Ctrl+C, Ctrl+Break or the window is closed.
pub fn run(options: Options) -> ExitCode {
    let (stop, stop_requested) = mpsc::channel();
    let _ = STOP_REQUESTS.set(stop);
    // SAFETY: registers a handler with the signature the console expects; it stays valid for the
    // whole process because it is a plain function.
    if unsafe { SetConsoleCtrlHandler(Some(on_console_event), 1) } == 0 {
        eprintln!("bta-service: cannot handle Ctrl+C: {}", io::Error::last_os_error());
        return ExitCode::FAILURE;
    }
    let data = options.data.display().to_string();
    let host = match Host::start(Mode::Console, options) {
        Ok(host) => host,
        Err(error) => {
            eprintln!("bta-service: cannot start: {error}");
            return ExitCode::FAILURE;
        }
    };
    println!("BTA service is watching this PC: every program, file, folder and startup change, with who made it.");
    println!("Data folder: {data}");
    println!("Close this window or press Ctrl+C to stop.");
    let _ = stop_requested.recv();
    println!("Stopping...");
    host.stop();
    println!("Stopped.");
    let (finished, signal) = &FINISHED;
    *finished.lock().unwrap_or_else(PoisonError::into_inner) = true;
    signal.notify_all();
    ExitCode::SUCCESS
}

/// Runs on a thread the console creates for each event.
extern "system" fn on_console_event(event: u32) -> BOOL {
    static STOPPING: AtomicBool = AtomicBool::new(false);
    match event {
        // A second press goes to the default handler, which ends the process at once.
        CTRL_C_EVENT | CTRL_BREAK_EVENT if STOPPING.swap(true, Ordering::SeqCst) => 0,
        CTRL_C_EVENT | CTRL_BREAK_EVENT => {
            request_stop();
            1
        }
        CTRL_CLOSE_EVENT => {
            STOPPING.store(true, Ordering::SeqCst);
            request_stop();
            // The process is ended when this returns, so give the shutdown time to finish.
            let (finished, signal) = &FINISHED;
            let guard = finished.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = signal.wait_timeout_while(guard, CLOSE_GRACE, |finished| !*finished);
            1
        }
        _ => 0,
    }
}

fn request_stop() {
    if let Some(stop) = STOP_REQUESTS.get() {
        let _ = stop.send(());
    }
}
