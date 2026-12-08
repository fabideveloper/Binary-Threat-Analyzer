//! Real-time ETW capture of system-wide process, file and registry activity for BTA's service.
//!
//! Every wanted event sits behind its own narrow keyword in the kernel providers' manifests, so the
//! session never receives the high-volume open, read, write and close events. Starting the session
//! needs administrator rights or the SYSTEM account.

mod decode;
mod paths;

use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::SystemTime;

use ferrisetw::native::{EvntraceNativeError, TraceHandle};
use ferrisetw::parser::Parser;
use ferrisetw::provider::{Provider, kernel_providers};
use ferrisetw::trace::{KernelTrace, TraceError, TraceTrait, UserTrace, stop_trace_by_name};
use ferrisetw::{EventRecord, GUID, SchemaLocator};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_NO_SYSTEM_RESOURCES, ERROR_WMI_INSTANCE_NOT_FOUND,
};

use paths::DevicePaths;

const KERNEL_PROCESS: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
const KERNEL_FILE: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
const KERNEL_REGISTRY: GUID = GUID::from_u128(0x70eb4f03_c1de_4f73_a051_33d13d5413bd);

const WINEVENT_KEYWORD_PROCESS: u64 = 0x10;
const KERNEL_FILE_KEYWORD_DELETE_PATH: u64 = 0x400;
const KERNEL_FILE_KEYWORD_RENAME_SETLINK_PATH: u64 = 0x800;
const KERNEL_FILE_KEYWORD_CREATE_NEW_FILE: u64 = 0x1000;
const REGISTRY_KEYWORD_SET_VALUE_KEY: u64 = 0x100;
const REGISTRY_KEYWORD_DELETE_VALUE_KEY: u64 = 0x200;
const TRACE_LEVEL_INFORMATION: u8 = 4;

/// ferrisetw silently truncates longer names, which would break stopping a leftover session by name.
const MAX_SESSION_NAME_CHARS: usize = 200;

type Sink = Arc<dyn Fn(EtwEvent) + Send + Sync>;

/// One piece of system activity. On file and registry events `pid` is the issuing process, taken
/// from the ETW event header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtwEvent {
    ProcessStart {
        pid: u32,
        parent_pid: u32,
        /// The process that created this one (event header). It differs from `parent_pid` when a
        /// parent was assigned at creation, as UAC elevation and parent-PID spoofing do.
        creator_pid: u32,
        session_id: u32,
        image_path: String,
        create_time: SystemTime,
    },
    ProcessStop {
        pid: u32,
        /// The stop event's ANSI image name; the full path is on `ProcessStart`.
        image_name: String,
        exit_code: u32,
        /// With `pid`, identifies the `ProcessStart` this stop belongs to.
        create_time: SystemTime,
        exit_time: SystemTime,
    },
    /// A create that made a new file or directory. Opening or overwriting an existing file is not
    /// reported.
    FileCreated { pid: u32, path: String },
    /// A delete was requested by setting the file's delete disposition (`DeletePath`, event 26).
    FileDeleted { pid: u32, path: String },
    /// A file or folder was renamed. `RenamePath` (event 27) carries a single `FilePath`: the
    /// new name (seen on Windows 11 26300). The old name comes from the NTFS change journal.
    FileRenamed { pid: u32, path: String },
    /// A registry value was set successfully. `value` is empty for the key's default value.
    /// Windows often leaves `key` empty: it names the key only relative to a handle.
    RegistrySet { pid: u32, key: String, value: String },
    /// A registry value was deleted. As with sets, `key` is often empty.
    RegistryDeleted { pid: u32, key: String, value: String },
    /// The kernel's own record of a program: how it was started and as whom. `running` marks
    /// programs that were already running when the session began.
    ProcessDetails {
        pid: u32,
        parent_pid: u32,
        session_id: u32,
        sid: String,
        /// The kernel's short image name, at most 14 characters.
        image_name: String,
        command_line: String,
        running: bool,
    },
}

#[derive(Debug)]
enum Trace {
    User(UserTrace),
    Kernel(KernelTrace),
}

impl Trace {
    fn stop(self) -> Result<(), TraceError> {
        match self {
            Self::User(t) => t.stop(),
            Self::Kernel(t) => t.stop(),
        }
    }
}

/// A running capture. Dropping it or calling [`Session::stop`] ends the trace.
#[derive(Debug)]
#[must_use = "dropping the Session stops the trace"]
pub struct Session {
    name: String,
    trace: Option<Trace>,
    worker: Option<JoinHandle<()>>,
}

impl Session {
    /// False once the trace has ended without [`Session::stop`], for example because another tool
    /// stopped the session.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.worker.as_ref().is_some_and(|worker| !worker.is_finished())
    }

    /// Ends the trace and waits for the worker thread to finish.
    ///
    /// # Errors
    ///
    /// Returns a description when Windows refuses to stop the session. A session that is already
    /// gone counts as stopped.
    pub fn stop(mut self) -> Result<(), String> {
        self.shutdown()
    }

    fn shutdown(&mut self) -> Result<(), String> {
        let Some(trace) = self.trace.take() else {
            return Ok(());
        };
        // ferrisetw skips stopping the session when CloseTrace fails, so retry the stop by name.
        let stopped = match trace.stop().or_else(|_| stop_trace_by_name(&self.name)) {
            Err(error) if os_error_code(&error) != Some(ERROR_WMI_INSTANCE_NOT_FOUND) => {
                Err(describe(&error, "stopping the ETW session"))
            }
            _ => Ok(()),
        };
        if let Some(worker) = self.worker.take() {
            // Stopping from inside `on_event` runs on the worker itself, which must not wait for itself.
            if worker.thread().id() != thread::current().id() {
                let _ = worker.join();
            }
        }
        stopped
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

/// Starts a real-time session named `session_name` and calls `on_event` for every captured event.
///
/// `on_event` runs on the session's worker thread, one event at a time. Keep it quick (hand events
/// to a channel): ETW discards events once the session's buffers are full. A session with the same
/// name left over from a crash is stopped, and the start is retried once.
///
/// # Errors
///
/// Returns a readable description when the name is invalid or Windows refuses the session, most
/// often "access denied" when the caller is neither an administrator nor SYSTEM.
pub fn start(
    session_name: &str,
    on_event: impl Fn(EtwEvent) + Send + Sync + 'static,
) -> Result<Session, String> {
    let sink: Sink = Arc::new(on_event);
    let control_set = paths::current_control_set();
    launch(session_name, || open_session(session_name, &sink, control_set), Trace::User)
}

/// Starts a kernel session that reports [`EtwEvent::ProcessDetails`]: a rundown of the
/// programs already running, then every new one with its command line and account. It needs
/// the same rights as [`start`] and its own session name.
///
/// # Errors
///
/// As for [`start`].
pub fn start_processes(
    session_name: &str,
    on_event: impl Fn(EtwEvent) + Send + Sync + 'static,
) -> Result<Session, String> {
    let sink: Sink = Arc::new(on_event);
    launch(
        session_name,
        || {
            let sink = Arc::clone(&sink);
            let provider = Provider::kernel(&kernel_providers::PROCESS_PROVIDER)
                .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
                    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
                        let Ok(schema) = locator.event_schema(record) else {
                            return;
                        };
                        if let Some(event) = decode::kernel_process_event(record.opcode(), &Parser::create(record, &schema)) {
                            sink(event);
                        }
                    }));
                })
                .build();
            KernelTrace::new().named(session_name.to_owned()).enable(provider).start()
        },
        Trace::Kernel,
    )
}

fn launch<T: TraceTrait + 'static>(
    session_name: &str,
    open: impl Fn() -> Result<(T, TraceHandle), TraceError>,
    wrap: fn(T) -> Trace,
) -> Result<Session, String> {
    validate_session_name(session_name)?;
    let attempt = match open() {
        Err(TraceError::EtwNativeError(EvntraceNativeError::AlreadyExist)) => {
            match stop_trace_by_name(session_name) {
                Err(error) if os_error_code(&error) != Some(ERROR_WMI_INSTANCE_NOT_FOUND) => {
                    return Err(describe(&error, "stopping the leftover ETW session"));
                }
                _ => open(),
            }
        }
        attempt => attempt,
    };
    let (trace, handle) = attempt.map_err(|error| {
        abandon_partial_session(session_name, &error);
        describe(&error, "starting the ETW session")
    })?;

    let worker = thread::Builder::new()
        .name("bta-etw".to_owned())
        .spawn(move || {
            let _ = T::process_from_handle(handle);
        })
        .map_err(|error| format!("starting the ETW worker thread: {error}"))?;
    Ok(Session {
        name: session_name.to_owned(),
        trace: Some(wrap(trace)),
        worker: Some(worker),
    })
}

fn validate_session_name(name: &str) -> Result<(), String> {
    let length = name.encode_utf16().count();
    if length == 0 || length > MAX_SESSION_NAME_CHARS || name.contains('\0') {
        return Err(format!(
            "invalid ETW session name {name:?}: it needs 1 to {MAX_SESSION_NAME_CHARS} characters and no NUL"
        ));
    }
    Ok(())
}

fn open_session(
    name: &str,
    sink: &Sink,
    control_set: Option<u32>,
) -> Result<(UserTrace, TraceHandle), TraceError> {
    let mut process_paths = DevicePaths::new();
    let mut file_paths = DevicePaths::new();
    let process = kernel_provider(
        KERNEL_PROCESS,
        WINEVENT_KEYWORD_PROCESS,
        decode::PROCESS_EVENTS,
        Arc::clone(sink),
        move |record, payload| {
            decode::process_event(record.event_id(), record.process_id(), payload, |path| {
                process_paths.win32_path(path)
            })
        },
    );
    let file = kernel_provider(
        KERNEL_FILE,
        KERNEL_FILE_KEYWORD_CREATE_NEW_FILE
            | KERNEL_FILE_KEYWORD_DELETE_PATH
            | KERNEL_FILE_KEYWORD_RENAME_SETLINK_PATH,
        decode::FILE_EVENTS,
        Arc::clone(sink),
        move |record, payload| {
            decode::file_event(record.event_id(), record.process_id(), payload, |path| {
                file_paths.win32_path(path)
            })
        },
    );
    let registry = kernel_provider(
        KERNEL_REGISTRY,
        REGISTRY_KEYWORD_SET_VALUE_KEY | REGISTRY_KEYWORD_DELETE_VALUE_KEY,
        decode::REGISTRY_EVENTS,
        Arc::clone(sink),
        move |record, payload| {
            decode::registry_event(record.event_id(), record.process_id(), payload, control_set)
        },
    );
    // ferrisetw's default properties log to a single buffer instead of one per CPU, which keeps
    // events in order: a process start arrives before that process's file events.
    UserTrace::new()
        .named(name.to_owned())
        .enable(process)
        .enable(file)
        .enable(registry)
        .start()
}

fn kernel_provider(
    guid: GUID,
    keywords: u64,
    event_ids: &'static [u16],
    sink: Sink,
    mut decode: impl FnMut(&EventRecord, &Parser<'_, '_>) -> Option<EtwEvent> + Send + Sync + 'static,
) -> Provider {
    Provider::by_guid(guid)
        .any(keywords)
        .level(TRACE_LEVEL_INFORMATION)
        .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
            if !event_ids.contains(&record.event_id()) {
                return;
            }
            // ferrisetw ends the whole process when a callback panics; lose this event instead.
            let _ = panic::catch_unwind(AssertUnwindSafe(|| {
                let Ok(schema) = locator.event_schema(record) else {
                    return;
                };
                let payload = Parser::create(record, &schema);
                if let Some(event) = decode(record, &payload) {
                    sink(event);
                }
            }));
        })
        .build()
}

/// ferrisetw leaves the session running when enabling a provider or opening the trace fails after
/// `StartTraceW` succeeded. An `AlreadyExist` failure means the session is not ours to stop.
fn abandon_partial_session(session_name: &str, error: &TraceError) {
    if !matches!(
        error,
        TraceError::EtwNativeError(EvntraceNativeError::AlreadyExist)
    ) {
        let _ = stop_trace_by_name(session_name);
    }
}

fn os_error_code(error: &TraceError) -> Option<u32> {
    match error {
        TraceError::EtwNativeError(EvntraceNativeError::IoError(io)) => {
            io.raw_os_error().map(win32_code)
        }
        _ => None,
    }
}

/// ferrisetw reports some failures as HRESULTs (0x8007xxxx) and others as plain Win32 codes.
fn win32_code(raw: i32) -> u32 {
    let code = raw.cast_unsigned();
    if code & 0xFFFF_0000 == 0x8007_0000 {
        code & 0xFFFF
    } else {
        code
    }
}

fn describe(error: &TraceError, action: &str) -> String {
    match (error, os_error_code(error)) {
        (_, Some(ERROR_ACCESS_DENIED)) => format!(
            "{action}: access denied. Capturing system-wide activity needs administrator rights or the SYSTEM account"
        ),
        (_, Some(ERROR_NO_SYSTEM_RESOURCES)) => {
            format!("{action}: Windows has no free ETW session left")
        }
        (_, Some(code)) => format!(
            "{action}: {}",
            std::io::Error::from_raw_os_error(code.cast_signed())
        ),
        (TraceError::InvalidTraceName, None) => format!("{action}: the session name is not valid"),
        (TraceError::EtwNativeError(EvntraceNativeError::AlreadyExist), None) => {
            format!("{action}: a session with this name already exists")
        }
        (TraceError::EtwNativeError(EvntraceNativeError::InvalidHandle), None) => {
            format!("{action}: Windows returned an invalid trace handle")
        }
        (TraceError::EtwNativeError(EvntraceNativeError::IoError(io)), None) => {
            format!("{action}: {io}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn io_failure(raw: i32) -> TraceError {
        TraceError::EtwNativeError(EvntraceNativeError::IoError(
            std::io::Error::from_raw_os_error(raw),
        ))
    }

    #[test]
    fn unwraps_win32_hresults() {
        assert_eq!(win32_code(0x8007_0005_u32.cast_signed()), ERROR_ACCESS_DENIED);
        assert_eq!(win32_code(5), ERROR_ACCESS_DENIED);
        assert_eq!(win32_code(0x8007_1069_u32.cast_signed()), ERROR_WMI_INSTANCE_NOT_FOUND);
        assert_eq!(win32_code(0x8004_1001_u32.cast_signed()), 0x8004_1001);
    }

    #[test]
    fn explains_access_denied_in_both_forms() {
        for raw in [5, 0x8007_0005_u32.cast_signed()] {
            let message = describe(&io_failure(raw), "starting the ETW session");
            assert!(message.starts_with("starting the ETW session: access denied."), "{message}");
            assert!(message.contains("administrator"), "{message}");
        }
    }

    #[test]
    fn describes_other_failures() {
        let message = describe(&io_failure(87), "starting the ETW session");
        assert!(message.contains("os error 87"), "{message}");
        let exists = TraceError::EtwNativeError(EvntraceNativeError::AlreadyExist);
        assert!(describe(&exists, "x").contains("already exists"));
        assert_eq!(os_error_code(&exists), None);
    }

    #[test]
    fn validates_session_names() {
        assert!(validate_session_name("BTA-ETW").is_ok());
        assert!(validate_session_name("").is_err());
        assert!(validate_session_name("a\0b").is_err());
        assert!(validate_session_name(&"x".repeat(MAX_SESSION_NAME_CHARS)).is_ok());
        assert!(validate_session_name(&"x".repeat(MAX_SESSION_NAME_CHARS + 1)).is_err());
    }
}
