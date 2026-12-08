use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc;
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo,
    ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
    ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE,
};

use crate::host::{Host, Mode, Options};

const SERVICE_NAME: &str = "BTAService";
const DISPLAY_NAME: &str = "Binary Threat Analyzer Service";
const DESCRIPTION: &str = "Runs BTA's background protection and serves the BTA app over a local named pipe.";
const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;
/// Ransomware ends security software right before it encrypts, so the first restarts come
/// almost at once.
const RESTART_DELAYS: [Duration; 3] = [Duration::from_secs(1), Duration::from_secs(1), Duration::from_secs(5)];
const FAILURE_RESET: Duration = Duration::from_secs(24 * 60 * 60);
const PENDING_WAIT_HINT: Duration = Duration::from_secs(10);
const STOP_TIMEOUT: Duration = Duration::from_secs(30);

define_windows_service!(ffi_service_main, service_main);

/// Hands the process to the Service Control Manager and returns once the service has stopped.
pub fn dispatch() -> ExitCode {
    match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
        Ok(()) => ExitCode::SUCCESS,
        Err(windows_service::Error::Winapi(error))
            if error.raw_os_error() == Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT as i32) =>
        {
            eprintln!("bta-service is started by Windows as a service. To run it here instead, use `bta-service run`.");
            eprintln!("{}", crate::USAGE);
            ExitCode::from(2)
        }
        Err(error) => {
            eprintln!("bta-service: {}", describe(&error));
            ExitCode::FAILURE
        }
    }
}

fn service_main(_arguments: Vec<OsString>) {
    // There is no console here: failures reach the SCM, and its event log entry, as the exit code.
    let _ = run_service();
}

fn run_service() -> windows_service::Result<()> {
    let (stop, stop_requested) = mpsc::channel();
    let status_slot: Arc<OnceLock<ServiceStatusHandle>> = Arc::default();
    let handler_slot = Arc::clone(&status_slot);
    let status = service_control_handler::register(SERVICE_NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            // windows-service frees this closure once it has handled Stop or Shutdown. Reporting
            // StopPending right away makes the SCM refuse further controls instead of calling it.
            if let Some(status) = handler_slot.get() {
                let _ = status.set_service_status(pending(ServiceState::StopPending, 1));
            }
            let _ = stop.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let _ = status_slot.set(status);
    status.set_service_status(pending(ServiceState::StartPending, 1))?;
    let data = std::path::PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into())).join("BTA");
    let host = match Host::start(Mode::Service, Options { data, log: None }) {
        Ok(host) => host,
        Err(_) => return status.set_service_status(stopped(ServiceExitCode::ServiceSpecific(1))),
    };
    status.set_service_status(ServiceStatus {
        service_type: SERVICE_TYPE,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::NO_ERROR,
        checkpoint: 0,
        wait_hint: Duration::ZERO,
        process_id: None,
    })?;
    let _ = stop_requested.recv();
    let _ = status.set_service_status(pending(ServiceState::StopPending, 2));
    host.stop();
    status.set_service_status(stopped(ServiceExitCode::NO_ERROR))
}

fn pending(state: ServiceState, checkpoint: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: SERVICE_TYPE,
        current_state: state,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::NO_ERROR,
        checkpoint,
        wait_hint: PENDING_WAIT_HINT,
        process_id: None,
    }
}

fn stopped(exit_code: ServiceExitCode) -> ServiceStatus {
    ServiceStatus {
        service_type: SERVICE_TYPE,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code,
        checkpoint: 0,
        wait_hint: Duration::ZERO,
        process_id: None,
    }
}

pub fn install() -> ExitCode {
    report(try_install())
}

pub fn uninstall() -> ExitCode {
    report(try_uninstall())
}

fn report(result: Result<String, String>) -> ExitCode {
    match result {
        Ok(done) => {
            println!("{done}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("bta-service: {error}");
            ExitCode::FAILURE
        }
    }
}

fn try_install() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|error| format!("cannot locate bta-service.exe: {error}"))?;
    if !in_admin_only_folder(&exe) {
        eprintln!(
            "warning: {} is not under Program Files. The service runs as LocalSystem, so whoever can \
             replace this file gains full control of the PC. Install from a folder only administrators can change.",
            exe.display()
        );
    }
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|error| scm_error("cannot open the service manager", &error))?;
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: SERVICE_TYPE,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: Vec::new(),
        dependencies: Vec::new(),
        account_name: None,
        account_password: None,
    };
    let service = manager
        .create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::DELETE)
        .map_err(|error| scm_error("cannot register the service", &error))?;
    if let Err(error) = configure(&service) {
        let _ = service.delete();
        return Err(error);
    }
    service
        .start(&[] as &[&OsStr])
        .map_err(|error| scm_error("registered the service but cannot start it", &error))?;
    Ok(format!("Installed and started {SERVICE_NAME} ({DISPLAY_NAME})."))
}

fn configure(service: &Service) -> Result<(), String> {
    service.set_description(DESCRIPTION).map_err(|error| scm_error("cannot set the description", &error))?;
    let actions = RESTART_DELAYS.iter().map(|delay| ServiceAction { action_type: ServiceActionType::Restart, delay: *delay }).collect();
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(FAILURE_RESET),
            reboot_msg: None,
            command: None,
            actions: Some(actions),
        })
        .map_err(|error| scm_error("cannot set the recovery actions", &error))?;
    // Also restart when the service stops itself with an error exit code, not only on a crash.
    service
        .set_failure_actions_on_non_crash_failures(true)
        .map_err(|error| scm_error("cannot set the recovery actions", &error))
}

fn try_uninstall() -> Result<String, String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|error| scm_error("cannot open the service manager", &error))?;
    let service = manager
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE)
        .map_err(|error| scm_error("cannot open the service", &error))?;
    let stop_result = stop_and_wait(&service);
    service.delete().map_err(|error| scm_error("cannot remove the service", &error))?;
    match stop_result {
        Ok(()) => Ok(format!("Stopped and removed {SERVICE_NAME}.")),
        Err(error) => Ok(format!("Marked {SERVICE_NAME} for removal; it disappears once it stops or after a restart ({error}).")),
    }
}

fn stop_and_wait(service: &Service) -> Result<(), String> {
    let query = |service: &Service| {
        service.query_status().map(|status| status.current_state).map_err(|error| scm_error("cannot query the service", &error))
    };
    if query(service)? == ServiceState::Stopped {
        return Ok(());
    }
    match service.stop() {
        Ok(_) => {}
        Err(windows_service::Error::Winapi(error)) if error.raw_os_error() == Some(ERROR_SERVICE_NOT_ACTIVE as i32) => {
            return Ok(());
        }
        Err(error) => return Err(scm_error("cannot stop the service", &error)),
    }
    let deadline = Instant::now() + STOP_TIMEOUT;
    while Instant::now() < deadline {
        if query(service)? == ServiceState::Stopped {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err(format!("it did not stop within {} seconds", STOP_TIMEOUT.as_secs()))
}

fn scm_error(action: &str, error: &windows_service::Error) -> String {
    let hint = match error {
        windows_service::Error::Winapi(error) => match error.raw_os_error().map(|code| code as u32) {
            Some(ERROR_ACCESS_DENIED) => " Run it from an administrator prompt.".to_owned(),
            Some(ERROR_SERVICE_EXISTS) => format!(" {SERVICE_NAME} is already installed; run `bta-service uninstall` first."),
            Some(ERROR_SERVICE_DOES_NOT_EXIST) => format!(" {SERVICE_NAME} is not installed."),
            Some(ERROR_SERVICE_MARKED_FOR_DELETE) => {
                " It is still being removed: close Services and Task Manager, or restart Windows.".to_owned()
            }
            _ => String::new(),
        },
        _ => String::new(),
    };
    format!("{action}: {}.{hint}", describe(error))
}

/// windows-service only says "IO error in winapi call"; the OS error underneath is the useful part.
fn describe(error: &windows_service::Error) -> String {
    match error {
        windows_service::Error::Winapi(error) => error.to_string(),
        other => other.to_string(),
    }
}

fn in_admin_only_folder(exe: &Path) -> bool {
    let exe = exe.to_string_lossy().to_lowercase();
    ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"].into_iter().filter_map(std::env::var_os).any(|folder| {
        let folder = folder.to_string_lossy().to_lowercase();
        let folder = folder.trim_end_matches('\\');
        !folder.is_empty() && exe.strip_prefix(folder).is_some_and(|rest| rest.starts_with('\\'))
    })
}
