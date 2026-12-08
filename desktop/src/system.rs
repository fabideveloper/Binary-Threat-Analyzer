use serde::Serialize;
use sysinfo::{CpuRefreshKind, System};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Info {
    computer: String,
    os: String,
    build: String,
    uptime: u64,
    cpu: String,
    cores: usize,
    mem_total: u64,
    mem_used: u64,
    user: String,
    elevated: bool,
    version: &'static str,
}

#[tauri::command]
pub async fn system_info() -> Info {
    let mut sys = System::new().ok();
    if let Some(sys) = sys.as_mut() {
        sys.refresh_memory();
        sys.refresh_cpu_list(CpuRefreshKind::nothing());
    }
    let cpu = sys.as_ref().and_then(|s| s.cpus().first().map(|c| c.brand().trim().to_owned())).unwrap_or_default();
    Info {
        computer: System::host_name().unwrap_or_default(),
        os: System::long_os_version().unwrap_or_default(),
        build: System::kernel_version().unwrap_or_default(),
        uptime: System::uptime().unwrap_or_default(),
        cores: sys.as_ref().map_or(0, |s| s.cpus().len()),
        mem_total: sys.as_ref().map_or(0, |s| s.total_memory()),
        mem_used: sys.as_ref().map_or(0, |s| s.used_memory()),
        user: std::env::var("USERNAME").unwrap_or_default(),
        elevated: crate::util::is_elevated(),
        version: env!("CARGO_PKG_VERSION"),
        cpu,
    }
}
