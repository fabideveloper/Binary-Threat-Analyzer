//! `bta-service`: BTA's background protection. It watches the whole PC through Windows event
//! tracing and serves the BTA app over a local named pipe.

mod bait;
mod console;
mod context;
mod etw;
mod host;
mod monitor;
mod places;
mod procs;
mod protection;
mod registry;
mod regwatch;
mod renames;
mod rules;
mod scm;
mod shield;
mod sources;
mod win;

use std::path::PathBuf;
use std::process::ExitCode;

use host::Options;

pub const USAGE: &str = "\
usage: bta-service run [--data <folder>] [--log <file>]
       bta-service install | uninstall
       bta-service protect [--data <folder>] developer-mode|shield on|off

  run        watch this PC from this console until Ctrl+C or the window closes
               --data  BTA's data folder (default: %LOCALAPPDATA%\\BTA)
               --log   also write every event to this file, for troubleshooting
  install    register and start the BTAService Windows service (administrator)
  uninstall  stop and remove the service (administrator)
  protect    change a protection setting the service enforces (administrator)

Without arguments it expects to be started by Windows as a service.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    match args.first().map(String::as_str) {
        None => scm::dispatch(),
        Some("run") => match options(&args[1..]) {
            Ok(options) => console::run(options),
            Err(e) => {
                eprintln!("bta-service: {e}\n\n{USAGE}");
                ExitCode::from(2)
            }
        },
        Some("install") if args.len() == 1 => scm::install(),
        Some("protect") => protection::protect(&args[1..]),
        Some("uninstall") if args.len() == 1 => scm::uninstall(),
        Some("help" | "-h" | "--help" | "/?") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn options(args: &[String]) -> Result<Options, String> {
    let (mut data, mut log) = (None, None);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--data" => data = Some(PathBuf::from(it.next().ok_or("--data needs a folder")?)),
            "--log" => log = Some(PathBuf::from(it.next().ok_or("--log needs a file")?)),
            other => return Err(format!("unknown option {other}")),
        }
    }
    let data = data.unwrap_or_else(|| PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into())).join("BTA"));
    Ok(Options { data, log })
}
