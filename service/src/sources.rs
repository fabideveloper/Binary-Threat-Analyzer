//! Connects the ETW sessions to the monitor.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::etw::{self, EtwEvent, Session};
use crate::monitor::{Feed, Seen};
use crate::procs::Birth;

const ACTIVITY: &str = "BTA-Activity";
const PROCESSES: &str = "BTA-Processes";

fn unix_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

pub fn translate(e: EtwEvent) -> Seen {
    match e {
        EtwEvent::ProcessStart { pid, parent_pid, creator_pid, image_path, create_time, .. } => Seen::Started(Birth {
            pid,
            ppid: parent_pid,
            creator: creator_pid,
            path: image_path,
            time: unix_ms(create_time),
            ..Default::default()
        }),
        EtwEvent::ProcessDetails { pid, parent_pid, sid, command_line, running, .. } => {
            let birth = Birth { pid, ppid: parent_pid, cmd: command_line, sid, ..Default::default() };
            if running { Seen::Running(birth) } else { Seen::Started(birth) }
        }
        EtwEvent::ProcessStop { pid, .. } => Seen::Exited { pid },
        EtwEvent::FileCreated { pid, path } => Seen::Created { pid, path, folder: None },
        EtwEvent::FileDeleted { pid, path } => Seen::Deleted { pid, path },
        EtwEvent::FileRenamed { pid, path } => Seen::Renamed { pid, from: None, to: path },
        EtwEvent::RegistrySet { pid, key, value } => Seen::RegistrySet { pid, key, value },
        EtwEvent::RegistryDeleted { pid, value, .. } => Seen::RegistryDeleted { pid, value },
    }
}

/// The two ETW sessions: the kernel's process events, which carry command lines and include
/// a rundown of programs already running, and the activity session for files and registry.
pub struct Sources {
    feed: Feed,
    tap: Option<Tap>,
    processes: Option<Session>,
    activity: Option<Session>,
}

/// Sees every raw event before it is translated, for the diagnostic log.
pub type Tap = std::sync::Arc<dyn Fn(&EtwEvent) + Send + Sync>;

impl Sources {
    pub fn new(feed: Feed, tap: Option<Tap>) -> Self {
        Self { feed, tap, processes: None, activity: None }
    }

    fn sink(&self) -> impl Fn(EtwEvent) + Send + Sync + 'static {
        let (feed, tap) = (self.feed.clone(), self.tap.clone());
        move |e| {
            if let Some(tap) = &tap {
                tap(&e);
            }
            feed.push(translate(e));
        }
    }

    /// Starts every session that isn't running, including after another tool stopped one.
    pub fn ensure(&mut self) -> Result<(), String> {
        if !self.processes.as_ref().is_some_and(Session::is_running) {
            self.processes = None;
            self.processes = Some(etw::start_processes(PROCESSES, self.sink())?);
        }
        if !self.activity.as_ref().is_some_and(Session::is_running) {
            self.activity = None;
            self.activity = Some(etw::start(ACTIVITY, self.sink())?);
        }
        Ok(())
    }

    pub fn stop(&mut self) {
        for session in [self.activity.take(), self.processes.take()].into_iter().flatten() {
            let _ = session.stop();
        }
    }
}
