//! Messages between BTA's SYSTEM service and the desktop app: one JSON object per line
//! over a local named pipe.
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub parent: String,
    pub cmd: String,
    pub user: String,
    pub desc: String,
    pub company: String,
    pub signer: String,
    pub runtime: Option<u64>,
    /// "System", "Administrator", "Standard" or "Low"; empty when unknown.
    pub rights: String,
}

/// The program that made a file, folder or registry change.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Actor {
    pub pid: u32,
    pub name: String,
    pub path: String,
}

/// A behaviour rule that matched.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct RuleHit {
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: String,
    pub mitre: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct LiveEvent {
    pub id: u64,
    pub time: u64,
    pub kind: String,
    pub action: String,
    pub name: String,
    pub path: String,
    pub folder: String,
    pub from: String,
    pub verdict: String,
    pub detail: String,
    pub size: Option<u64>,
    pub process: Option<ProcessInfo>,
    pub actor: Option<Actor>,
    pub rule: Option<RuleHit>,
    pub source: String,
}

impl LiveEvent {
    /// A scanner detection or a behaviour rule that calls for the user's attention.
    pub fn is_alert(&self) -> bool {
        self.verdict == "detected" || self.rule.is_some()
    }

    /// The alert for BTA's own protection ending without being asked to, raised by the app
    /// when the service disappears and by the service when it finds its last run cut short.
    pub fn stopped_by_force(detail: &str) -> Self {
        let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
        LiveEvent {
            time,
            kind: "alert".into(),
            action: "matched".into(),
            name: "BTA service".into(),
            detail: detail.into(),
            verdict: "noted".into(),
            source: "service".into(),
            rule: Some(RuleHit {
                id: "BTA-B24".into(),
                title: "BTA's protection was stopped".into(),
                description: "BTA's background protection ended without being asked to. Malware stops security software before it attacks. If you didn't end it yourself, start it again and run a full scan.".into(),
                severity: "suspicious".into(),
                mitre: "T1562.001".into(),
            }),
            ..Default::default()
        }
    }
}

/// What the ransomware shield is doing, in counts only: where the bait files are never
/// leaves the service.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct ShieldStatus {
    pub enabled: bool,
    /// Bait files go into the user's own folders only while developer mode is off.
    pub real: bool,
    /// Bait files watched in the user's folders.
    pub decoys: u32,
    pub folders: u32,
    /// Bait files watched in BTA's own test folder.
    pub test: u32,
    /// Bait files still to be planted, a few at a time.
    pub waiting: u32,
    /// Attacks on bait files since the service started.
    pub hits: u32,
    /// Unix milliseconds of the last attack; 0 if none.
    pub last_hit: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum ServerMessage {
    Hello { version: String, elevated: bool, since: u64, data_dir: String },
    Event { event: LiveEvent },
    /// What happened shortly before this client connected, oldest first. Shown, but not
    /// alerted on again.
    Recent { events: Vec<LiveEvent> },
    Status { checked: u64, found: u64, events: u64, dropped: u64 },
    Shield { shield: ShieldStatus },
    /// The protection settings the service enforces. The app shows these, whatever its own
    /// settings file says.
    Protection { developer_mode: bool, shield: bool },
    /// Sent before the service stops on purpose. A service that disconnects without it was
    /// ended by force or crashed.
    Stopping,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum ClientMessage {
    Hello { app: String },
    Status,
    /// The app changed settings.json or the protection settings; the service reads them again
    /// now instead of at its next check.
    Settings,
}
