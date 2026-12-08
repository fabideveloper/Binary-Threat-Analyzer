use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ferrisetw::parser::Parser;

use super::EtwEvent;
use super::paths::readable_registry_path;

const PROCESS_START: u16 = 1;
const PROCESS_STOP: u16 = 2;
const FILE_DELETE_PATH: u16 = 26;
const FILE_RENAME_PATH: u16 = 27;
const FILE_CREATE_NEW_FILE: u16 = 30;
const REGISTRY_SET_VALUE_KEY: u16 = 5;
const REGISTRY_DELETE_VALUE_KEY: u16 = 6;
const KERNEL_PROCESS_START: u8 = 1;
const KERNEL_PROCESS_RUNDOWN: u8 = 3;

pub(super) const PROCESS_EVENTS: &[u16] = &[PROCESS_START, PROCESS_STOP];
pub(super) const FILE_EVENTS: &[u16] = &[FILE_CREATE_NEW_FILE, FILE_DELETE_PATH, FILE_RENAME_PATH];
pub(super) const REGISTRY_EVENTS: &[u16] = &[REGISTRY_SET_VALUE_KEY, REGISTRY_DELETE_VALUE_KEY];

const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;
const FILETIME_AT_UNIX_EPOCH: u64 = 116_444_736_000_000_000;

/// Payload fields of one event, looked up by their manifest names.
pub(super) trait Payload {
    fn uint32(&self, name: &str) -> Option<u32>;
    fn uint64(&self, name: &str) -> Option<u64>;
    fn string(&self, name: &str) -> Option<String>;
    fn ansi_string(&self, name: &str) -> Option<String>;
    fn bytes(&self, name: &str) -> Option<Vec<u8>>;
}

impl Payload for Parser<'_, '_> {
    fn uint32(&self, name: &str) -> Option<u32> {
        self.try_parse(name).ok()
    }

    fn uint64(&self, name: &str) -> Option<u64> {
        self.try_parse(name).ok()
    }

    fn string(&self, name: &str) -> Option<String> {
        self.try_parse(name).ok()
    }

    // ferrisetw rejects a `win:AnsiString` that is not valid UTF-8 instead of decoding it lossily.
    fn ansi_string(&self, name: &str) -> Option<String> {
        let bytes: Vec<u8> = self.try_parse(name).ok()?;
        Some(ansi_to_string(&bytes))
    }

    fn bytes(&self, name: &str) -> Option<Vec<u8>> {
        self.try_parse(name).ok()
    }
}

/// `Microsoft-Windows-Kernel-Process`: `ProcessStart` (1, versions 0-4) and `ProcessStop` (2,
/// versions 0-2).
pub(super) fn process_event(
    event_id: u16,
    header_pid: u32,
    payload: &impl Payload,
    win32_path: impl FnOnce(&str) -> String,
) -> Option<EtwEvent> {
    match event_id {
        PROCESS_START => Some(EtwEvent::ProcessStart {
            pid: payload.uint32("ProcessID")?,
            parent_pid: payload.uint32("ParentProcessID")?,
            creator_pid: header_pid,
            session_id: payload.uint32("SessionID")?,
            image_path: win32_path(&payload.string("ImageName")?),
            create_time: system_time_from_filetime(payload.uint64("CreateTime")?)?,
        }),
        PROCESS_STOP => Some(EtwEvent::ProcessStop {
            pid: payload.uint32("ProcessID")?,
            image_name: payload.ansi_string("ImageName")?,
            exit_code: payload.uint32("ExitCode")?,
            create_time: system_time_from_filetime(payload.uint64("CreateTime")?)?,
            exit_time: system_time_from_filetime(payload.uint64("ExitTime")?)?,
        }),
        _ => None,
    }
}

/// The kernel's own process events (`Process_V4_TypeGroup1`): Start (opcode 1) and the
/// rundown of programs already running when the session began (opcode 3). Unlike
/// `Microsoft-Windows-Kernel-Process`, they carry the command line and the account.
pub(super) fn kernel_process_event(opcode: u8, payload: &impl Payload) -> Option<EtwEvent> {
    let running = match opcode {
        KERNEL_PROCESS_START => false,
        KERNEL_PROCESS_RUNDOWN => true,
        _ => return None,
    };
    Some(EtwEvent::ProcessDetails {
        pid: payload.uint32("ProcessId")?,
        parent_pid: payload.uint32("ParentId")?,
        session_id: payload.uint32("SessionId").unwrap_or(0),
        sid: payload.bytes("UserSID").and_then(|b| sid_after_token_user(&b)).unwrap_or_default(),
        image_name: payload.ansi_string("ImageFileName").unwrap_or_default(),
        command_line: payload.string("CommandLine").unwrap_or_default(),
        running,
    })
}

/// The kernel logs the account as a TOKEN_USER structure (a pointer and a flags word, padded
/// to two pointers) followed by the SID itself.
fn sid_after_token_user(bytes: &[u8]) -> Option<String> {
    [16, 8].into_iter().find_map(|skip| bytes.get(skip..).and_then(sid_to_string))
}

/// `S-1-5-21-...` from a binary SID: revision, sub-authority count, a 48-bit big-endian
/// authority and little-endian 32-bit sub-authorities.
fn sid_to_string(sid: &[u8]) -> Option<String> {
    let (&revision, &count) = (sid.first()?, sid.get(1)?);
    let count = usize::from(count);
    if revision != 1 || count > 15 || sid.len() < 8 + 4 * count {
        return None;
    }
    let authority = sid[2..8].iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
    let mut text = format!("S-1-{authority}");
    for chunk in sid[8..8 + 4 * count].chunks_exact(4) {
        text.push_str(&format!("-{}", u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])));
    }
    Some(text)
}

/// `Microsoft-Windows-Kernel-File`: `CreateNewFile` (30), `DeletePath` (26) and `RenamePath` (27).
pub(super) fn file_event(
    event_id: u16,
    header_pid: u32,
    payload: &impl Payload,
    win32_path: impl FnOnce(&str) -> String,
) -> Option<EtwEvent> {
    let (field, event): (&str, fn(u32, String) -> EtwEvent) = match event_id {
        FILE_CREATE_NEW_FILE => ("FileName", |pid, path| EtwEvent::FileCreated { pid, path }),
        FILE_DELETE_PATH => ("FilePath", |pid, path| EtwEvent::FileDeleted { pid, path }),
        FILE_RENAME_PATH => ("FilePath", |pid, path| EtwEvent::FileRenamed { pid, path }),
        _ => return None,
    };
    let nt_path = payload.string(field).filter(|path| !path.is_empty())?;
    Some(event(header_pid, win32_path(&nt_path)))
}

/// `Microsoft-Windows-Kernel-Registry`: `SetValueKey` (5). Failed sets are dropped.
pub(super) fn registry_event(
    event_id: u16,
    header_pid: u32,
    payload: &impl Payload,
    current_control_set: Option<u32>,
) -> Option<EtwEvent> {
    if !matches!(event_id, REGISTRY_SET_VALUE_KEY | REGISTRY_DELETE_VALUE_KEY) || !nt_success(payload.uint32("Status")?) {
        return None;
    }
    let key = readable_registry_path(&payload.string("KeyName")?, current_control_set);
    let value = payload.string("ValueName")?;
    Some(if event_id == REGISTRY_SET_VALUE_KEY {
        EtwEvent::RegistrySet { pid: header_pid, key, value }
    } else {
        EtwEvent::RegistryDeleted { pid: header_pid, key, value }
    })
}

fn nt_success(status: u32) -> bool {
    status & 0x8000_0000 == 0
}

fn ansi_to_string(bytes: &[u8]) -> String {
    let text = bytes.split(|&byte| byte == 0).next().unwrap_or_default();
    String::from_utf8_lossy(text).into_owned()
}

/// Converts FILETIME ticks (100 ns since 1601-01-01 UTC). FILETIME fields are read as plain `u64`
/// because ferrisetw 1.2's own `FileTime` conversion ignores the low 32 bits.
fn system_time_from_filetime(ticks: u64) -> Option<SystemTime> {
    let span = |ticks: u64| {
        let nanos = (ticks % FILETIME_TICKS_PER_SECOND) as u32 * 100;
        Duration::new(ticks / FILETIME_TICKS_PER_SECOND, nanos)
    };
    if ticks >= FILETIME_AT_UNIX_EPOCH {
        UNIX_EPOCH.checked_add(span(ticks - FILETIME_AT_UNIX_EPOCH))
    } else {
        UNIX_EPOCH.checked_sub(span(FILETIME_AT_UNIX_EPOCH - ticks))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    const START_2024: u64 = 133_485_408_000_000_000;

    #[derive(Default)]
    struct Fields {
        numbers: HashMap<&'static str, u64>,
        strings: HashMap<&'static str, &'static str>,
        raw: HashMap<&'static str, Vec<u8>>,
    }

    impl Fields {
        fn number(mut self, name: &'static str, value: u64) -> Self {
            self.numbers.insert(name, value);
            self
        }

        fn text(mut self, name: &'static str, value: &'static str) -> Self {
            self.strings.insert(name, value);
            self
        }

        fn data(mut self, name: &'static str, value: Vec<u8>) -> Self {
            self.raw.insert(name, value);
            self
        }
    }

    impl Payload for Fields {
        fn uint32(&self, name: &str) -> Option<u32> {
            self.numbers.get(name).and_then(|&value| u32::try_from(value).ok())
        }

        fn uint64(&self, name: &str) -> Option<u64> {
            self.numbers.get(name).copied()
        }

        fn string(&self, name: &str) -> Option<String> {
            self.strings.get(name).map(|value| (*value).to_owned())
        }

        fn ansi_string(&self, name: &str) -> Option<String> {
            self.string(name)
        }

        fn bytes(&self, name: &str) -> Option<Vec<u8>> {
            self.raw.get(name).cloned()
        }
    }

    #[test]
    fn decodes_kernel_process_details_with_the_account() {
        let mut user = vec![0u8; 16];
        user.extend([1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 0xE9, 0x03, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xE9, 0x03, 0, 0]);
        let fields = Fields::default()
            .number("ProcessId", 4242)
            .number("ParentId", 1000)
            .number("SessionId", 1)
            .data("UserSID", user)
            .text("ImageFileName", "powershell.exe")
            .text("CommandLine", "powershell -nop -c whoami");
        assert_eq!(
            kernel_process_event(KERNEL_PROCESS_START, &fields),
            Some(EtwEvent::ProcessDetails {
                pid: 4242,
                parent_pid: 1000,
                session_id: 1,
                sid: "S-1-5-21-1001-2-3-1001".to_owned(),
                image_name: "powershell.exe".to_owned(),
                command_line: "powershell -nop -c whoami".to_owned(),
                running: false,
            })
        );
        assert!(matches!(kernel_process_event(KERNEL_PROCESS_RUNDOWN, &fields), Some(EtwEvent::ProcessDetails { running: true, .. })));
        assert_eq!(kernel_process_event(2, &fields), None);
    }

    #[test]
    fn reads_binary_sids() {
        assert_eq!(sid_to_string(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]).as_deref(), Some("S-1-5-18"));
        assert_eq!(sid_to_string(&[1, 2, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]), None);
        assert_eq!(sid_to_string(&[2, 0, 0, 0, 0, 0, 0, 5]), None);
        let mut x86 = vec![0u8; 8];
        x86.extend([1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
        assert_eq!(sid_after_token_user(&x86).as_deref(), Some("S-1-5-18"));
    }

    fn to_c_drive(path: &str) -> String {
        path.replace(r"\Device\HarddiskVolume3", "C:")
    }

    fn at(unix_seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(unix_seconds)
    }

    #[test]
    fn converts_filetimes() {
        assert_eq!(system_time_from_filetime(START_2024), Some(at(1_704_067_200)));
        assert_eq!(system_time_from_filetime(FILETIME_AT_UNIX_EPOCH), Some(UNIX_EPOCH));
        assert_eq!(
            system_time_from_filetime(START_2024 + 1),
            Some(at(1_704_067_200) + Duration::from_nanos(100))
        );
        assert_eq!(
            system_time_from_filetime(0),
            UNIX_EPOCH.checked_sub(Duration::from_secs(11_644_473_600))
        );
    }

    #[test]
    fn decodes_process_start() {
        let fields = Fields::default()
            .number("ProcessID", 4242)
            .number("ParentProcessID", 1000)
            .number("SessionID", 1)
            .number("CreateTime", START_2024)
            .text("ImageName", r"\Device\HarddiskVolume3\Windows\System32\notepad.exe");
        assert_eq!(
            process_event(PROCESS_START, 777, &fields, to_c_drive),
            Some(EtwEvent::ProcessStart {
                pid: 4242,
                parent_pid: 1000,
                creator_pid: 777,
                session_id: 1,
                image_path: r"C:\Windows\System32\notepad.exe".to_owned(),
                create_time: at(1_704_067_200),
            })
        );
    }

    #[test]
    fn decodes_process_stop() {
        let fields = Fields::default()
            .number("ProcessID", 4242)
            .number("ExitCode", 0xC000_0005)
            .number("CreateTime", START_2024)
            .number("ExitTime", START_2024 + 50_000_000)
            .text("ImageName", "notepad.exe");
        assert_eq!(
            process_event(PROCESS_STOP, 4242, &fields, to_c_drive),
            Some(EtwEvent::ProcessStop {
                pid: 4242,
                image_name: "notepad.exe".to_owned(),
                exit_code: 0xC000_0005,
                create_time: at(1_704_067_200),
                exit_time: at(1_704_067_205),
            })
        );
    }

    #[test]
    fn skips_incomplete_or_foreign_process_events() {
        let missing_time = Fields::default()
            .number("ProcessID", 1)
            .number("ParentProcessID", 2)
            .number("SessionID", 0)
            .text("ImageName", "x");
        assert_eq!(process_event(PROCESS_START, 1, &missing_time, to_c_drive), None);
        assert_eq!(process_event(15, 1, &missing_time, to_c_drive), None);
    }

    #[test]
    fn decodes_file_events_with_their_own_path_fields() {
        let fields = Fields::default()
            .text("FileName", r"\Device\HarddiskVolume3\Users\Public\new.exe")
            .text("FilePath", r"\Device\HarddiskVolume3\Users\Public\old.txt");
        let created = r"C:\Users\Public\new.exe".to_owned();
        let touched = r"C:\Users\Public\old.txt".to_owned();
        assert_eq!(
            file_event(FILE_CREATE_NEW_FILE, 9, &fields, to_c_drive),
            Some(EtwEvent::FileCreated { pid: 9, path: created })
        );
        assert_eq!(
            file_event(FILE_DELETE_PATH, 9, &fields, to_c_drive),
            Some(EtwEvent::FileDeleted { pid: 9, path: touched.clone() })
        );
        assert_eq!(
            file_event(FILE_RENAME_PATH, 9, &fields, to_c_drive),
            Some(EtwEvent::FileRenamed { pid: 9, path: touched })
        );
    }

    #[test]
    fn skips_set_link_and_empty_paths() {
        let fields = Fields::default().text("FilePath", r"\Device\HarddiskVolume3\a").text("FileName", "");
        assert_eq!(file_event(28, 9, &fields, to_c_drive), None);
        assert_eq!(file_event(FILE_CREATE_NEW_FILE, 9, &fields, to_c_drive), None);
    }

    #[test]
    fn decodes_successful_registry_sets_only() {
        let set = |status: u64| {
            Fields::default()
                .number("Status", status)
                .text("KeyName", r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Evil")
                .text("ValueName", "ImagePath")
        };
        assert_eq!(
            registry_event(REGISTRY_SET_VALUE_KEY, 31, &set(0), Some(1)),
            Some(EtwEvent::RegistrySet {
                pid: 31,
                key: r"HKLM\SYSTEM\CurrentControlSet\Services\Evil".to_owned(),
                value: "ImagePath".to_owned(),
            })
        );
        assert_eq!(registry_event(REGISTRY_SET_VALUE_KEY, 31, &set(0xC000_0022), Some(1)), None);
        assert!(matches!(registry_event(REGISTRY_DELETE_VALUE_KEY, 31, &set(0), Some(1)), Some(EtwEvent::RegistryDeleted { pid: 31, .. })));
        assert_eq!(registry_event(7, 31, &set(0), Some(1)), None);
    }

    #[test]
    fn decodes_ansi_names_lossily() {
        assert_eq!(ansi_to_string(b"notepad.exe\0"), "notepad.exe");
        assert_eq!(ansi_to_string(b"caf\xe9.exe\0\0"), "caf\u{FFFD}.exe");
        assert_eq!(ansi_to_string(b""), "");
    }
}
