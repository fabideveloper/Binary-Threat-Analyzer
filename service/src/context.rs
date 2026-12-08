//! A short note on what a generic Windows host program is doing: which COM object a
//! dllhost.exe runs, which service a svchost.exe hosts, which DLL rundll32.exe calls.

use crate::registry;
use crate::win;

/// Splits a command line into its program and the arguments after it.
pub fn split_command(cmd: &str) -> (&str, &str) {
    let cmd = cmd.trim_start();
    if let Some(rest) = cmd.strip_prefix('"') {
        return match rest.find('"') {
            Some(end) => (&rest[..end], rest[end + 1..].trim_start()),
            None => (rest, ""),
        };
    }
    match cmd.find(char::is_whitespace) {
        Some(end) => (&cmd[..end], cmd[end..].trim_start()),
        None => (cmd, ""),
    }
}

/// The value after a whole-word flag: `-s Name`, `/Processid:{..}` or `-ServerName=X`.
fn flag_value<'a>(args: &'a str, flag: &str) -> Option<&'a str> {
    let mut tokens = args.split_whitespace();
    while let Some(t) = tokens.next() {
        if t.eq_ignore_ascii_case(flag) {
            return tokens.next().map(|v| v.trim_matches('"')).filter(|v| !v.is_empty());
        }
        let joined = t.get(..flag.len()).filter(|head| head.eq_ignore_ascii_case(flag)).and_then(|_| t[flag.len()..].strip_prefix([':', '=']));
        if let Some(v) = joined.map(|v| v.trim_matches('"')).filter(|v| !v.is_empty()) {
            return Some(v);
        }
    }
    None
}

const RUNNABLE: &[&str] = &[".exe", ".com", ".bat", ".cmd", ".lnk", ".scr", ".pif", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".dll", ".cpl"];

/// The profile folder of the account with this SID, from the list Windows keeps.
pub fn profile_of(sid: &str) -> Option<String> {
    registry::read_text(&format!(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"), "ProfileImagePath")
}

/// Expands `%Name%` variables. Per-user ones point into `profile` when given, because this
/// service runs as SYSTEM and its own variables point into the SYSTEM profile.
pub fn expand(text: &str, profile: Option<&str>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let name = &after[..end];
        let user = |tail: &str| profile.map(|p| format!("{p}{tail}"));
        let value = match name.to_ascii_lowercase().as_str() {
            "userprofile" => user(""),
            "appdata" => user(r"\AppData\Roaming"),
            "localappdata" => user(r"\AppData\Local"),
            "temp" | "tmp" => user(r"\AppData\Local\Temp"),
            _ => None,
        }
        .or_else(|| std::env::var(name).ok().filter(|_| !name.is_empty()));
        match value {
            Some(v) => out.push_str(&v),
            None => {
                out.push('%');
                out.push_str(name);
                out.push('%');
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

fn system32() -> String {
    format!(r"{}\System32", std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
}

fn existing(candidate: &str) -> Option<String> {
    let c = candidate.trim().trim_matches('"');
    if c.is_empty() {
        return None;
    }
    if c.contains('\\') {
        return std::path::Path::new(c).is_file().then(|| c.to_owned());
    }
    let base = format!(r"{}\{c}", system32());
    [base.clone(), format!("{base}.exe")].into_iter().find(|p| std::path::Path::new(p).is_file())
}

/// The file a command would run. For rundll32 and regsvr32 that is the DLL they load,
/// because the host itself is a trusted Windows program.
pub fn program_of(cmd: &str, profile: Option<&str>) -> Option<String> {
    let cmd = expand(cmd.trim(), profile);
    let (program, args) = if cmd.starts_with('"') {
        split_command(&cmd)
    } else {
        let lower = cmd.to_ascii_lowercase();
        let end = RUNNABLE
            .iter()
            .filter_map(|ext| lower.match_indices(ext).map(|(i, _)| i + ext.len()).find(|&e| lower[e..].is_empty() || lower[e..].starts_with(char::is_whitespace)))
            .min();
        match end {
            Some(e) => (&cmd[..e], cmd[e..].trim_start()),
            None => split_command(&cmd),
        }
    };
    let program = existing(program)?;
    match win::file_name(&program).to_ascii_lowercase().as_str() {
        "rundll32.exe" => args.split(',').next().and_then(existing).or(Some(program)),
        "regsvr32.exe" => args.split_whitespace().filter(|a| !a.starts_with(['/', '-'])).last().and_then(existing).or(Some(program)),
        _ => Some(program),
    }
}

fn com_name(guid: &str) -> Option<String> {
    [r"HKLM\SOFTWARE\Classes\AppID\", r"HKLM\SOFTWARE\Classes\CLSID\"]
        .iter()
        .filter_map(|base| registry::read_text(&format!("{base}{guid}"), ""))
        .find(|name| !name.trim().is_empty())
}

fn service_name(service: &str) -> Option<String> {
    registry::read_display(&format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{service}"), "DisplayName").filter(|n| !n.is_empty())
}

/// `parent` is the parent program's file name; `name_of_pid` looks up another program.
pub fn describe(name: &str, cmd: &str, parent: &str, name_of_pid: &dyn Fn(u32) -> Option<String>) -> String {
    let (_, args) = split_command(cmd);
    match name.to_lowercase().as_str() {
        "dllhost.exe" => match flag_value(args, "/processid") {
            Some(guid) => format!("COM Surrogate running {}", com_name(guid).unwrap_or_else(|| guid.to_owned())),
            None => "COM Surrogate: runs a component on behalf of another program".into(),
        },
        "svchost.exe" => match (flag_value(args, "-s"), flag_value(args, "-k")) {
            (Some(s), _) => format!("Hosts the {} service", service_name(s).unwrap_or_else(|| s.to_owned())),
            (None, Some(group)) => format!("Hosts the Windows services in the {group} group"),
            _ => "Hosts Windows services".into(),
        },
        "rundll32.exe" => {
            let target = args.trim().trim_matches('"');
            match target.split_once(',') {
                Some((dll, export)) => {
                    let export = export.split_whitespace().next().unwrap_or("").trim_matches('"');
                    format!("Runs {} from {}", export, win::file_name(dll.trim_matches('"')))
                }
                None if !target.is_empty() => format!("Runs {}", win::file_name(target.split_whitespace().next().unwrap_or(target))),
                None => String::new(),
            }
        }
        "regsvr32.exe" => {
            let dll = args.split_whitespace().filter(|a| !a.starts_with(['/', '-'])).last().unwrap_or("").trim_matches('"');
            if dll.is_empty() { String::new() } else { format!("Registers {}", win::file_name(dll)) }
        }
        "conhost.exe" if !parent.is_empty() => format!("Console window for {parent}"),
        "werfault.exe" | "wermgr.exe" => match flag_value(args, "-p").and_then(|p| p.parse().ok()).and_then(name_of_pid) {
            Some(crashed) => format!("Windows Error Reporting for {crashed}"),
            None => "Windows Error Reporting".into(),
        },
        "msiexec.exe" if args.is_empty() || args.eq_ignore_ascii_case("/v") => "Windows Installer service".into(),
        "msiexec.exe" => "Windows Installer: installing or changing a program".into(),
        "backgroundtaskhost.exe" => match flag_value(args, "-servername") {
            Some(server) => format!("Background task for {server}"),
            None => "Background task for a Store app".into(),
        },
        "taskhostw.exe" => "Runs scheduled tasks and other background jobs".into(),
        "wmiprvse.exe" => "Answers WMI queries for other programs".into(),
        "runtimebroker.exe" => "Checks what Store apps are allowed to do".into(),
        "searchprotocolhost.exe" | "searchfilterhost.exe" => "Windows Search indexing files".into(),
        "consent.exe" => "Windows is asking for administrator permission".into(),
        "smartscreen.exe" => "Microsoft Defender SmartScreen is checking a download or app".into(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none(_: u32) -> Option<String> {
        None
    }

    #[test]
    fn splits_commands() {
        assert_eq!(split_command(r#""C:\Program Files\A\a.exe" -x "y z""#), (r"C:\Program Files\A\a.exe", r#"-x "y z""#));
        assert_eq!(split_command(r"C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule"), (r"C:\Windows\system32\svchost.exe", "-k netsvcs -p -s Schedule"));
        assert_eq!(split_command("notepad"), ("notepad", ""));
    }

    #[test]
    fn finds_the_program_a_command_runs() {
        let sys32 = system32().to_lowercase();
        let found = |cmd: &str| program_of(cmd, None).map(|p| p.to_lowercase());
        assert_eq!(found(r"%SystemRoot%\System32\notepad.exe C:\notes.txt"), Some(format!(r"{sys32}\notepad.exe")));
        assert_eq!(found(r#"rundll32.exe "%SystemRoot%\System32\shell32.dll",Control_RunDLL"#), Some(format!(r"{sys32}\shell32.dll")));
        assert_eq!(found("cmd /c echo hi"), Some(format!(r"{sys32}\cmd.exe")));
        assert_eq!(found(r"C:\Does Not Exist\a.exe --x"), None);
        assert_eq!(expand(r"%APPDATA%\x.exe 100%", Some(r"C:\Users\Ann")), r"C:\Users\Ann\AppData\Roaming\x.exe 100%");
    }

    #[test]
    fn explains_host_processes() {
        let svc = describe("svchost.exe", r"C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule", "services.exe", &none);
        assert!(svc.starts_with("Hosts the ") && svc.ends_with(" service") && !svc.contains("Schedule service"), "{svc}");
        let thumb = describe("dllhost.exe", r"C:\Windows\system32\DllHost.exe /Processid:{AB8902B4-09CA-4BB6-B78D-A8F59079A8D5}", "svchost.exe", &none);
        assert!(thumb.starts_with("COM Surrogate running ") && !thumb.contains('{'), "{thumb}");
        assert_eq!(describe("rundll32.exe", r#""C:\Windows\System32\rundll32.exe" C:\Windows\System32\shell32.dll,SHCreateLocalServerRunDll {9aa46009}"#, "", &none), "Runs SHCreateLocalServerRunDll from shell32.dll");
        assert_eq!(describe("conhost.exe", r"\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1", "cmd.exe", &none), "Console window for cmd.exe");
        assert_eq!(describe("WerFault.exe", r"C:\Windows\system32\WerFault.exe -u -p 1234 -s 56", "", &|_| Some("game.exe".into())), "Windows Error Reporting for game.exe");
        assert_eq!(describe("WerFault.exe", r"C:\Windows\system32\WerFault.exe -pss -s 380 -p 4720 -ip 4700", "", &|p| (p == 4720).then(|| "app.exe".into())), "Windows Error Reporting for app.exe");
        assert_eq!(describe("notepad.exe", "notepad.exe a.txt", "explorer.exe", &none), "");
    }
}
