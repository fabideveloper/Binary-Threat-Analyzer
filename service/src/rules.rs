//! Behaviour rules (BTA-B01 to B23): patterns of activity that malware shows and normal
//! programs don't. Windows tools are recognised by the name they were built with, so renamed
//! copies still count. Each action is judged by its "effective actor": the first program
//! above the chain of shells and Windows helper tools that carried it out.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bta_engine::Engine;

use crate::places;
use crate::procs::{Proc, Procs};
use crate::registry;
use crate::win::{file_name, parent_folder};

const OFFICE: &[&str] = &["winword", "excel", "powerpnt", "outlook", "onenote", "onenotem", "msaccess", "mspub", "visio"];
const BROWSERS: &[&str] = &["chrome", "msedge", "firefox", "brave", "opera", "vivaldi", "iexplore"];
const CHROMIUM: &[&str] = &["chrome", "msedge", "brave", "opera", "vivaldi"];
const SCRIPT_HOSTS: &[&str] = &["powershell", "pwsh", "powershell_ise", "cmd", "wscript", "cscript", "mshta"];
const PROXIES: &[&str] = &[
    "rundll32", "regsvr32", "certutil", "bitsadmin", "wmic", "reg", "sc", "schtasks", "msbuild", "installutil", "regasm", "regsvcs", "cmstp",
    "forfiles", "hh", "msdt", "curl", "finger",
];
const OTHER_TOOLS: &[&str] = &[
    "vssadmin", "wbadmin", "bcdedit", "reagentc", "diskshadow", "wevtutil", "net", "net1", "taskkill", "mpcmdrun", "netsh", "fsutil", "auditpol",
    "procdump", "procdump64", "procdump64a", "conhost",
];
const CONSOLES: &[&str] = &["conhost", "openconsole", "windowsterminal"];
const RISKY_IN_CHAIN: &[&str] = &["wscript", "cscript", "mshta", "rundll32", "regsvr32", "wmiprvse"];
const INTERACTIVE: &[&str] = &[
    "explorer", "windowsterminal", "openconsole", "code", "cursor", "devenv", "idea64", "pycharm64", "rider64", "clion64", "webstorm64", "goland64",
    "rustrover64", "phpstorm64", "datagrip64", "rubymine64",
];
const UPDATE_CHAIN: &[&str] = &["trustedinstaller", "tiworker", "wuauclt", "usoclient", "mousocoreworker", "setuphost", "dismhost"];
const SECURITY_SERVICES: &[&str] = &["windefend", "wdnissvc", "wdfilter", "wdboot", "sense", "securityhealthservice", "wscsvc", "mpssvc", "bfe", "btaservice"];
const SECURITY_PROCESSES: &[&str] = &["msmpeng.exe", "nissrv.exe", "mssense.exe", "securityhealthservice.exe", "bta.exe", "bta-service.exe"];
const SECURITY_SELF: &[&str] = &["msmpeng", "mpcmdrun", "securityhealthservice", "securityhealthsystray", "bta", "bta-service"];
const SCRIPT_FILES: &[&str] = &[".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".bat", ".cmd"];
const RUNNABLE_FILES: &[&str] = &[
    ".exe", ".scr", ".pif", ".com", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".ps1", ".dll", ".lnk",
];
const DOWNLOADS: &[&str] = &[
    "net.webclient", "downloadstring", "downloaddata", "downloadfile", "invoke-webrequest", "invoke-restmethod", "start-bitstransfer",
    "net.http.httpclient", "msxml2.xmlhttp", "winhttp",
];
const EXECUTES: &[&str] = &["invoke-expression", "scriptblock]::create", ".invoke(", "reflection.assembly]::load", "start-process", "&("];
const DEVELOPER_INSTALLERS: &[&str] = &[
    "get.scoop.sh", "community.chocolatey.org", "astral.sh", "bun.sh", "deno.land", "get.pnpm.io", "dot.net/v1/dotnet-install.ps1",
    "aka.ms/install-powershell.ps1",
];
const TEMPORARY_EXTENSIONS: &[&str] = &["tmp", "temp", "part", "partial", "crdownload", "download", "opdownload", "!ut", "!qb", "lock", "swp"];
const BENIGN_SUFFIXES: &[&str] = &[".bak", ".old", ".orig", ".backup", ".mohidden", ".vortex_backup", ".disabled", ".off"];
const BROWSER_SECRETS: &[&str] = &[
    "login data", "login data for account", "web data", "cookies", "local state", "key4.db", "logins.json", "cookies.sqlite", "formhistory.sqlite",
    "wallet.dat", "key_datas",
];
const PROFILE_TREES: &[&str] = &[r"\user data\", r"\mozilla\firefox\", r"\telegram desktop\tdata\", r"\opera software\"];
/// File types people keep in their own folders. A rename to anything else in bulk is how
/// ransomware marks what it encrypted.
const KNOWN_EXTENSIONS: &[&str] = &[
    "txt", "md", "rtf", "doc", "docx", "docm", "dot", "dotx", "odt", "pdf", "xps", "epub", "mobi", "xls", "xlsx", "xlsm", "xlsb", "csv", "tsv", "ods",
    "ppt", "pptx", "pptm", "pps", "ppsx", "odp", "key", "pages", "numbers", "one", "msg", "eml", "pst", "ost", "vcf", "ics", "jpg", "jpeg", "jpe",
    "jfif", "png", "gif", "bmp", "tif", "tiff", "webp", "heic", "heif", "avif", "svg", "ico", "psd", "ai", "eps", "raw", "cr2", "cr3", "nef", "arw",
    "dng", "orf", "rw2", "raf", "xcf", "kra", "mp3", "wav", "flac", "aac", "m4a", "ogg", "opus", "wma", "aiff", "mid", "midi", "mp4", "m4v", "mkv",
    "mov", "avi", "wmv", "webm", "flv", "mpg", "mpeg", "3gp", "ts", "srt", "vtt", "ass", "sub", "zip", "7z", "rar", "tar", "gz", "tgz", "bz2", "xz",
    "zst", "iso", "img", "vhd", "vhdx", "cab", "exe", "msi", "msix", "appx", "dll", "lnk", "url", "bat", "cmd", "ps1", "psm1", "vbs", "js", "mjs",
    "cjs", "jsx", "tsx", "html", "htm", "css", "scss", "less", "json", "jsonc", "xml", "yaml", "yml", "toml", "ini", "cfg", "conf", "log", "sql",
    "db", "sqlite", "sqlite3", "mdb", "accdb", "py", "pyw", "ipynb", "rs", "go", "c", "h", "cpp", "hpp", "cc", "cs", "java", "kt", "swift", "rb",
    "php", "lua", "sh", "r", "m", "pl", "dart", "vue", "svelte", "lock", "sln", "csproj", "vcxproj", "props", "gradle", "properties", "env", "pem",
    "crt", "cer", "pfx", "p12", "key", "pub", "ttf", "otf", "woff", "woff2", "fon", "blend", "fbx", "obj", "stl", "3mf", "gltf", "glb", "dwg",
    "dxf", "skp", "unity", "uasset", "pak", "sav", "save", "torrent", "bak", "old", "tmp", "dat", "bin", "dmp", "reg", "inf", "sys", "cat",
    "ahk", "au3", "nfo", "diz", "cue", "m3u", "m3u8", "pls", "aup3", "flp", "als", "ptx", "kdbx", "gpx", "kml", "kmz", "osm", "ics", "vsdx",
];
const RANSOM_WORDS: &[&str] = &["decrypt", "restore", "recover", "unlock", "ransom", "encrypted", "howtoback", "howtoget", "howtoreturn", "howtorestore"];
const NOTE_EXTENSIONS: &[&str] = &["txt", "html", "htm", "hta", "rtf", "url"];
const KNOWN_NOTES: &[&str] = &["_readme.txt", "@please_read_me@.txt", "akira_readme.txt", "info.hta"];
const GENERIC_NOTES: &[&str] = &["readme", "read_me", "instructions", "info", "important", "attention"];

/// Programs that delete, move or rename files on the user's behalf: file managers, sync,
/// backup, archivers and version control.
const KEEPERS: &[&str] = &[
    "onedrive", "dropbox", "googledrivefs", "icloudservices", "icloudphotos", "megasync", "pcloud", "nextcloud", "owncloud", "syncthing", "boxsync",
    "robocopy", "xcopy", "git", "rsync", "freefilesync", "freefilesync_x64", "realtimesync", "teracopy", "fastcopy", "reflect", "veeam.endpoint.service",
    "trueimagehomeservice", "bzserv", "carbonite", "7z", "7zg", "7zfm", "winrar", "rar", "winzip64", "bandizip", "peazip", "nanazip", "totalcmd",
    "totalcmd64", "doublecmd", "xyplorer", "dopus", "onecommander", "files", "q-dir", "everything",
];
/// Programs people open their own files in. Saving replaces a file with a new copy, which
/// looks like deleting or renaming it.
const EDITORS: &[&str] = &["notepad", "wordpad", "mspaint", "soffice", "soffice.bin", "acrobat", "acrord32", "photoshop", "paintdotnet", "notepad++"];
/// Windows programs that raise themselves to administrator without the permission prompt,
/// with the programs they start themselves. Anything else they start was slipped in through
/// a registry setting they read, a common way to take administrator rights unasked.
const AUTO_ELEVATE: &[(&str, &[&str])] = &[
    ("fodhelper", &[]),
    ("computerdefaults", &[]),
    ("wsreset", &[]),
    ("sdclt", &["control", "sdclt"]),
    ("eventvwr", &["mmc"]),
    ("slui", &["slui", "changepk"]),
    ("changepk", &["slui"]),
];
/// COM objects that run as administrator without a prompt and can start programs (CMSTPLUA,
/// ColorDataProxy), as hosted by dllhost.exe.
const ELEVATED_COM: &[&str] = &["{3e5fc7f9-9a51-4367-9063-a120244fbec7}", "{d2e7041b-2927-42fb-8e9f-7ce93b6dc937}"];
/// Started by Windows for any program, such as when it crashes.
const ALWAYS_FINE: &[&str] = &["werfault", "wermgr", "conhost"];
/// How long a program's handling of bait files counts towards a second strike.
const BAIT_STRIKES: Duration = Duration::from_secs(120);
const QUIET_FOR: Duration = Duration::from_secs(600);
const CORRELATION: Duration = Duration::from_secs(600);
const RECENT_CREATIONS: usize = 4096;

#[derive(Clone, Default, Debug)]
pub struct Trust {
    pub signed: bool,
    pub microsoft: bool,
    pub signer: String,
}

#[derive(Default)]
struct Image {
    original: Option<String>,
    trust: Option<Trust>,
    flagged: bool,
}

/// What BTA knows about each program file: its signature, the name it was built with, and
/// whether the scanner flagged it. Remembered per path for the life of the service.
#[derive(Default)]
pub struct Trusts {
    images: HashMap<String, Image>,
    engine: Option<Arc<Engine>>,
}

fn tool_name(name: &str) -> String {
    let mut n = name.trim().to_lowercase();
    for ext in [".mui", ".exe", ".com", ".dll", ".scr"] {
        if let Some(s) = n.strip_suffix(ext) {
            n = s.to_owned();
        }
    }
    n
}

fn is_tool(name: &str) -> bool {
    SCRIPT_HOSTS.contains(&name) || PROXIES.contains(&name) || OTHER_TOOLS.contains(&name)
}

impl Trusts {
    pub fn set_engine(&mut self, engine: Arc<Engine>) {
        self.engine = Some(engine);
    }

    fn image(&mut self, path: &str) -> &mut Image {
        if self.images.len() > 20_000 {
            self.images.clear();
        }
        self.images.entry(path.to_lowercase()).or_default()
    }

    pub fn of(&mut self, path: &str) -> Trust {
        if path.is_empty() {
            return Trust::default();
        }
        let engine = self.engine.clone();
        let image = self.image(path);
        if let Some(t) = &image.trust {
            return t.clone();
        }
        let sig = match engine {
            Some(e) => e.signature(path),
            None => bta_engine::signature::check(path),
        };
        let signed = sig.status == "signed" || sig.status == "package";
        let trust = Trust { signed, microsoft: signed && sig.signer.starts_with("Microsoft"), signer: sig.signer };
        image.trust = Some(trust.clone());
        trust
    }

    fn original(&mut self, path: &str) -> String {
        let image = self.image(path);
        if let Some(o) = &image.original {
            return o.clone();
        }
        let o = tool_name(&bta_engine::fileinfo::version_info(path).original);
        self.image(path).original = Some(o.clone());
        o
    }

    /// The Windows tool a program is, by the name it was built with when Microsoft signed
    /// it, so renamed copies still count. Otherwise its own file name.
    pub fn tool(&mut self, path: &str) -> String {
        let stem = tool_name(file_name(path));
        if path.is_empty() {
            return stem;
        }
        let original = self.original(path);
        if !original.is_empty() && original != stem && is_tool(&original) && self.of(path).microsoft { original } else { stem }
    }

    pub fn flag(&mut self, path: &str) {
        self.image(path).flagged = true;
    }

    /// Unsigned, badly signed or flagged by the scanner.
    pub fn untrusted(&mut self, path: &str) -> bool {
        !path.is_empty() && (self.image(path).flagged || !self.of(path).signed)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FileOp {
    Created,
    Deleted,
    Renamed,
}

#[derive(Clone, Debug)]
pub struct Alert {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub severity: &'static str,
    pub mitre: &'static str,
    /// The program responsible.
    pub pid: u32,
    /// What it acted on: a file or a program.
    pub path: String,
    /// Why the rule fired, in plain words.
    pub evidence: String,
    /// Confident enough to pause the program (only simulated in developer mode).
    pub stop: bool,
    /// Also pause the untrusted programs above it that started it, with everything they started.
    pub climb: bool,
}

pub struct Ctx<'a> {
    pub procs: &'a Procs,
    pub trusts: &'a mut Trusts,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Class {
    Interactive,
    Risky,
    Installer,
    System,
    Other,
}

struct Chain {
    actor: Option<Proc>,
    tool: String,
    risky_origin: bool,
    class: Class,
    scheduled_script: bool,
}

fn is_system32(path: &str) -> bool {
    let p = path.to_lowercase();
    p.contains(r"\windows\system32\") || p.contains(r"\windows\syswow64\")
}

/// The program that really started `p`. A parent assigned at creation shows up as a creator
/// that differs from the parent; UAC does that through svchost or consent.exe, anything else
/// is a forged parent and the creator is what counts.
fn parent_of<'a>(procs: &'a Procs, p: &Proc) -> Option<&'a Proc> {
    let broker = |pid| procs.get(pid).is_some_and(|x| matches!(x.name.to_lowercase().as_str(), "svchost.exe" | "consent.exe"));
    let pid = if p.creator != 0 && p.creator != p.ppid && !broker(p.creator) { p.creator } else { p.ppid };
    procs.get(pid).filter(|x| x.pid != p.pid && (x.started == 0 || p.started == 0 || x.started <= p.started))
}

fn chain(cx: &mut Ctx<'_>, start: Option<&Proc>) -> Chain {
    let (mut risky_origin, mut untrusted, mut installer, mut update, mut scripts) = (false, false, false, false, false);
    let mut current = start.cloned();
    let mut actor: Option<Proc> = None;
    let mut tool = String::new();
    for _ in 0..8 {
        let Some(p) = current.take() else { break };
        tool = if p.path.is_empty() { tool_name(&p.name) } else { cx.trusts.tool(&p.path) };
        risky_origin |= OFFICE.contains(&tool.as_str()) || BROWSERS.contains(&tool.as_str()) || RISKY_IN_CHAIN.contains(&tool.as_str());
        untrusted |= cx.trusts.untrusted(&p.path);
        installer |= tool == "msiexec" || (["setup", "install", "update"].iter().any(|w| tool.contains(w)) && cx.trusts.of(&p.path).signed);
        update |= UPDATE_CHAIN.contains(&tool.as_str()) || p.path.to_lowercase().contains(r"\$windows.~bt\");
        let passes = SCRIPT_HOSTS.contains(&tool.as_str()) || PROXIES.contains(&tool.as_str()) || CONSOLES.contains(&tool.as_str());
        scripts |= SCRIPT_HOSTS.contains(&tool.as_str());
        current = if passes { parent_of(cx.procs, &p).cloned() } else { None };
        actor = Some(p);
        if !passes {
            break;
        }
    }
    let system_host = matches!(tool.as_str(), "services" | "svchost" | "wininit" | "smss" | "taskhostw") && actor.as_ref().is_some_and(|a| is_system32(&a.path));
    let class = if risky_origin || untrusted {
        Class::Risky
    } else if update || system_host {
        Class::System
    } else if installer {
        Class::Installer
    } else if INTERACTIVE.contains(&tool.as_str()) {
        Class::Interactive
    } else {
        Class::Other
    };
    let scheduled_script = scripts && matches!(tool.as_str(), "svchost" | "taskhostw" | "taskeng");
    Chain { actor, tool, risky_origin, class, scheduled_script }
}

struct Meta {
    id: &'static str,
    title: &'static str,
    description: &'static str,
    mitre: &'static str,
}

const B01: Meta = Meta { id: "BTA-B01", title: "Ransomware attacked a bait file", description: "BTA hides harmless bait files among your own. Nothing but ransomware has a reason to scramble, encrypt or destroy them, so BTA stops the program that does it, with everything it started.", mitre: "T1486" };
const B23: Meta = Meta { id: "BTA-B23", title: "Administrator rights taken without asking", description: "A program got administrator rights without Windows' permission prompt, by tricking a Windows tool that is allowed to raise itself. Malware does this to take full control of the PC before it attacks.", mitre: "T1548.002" };
const B02: Meta = Meta { id: "BTA-B02", title: "Many files renamed to an unknown extension", description: "One program renamed a large number of your files so they end in a strange new extension. This is how most ransomware marks the files it has encrypted.", mitre: "T1486" };
const B03: Meta = Meta { id: "BTA-B03", title: "Ransom notes appear in many folders", description: "A program is writing files named like ransom demands into many folders at once. Ransomware leaves a note in every folder it encrypts.", mitre: "T1486" };
const B04: Meta = Meta { id: "BTA-B04", title: "Backups or Windows recovery being destroyed", description: "Something is deleting Windows shadow copies or backups, switching off boot recovery, or setting the PC to start in Safe Mode. Ransomware does this so files can't be restored.", mitre: "T1490" };
const B05: Meta = Meta { id: "BTA-B05", title: "Security protection being switched off", description: "A command or registry change is stopping, disabling or punching holes in Microsoft Defender, the firewall or BTA. Malware does this before its main attack.", mitre: "T1562.001" };
const B06: Meta = Meta { id: "BTA-B06", title: "Windows event logs wiped", description: "Something cleared or switched off Windows' event logs or the file change journal. Attackers do this to hide what they did.", mitre: "T1070.001" };
const B07: Meta = Meta { id: "BTA-B07", title: "Unknown program set itself to start with Windows", description: "An unsigned or flagged program added itself to Windows startup. Legitimate tools do this too, so BTA asks rather than acts.", mitre: "T1547.001" };
const B08: Meta = Meta { id: "BTA-B08", title: "A document, browser or script set something to start with Windows", description: "A document, web page or script made something start automatically with Windows. Legitimate software doesn't set up startup entries this way.", mitre: "T1547.001" };
const B09: Meta = Meta { id: "BTA-B09", title: "Windows logon or program-launch hook changed", description: "Something changed a little-used Windows setting that makes code run at sign-in, inside the password process, or whenever another program starts. Malware uses these to hide its startup.", mitre: "T1546" };
const B10: Meta = Meta { id: "BTA-B10", title: "New service runs from a user folder", description: "A Windows service was set up to run a script, a program from a download or temporary folder, or something from the internet. Malware uses services to run as SYSTEM.", mitre: "T1543.003" };
const B11: Meta = Meta { id: "BTA-B11", title: "Scheduled task runs a script or a program from a user folder", description: "A scheduled task was created that runs a hidden script, a web download or an unsigned program from a download or temporary folder. Adware, stealers and remote-access malware keep themselves running this way.", mitre: "T1053.005" };
const B12: Meta = Meta { id: "BTA-B12", title: "Browser passwords or cookies copied by another program", description: "A program other than your browser made a copy of the browser's password or cookie database. Password stealers copy these files before reading them.", mitre: "T1555.003" };
const B13: Meta = Meta { id: "BTA-B13", title: "Browser started for remote control by an unknown program", description: "An unknown program or script started your browser with remote control switched on or with forced extensions. Stealers use this to pull out cookies and passwords.", mitre: "T1185" };
const B14: Meta = Meta { id: "BTA-B14", title: "Attempt to dump Windows passwords (LSASS or SAM)", description: "A tool tried to copy the memory of the Windows password process or the password database. Home PCs never need this; credential thieves do it.", mitre: "T1003.001" };
const B15: Meta = Meta { id: "BTA-B15", title: "Office app started a command shell or script", description: "Word, Excel, Outlook or another Office app started a command prompt, PowerShell, a script host or a Windows tool attackers misuse. This is the classic sign of a malicious document.", mitre: "T1204.002" };
const B16: Meta = Meta { id: "BTA-B16", title: "Browser started a command shell or script", description: "Your web browser directly started a command prompt, PowerShell, a script host or a misused Windows tool. That usually means a downloaded script was opened or an exploit ran.", mitre: "T1189" };
const B17: Meta = Meta { id: "BTA-B17", title: "Downloaded script run by Windows Script Host", description: "A JavaScript, VBScript or HTA file from Downloads, an email or an archive was run. Fake browser updates and invoice emails deliver malware exactly this way.", mitre: "T1204.002" };
const B18: Meta = Meta { id: "BTA-B18", title: "Document or script launched an unsigned program from a user folder", description: "A document or script started an unsigned program from a download, temporary or AppData folder. That is how droppers install the real malware.", mitre: "T1204.002" };
const B19: Meta = Meta { id: "BTA-B19", title: "Hidden, encoded or download-and-run PowerShell", description: "PowerShell was started with a scrambled command, or with a command that downloads code from the internet and runs it straight away. Most script-based malware starts like this.", mitre: "T1059.001" };
const B20: Meta = Meta { id: "BTA-B20", title: "Command pasted from a web page into the Run box", description: "A command with a web address was run from the Windows Run box. Fake 'verify you are human' pages trick people into pasting exactly such commands.", mitre: "T1204.004" };
const B21: Meta = Meta { id: "BTA-B21", title: "Windows tool used to download or unpack a payload", description: "A built-in Windows tool (certutil, bitsadmin or finger) was used to download a file or decode a hidden one, a way to sneak malware past file scanners.", mitre: "T1105" };
const B22: Meta = Meta { id: "BTA-B22", title: "Windows tool runs a web or inline script", description: "mshta, rundll32, regsvr32 or wmic was made to run script code from the internet, from its own command line, or from an unsigned file in a user folder.", mitre: "T1218" };

fn alert(meta: &Meta, malicious: bool, pid: u32, path: &str, evidence: String) -> Alert {
    Alert {
        id: meta.id,
        title: meta.title,
        description: meta.description,
        severity: if malicious { "malicious" } else { "suspicious" },
        mitre: meta.mitre,
        pid,
        path: path.to_owned(),
        evidence,
        stop: false,
        climb: false,
    }
}

/// A command line with the quoting tricks attackers use removed: `flat` is lower case with
/// Unicode dashes made plain, `raw` keeps the case for encoded text.
struct Cmd {
    flat: String,
    raw: String,
}

impl Cmd {
    fn new(cmd: &str) -> Self {
        let raw: String = cmd.chars().filter(|c| !matches!(c, '^' | '`' | '"')).map(|c| if matches!(c, '\u{2013}' | '\u{2014}' | '\u{2015}') { '-' } else { c }).collect();
        Self { flat: raw.to_lowercase(), raw }
    }

    /// True when the text appears, with switches written as `/x` or `-x`.
    fn has(&self, needle: &str) -> bool {
        self.flat.contains(needle) || (needle.contains('/') && self.flat.contains(&needle.replace('/', "-"))) || (needle.contains(" -") && self.flat.contains(&needle.replace(" -", " /")))
    }

    fn any(&self, needles: &[&str]) -> bool {
        needles.iter().any(|n| self.has(n))
    }

    fn word(&self, w: &str) -> bool {
        words(&self.flat).any(|t| t == w)
    }
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '-' || c == '.' || c == '$')).filter(|t| !t.is_empty())
}

fn has_url(text: &str) -> bool {
    ["http://", "https://", "ftp://"].iter().any(|s| text.contains(s))
}

/// `1.2.3.4:8080`, a typical way to reach an attacker's server directly.
fn has_ip_with_port(text: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_digit() || c == '.' || c == ':')).any(|t| {
        let Some((ip, port)) = t.split_once(':') else { return false };
        ip.split('.').count() == 4 && ip.split('.').all(|o| !o.is_empty() && o.len() <= 3 && o.parse::<u8>().is_ok()) && !port.is_empty() && port.parse::<u16>().is_ok()
    })
}

/// A file share or WebDAV host such as `\\host@SSL\` or `\\1.2.3.4\`.
fn has_remote_share(text: &str) -> bool {
    text.contains(r"\\") && (text.contains("@ssl") || text.contains(r"\davwwwroot") || text.split(r"\\").skip(1).any(|t| t.split('\\').next().is_some_and(|h| h.split('.').count() == 4)))
}

fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// The text of a PowerShell `-EncodedCommand` (any accepted abbreviation), decoded.
fn encoded_command(cmd: &Cmd) -> Option<String> {
    let tokens: Vec<&str> = cmd.raw.split_whitespace().collect();
    tokens.windows(2).find_map(|pair| {
        let flag = pair[0].to_lowercase();
        let name = flag.strip_prefix('-').or_else(|| flag.strip_prefix('/'))?;
        let is_flag = name == "ec" || (!name.is_empty() && "encodedcommand".starts_with(name));
        let payload = pair[1].trim_matches('\'');
        if !is_flag || payload.len() < 40 {
            return None;
        }
        let bytes = decode_base64(payload)?;
        let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        Some(String::from_utf16_lossy(&units).to_lowercase())
    })
}

fn downloads_and_runs(text: &str) -> bool {
    let download = DOWNLOADS.iter().any(|d| text.contains(d)) || words(text).any(|w| w == "iwr" || w == "irm");
    let execute = EXECUTES.iter().any(|e| text.contains(e)) || words(text).any(|w| w == "iex");
    download && execute
}

fn extension(path: &str) -> String {
    file_name(path).rsplit_once('.').map(|(_, e)| e.to_lowercase()).unwrap_or_default()
}

/// rundll32 entry points the Windows shell itself uses.
fn shell_rundll(cmd: &Cmd) -> bool {
    let f = &cmd.flat;
    f.contains("shell32.dll,openas_rundll")
        || (f.contains("shell32.dll,control_rundll") && f.contains(r"\system32\"))
        || f.contains("shell32.dll,options_rundll")
        || f.contains("printui.dll,printuientry")
        || f.contains("ndfapi.dll,ndfrundlldiagnosewithanswerfile")
        || (f.contains("url.dll,fileprotocolhandler") && (f.contains("http") || f.contains("mailto:")) && !f.contains("file:"))
}

/// The value after a `name=` switch such as sc's `binpath=`, up to the next switch.
fn switch_value(flat: &str, name: &str) -> Option<String> {
    let at = flat.find(name)? + name.len();
    let rest = flat[at..].trim_start();
    let stops = [" type=", " start=", " error=", " group=", " tag=", " depend=", " obj=", " displayname=", " password="];
    let end = stops.iter().filter_map(|s| rest.find(s)).min().unwrap_or(rest.len());
    Some(rest[..end].trim().to_owned())
}

/// The value after a `/flag` switch, up to the next ` /` switch.
fn slash_value(flat: &str, flag: &str) -> Option<String> {
    let at = flat.find(&format!("{flag} ")).or_else(|| flat.find(&format!("{} ", flag.replace('/', "-"))))? + flag.len() + 1;
    let rest = &flat[at..];
    let end = [" /", " -"].iter().filter_map(|s| rest.find(s)).min().unwrap_or(rest.len());
    Some(rest[..end].trim().to_owned())
}

/// Why a command a service or task would run is suspect, if it is.
fn suspect_target(cx: &mut Ctx<'_>, target: &str) -> Option<String> {
    let t = target.to_lowercase();
    if t.is_empty() {
        return None;
    }
    if has_url(&t) {
        return Some(format!("it runs something from the internet: {target}"));
    }
    let (program, args) = crate::context::split_command(&t);
    let tool = tool_name(file_name(program));
    if SCRIPT_HOSTS.contains(&tool.as_str()) || matches!(tool.as_str(), "rundll32" | "regsvr32") {
        let hidden = ["-enc", "-encodedcommand", "-w hidden", "-windowstyle hidden", "/c ", "-c "].iter().any(|s| args.contains(s));
        let script_in_risky = places::is_risky_dir(args) && SCRIPT_FILES.iter().any(|e| args.contains(e));
        if hidden || script_in_risky || tool == "mshta" {
            return Some(format!("it runs {tool} with: {args}"));
        }
    }
    let path = crate::context::program_of(target, None).unwrap_or_else(|| program.to_owned());
    if places::is_risky_dir(&path) && cx.trusts.untrusted(&path) {
        return Some(format!("it runs an unsigned program from a user folder: {path}"));
    }
    None
}

#[derive(Default)]
struct Family {
    renames: VecDeque<(Instant, String)>,
    suspicions: Vec<(&'static str, Instant)>,
}

struct Created {
    at: Instant,
    family: String,
    path: String,
    risky: bool,
}

/// What happened to a bait file.
#[derive(Clone, Debug)]
pub enum Touch {
    /// No longer a valid file of its type.
    Scrambled,
    /// Encrypted with Windows' file encryption (EFS).
    Encrypted,
    /// Renamed the way ransomware marks what it encrypted: the new path.
    Marked(String),
    /// Renamed or moved and still a file of its type: the new path.
    Moved(String),
    Deleted,
    /// Deleted right after the same program wrote a file of the same name beside it.
    Replaced,
}

/// The rules' verdict on a touched bait file.
pub struct BaitCall {
    pub alert: Option<Alert>,
    /// Treated as an attack: the bait is spoiled and gets replaced.
    pub attack: bool,
    /// The user did it, by hand or through a file manager, sync or backup tool.
    pub by_user: bool,
}

#[derive(Default)]
pub struct Rules {
    bait_strikes: HashMap<String, Vec<Instant>>,
    fired: HashMap<(&'static str, String), Instant>,
    families: HashMap<String, Family>,
    notes: HashMap<(String, String), (Instant, HashSet<String>)>,
    created: VecDeque<Created>,
}

fn family_of(p: Option<&Proc>, pid: u32) -> String {
    p.map(|p| if p.path.is_empty() { p.name.to_lowercase() } else { p.path.to_lowercase() }).unwrap_or_else(|| format!("pid:{pid}"))
}

impl Rules {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drops repeats and turns a second, different warning about the same program family
    /// within ten minutes into a malicious alert.
    fn admit(&mut self, mut a: Alert, family: &str, key: &str, quiet: Duration) -> Option<Alert> {
        let k = (a.id, format!("{family}|{key}"));
        if self.fired.get(&k).is_some_and(|t| t.elapsed() < quiet) {
            return None;
        }
        self.fired.insert(k, Instant::now());
        let f = self.families.entry(family.to_owned()).or_default();
        f.suspicions.retain(|(_, t)| t.elapsed() < CORRELATION);
        if a.severity == "suspicious" {
            if f.suspicions.iter().any(|(id, _)| *id != a.id) {
                a.severity = "malicious";
                a.evidence.push_str(" The same program set off another warning in the last 10 minutes.");
            }
            f.suspicions.push((a.id, Instant::now()));
        }
        Some(a)
    }

    fn keep(&mut self, out: &mut Vec<Alert>, a: Alert, family: &str, key: &str) {
        out.extend(self.admit(a, family, key, QUIET_FOR));
    }

    pub fn started(&mut self, p: &Proc, cx: &mut Ctx<'_>) -> Vec<Alert> {
        let mut out = Vec::new();
        let tool = if p.path.is_empty() { tool_name(&p.name) } else { cx.trusts.tool(&p.path) };
        let cmd = Cmd::new(&p.cmd);
        let parent = parent_of(cx.procs, p).cloned();
        let ptool = parent.as_ref().map(|x| if x.path.is_empty() { tool_name(&x.name) } else { cx.trusts.tool(&x.path) }).unwrap_or_default();
        let origin = chain(cx, parent.as_ref());
        let family = family_of(origin.actor.as_ref(), p.ppid);
        let interactive = origin.class == Class::Interactive;
        let shown = |what: &str| format!("{what} Command: {}", p.cmd);
        let decoded = if matches!(tool.as_str(), "powershell" | "pwsh" | "powershell_ise") { encoded_command(&cmd) } else { None };
        let text = format!("{} {}", cmd.flat, decoded.as_deref().unwrap_or(""));
        let target = &p.path;

        if let Some((a, key)) = uac_bypass(p, parent.as_ref(), cx) {
            self.keep(&mut out, a, &key, "uac");
        }

        if origin.class == Class::System && origin.tool != "taskhostw" {
            return out;
        }

        let b04 = match tool.as_str() {
            "vssadmin" => cmd.has("delete shadows") && !(cmd.has("/shadow={") && origin.class == Class::Installer) || (cmd.has("resize shadowstorage") && small_maxsize(&cmd.flat)),
            "wmic" => cmd.has("shadowcopy") && cmd.word("delete"),
            "powershell" | "pwsh" => (text.contains("win32_shadowcopy") && ["delete", "remove-ciminstance", "remove-wmiobject"].iter().any(|w| text.contains(w))) || text.contains("disable-computerrestore"),
            "wbadmin" => cmd.any(&["delete catalog", "delete systemstatebackup", "delete backup"]),
            "bcdedit" => cmd.any(&["recoveryenabled no", "recoveryenabled off", "recoveryenabled 0", "bootstatuspolicy ignoreallfailures", "safeboot"]),
            "reagentc" => cmd.has("/disable"),
            "diskshadow" => true,
            _ => false,
        };
        if b04 {
            let a = alert(&B04, !interactive, p.pid, target, shown("Backups or recovery are being removed."));
            self.keep(&mut out, a, &family, &tool);
        }

        if !SECURITY_SELF.contains(&origin.tool.as_str()) {
            let names_service = |t: &str| SECURITY_SERVICES.iter().any(|s| words(t).any(|w| w == *s));
            let b05 = match tool.as_str() {
                "sc" | "net" | "net1" => {
                    (cmd.word("stop") || cmd.word("delete") || cmd.word("pause") || (cmd.word("config") && (cmd.has("start= disabled") || cmd.has("start=disabled") || cmd.has("start= demand"))))
                        && names_service(&cmd.flat)
                }
                "taskkill" => SECURITY_PROCESSES.iter().any(|s| cmd.flat.contains(s)),
                "mpcmdrun" => cmd.has("-removedefinitions"),
                "netsh" => (cmd.has("advfirewall") && cmd.has("state off")) || cmd.has("opmode disable") || cmd.has("opmode=disable"),
                "powershell" | "pwsh" => defender_tampering(&text) || ((text.contains("stop-service") || (text.contains("set-service") && text.contains("disabled"))) && names_service(&text)),
                _ => false,
            };
            if b05 {
                let vendor_tool = origin.class == Class::Other && origin.actor.as_ref().is_some_and(|a| cx.trusts.of(&a.path).signed);
                let a = alert(&B05, !interactive && !vendor_tool, p.pid, target, shown("Security protection is being switched off or weakened."));
                self.keep(&mut out, a, &family, &tool);
            }
        }

        let b06 = match tool.as_str() {
            "wevtutil" => cmd.word("cl") || cmd.word("clear-log") || ((cmd.word("sl") || cmd.word("set-log")) && cmd.has("/e:false")),
            "powershell" | "pwsh" => text.contains("clear-eventlog") || text.contains("remove-eventlog") || (text.contains("eventlogsession") && text.contains("clearlog")) || (text.contains("set-service") && text.contains("eventlog") && text.contains("disabled")),
            "fsutil" => cmd.word("usn") && cmd.word("deletejournal"),
            "auditpol" => cmd.has("/clear") || cmd.has("/remove"),
            "sc" => cmd.word("config") && cmd.word("eventlog") && (cmd.has("start= disabled") || cmd.has("start=disabled")),
            _ => false,
        };
        if b06 && origin.tool != "mmc" {
            let a = alert(&B06, origin.class == Class::Risky, p.pid, target, shown("Windows' records of what happened are being erased."));
            self.keep(&mut out, a, &family, &tool);
        }

        let service_target = match tool.as_str() {
            "sc" if cmd.word("create") || cmd.word("config") => switch_value(&cmd.flat, "binpath="),
            "powershell" | "pwsh" if text.contains("new-service") || text.contains("-binarypathname") => {
                slash_value(&text, "-binarypathname").or_else(|| text.contains("new-service").then(|| text.clone()))
            }
            _ => None,
        };
        if let Some(why) = service_target.and_then(|t| suspect_target(cx, &t)) {
            let a = alert(&B10, true, p.pid, target, shown(&format!("A service is being set up and {why}.")));
            self.keep(&mut out, a, &family, &tool);
        }

        if tool == "schtasks" && (cmd.has("/create") || cmd.has("/change")) {
            let action = slash_value(&cmd.flat, "/tr").and_then(|t| suspect_target(cx, &t));
            if let Some(why) = action {
                let a = alert(&B11, !interactive, p.pid, target, shown(&format!("A scheduled task is being set up and {why}.")));
                self.keep(&mut out, a, &family, &tool);
            } else if cmd.has("/create") && origin.class == Class::Risky {
                let a = alert(&B11, true, p.pid, target, shown("A document, script or unsigned program is creating a scheduled task."));
                self.keep(&mut out, a, &family, &tool);
            }
        }

        let remote = if CHROMIUM.contains(&tool.as_str()) {
            cmd.any(&["--remote-debugging-port", "--remote-debugging-pipe", "--load-extension=", "--disable-extensions-except="]) || (cmd.has("--headless") && cmd.has("--user-data-dir"))
        } else {
            tool == "firefox" && cmd.any(&["-remote-debugging-port", "--marionette", "-start-debugger-server"])
        };
        let automation = ["chromedriver", "msedgedriver", "geckodriver", "node", "python", "pythonw", "java", "javaw", "dotnet", "code", "devenv", "idea64", "pycharm64", "rider64"];
        if remote && !BROWSERS.contains(&ptool.as_str()) && !interactive && (origin.class == Class::Risky || origin.scheduled_script) && !automation.contains(&ptool.as_str()) {
            let a = alert(&B13, true, p.pid, target, shown(&format!("{} was started for remote control by {}.", p.name, origin.tool)));
            self.keep(&mut out, a, &family, &tool);
        }

        let b14 = match tool.as_str() {
            "procdump" | "procdump64" | "procdump64a" => cmd.any(&["-ma", "-mm", "-mp", "-r "]) && cmd.has("lsass"),
            "rundll32" => cmd.has("comsvcs") && (cmd.has("minidump") || cmd.has("#")),
            "reg" => (cmd.word("save") || cmd.word("export")) && words(&cmd.flat).any(|w| matches!(w.trim_end_matches('\\'), "hklm\\sam" | "hklm\\security" | "hklm\\system" | "hkey_local_machine\\sam" | "hkey_local_machine\\security" | "hkey_local_machine\\system")),
            _ => false,
        } || ((text.contains("harddiskvolumeshadowcopy") || text.contains(r"\\?\globalroot")) && [r"config\sam", r"config\security", r"config\system"].iter().any(|s| text.contains(s)))
            || ["sekurlsa::", "lsadump::", "privilege::debug", "out-minidump", "minidumpwritedump", "invoke-mimikatz"].iter().any(|s| text.contains(s));
        if b14 && !matches!(origin.tool.as_str(), "werfault" | "werfaultsecure" | "msmpeng" | "mpcmdrun") {
            let a = alert(&B14, true, p.pid, target, shown("A tool is trying to copy Windows' stored passwords."));
            self.keep(&mut out, a, &family, &tool);
        }

        let office_children = [
            "cmd", "powershell", "pwsh", "powershell_ise", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin", "wmic", "schtasks",
            "sc", "reg", "curl", "msbuild", "installutil", "regasm", "regsvcs", "cmstp", "forfiles", "hh", "msdt", "wsl", "bash",
        ];
        let single_program = tool == "cmd" && cmd.flat.contains(r"\program files") && !["|", "&", "http", r"\appdata\", r"\temp\", r"\downloads\"].iter().any(|s| cmd.flat.contains(s));
        if OFFICE.contains(&ptool.as_str()) && office_children.contains(&tool.as_str()) && !(tool == "rundll32" && shell_rundll(&cmd)) && !single_program {
            let a = alert(&B15, true, p.pid, target, shown(&format!("{} started {}.", ptool, p.name)));
            self.keep(&mut out, a, &family, &tool);
        }

        let browser_children = ["cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin", "wmic", "schtasks", "cmstp", "forfiles", "msbuild"];
        let native_messaging = ["chrome.nativemessaging", "chrome-extension://", "moz-extension://", "--parent-window="].iter().any(|s| cmd.flat.contains(s));
        if BROWSERS.contains(&ptool.as_str()) && browser_children.contains(&tool.as_str()) && !native_messaging && !(tool == "rundll32" && shell_rundll(&cmd)) {
            let a = alert(&B16, true, p.pid, target, shown(&format!("{} started {}.", ptool, p.name)));
            self.keep(&mut out, a, &family, &tool);
        }

        if matches!(tool.as_str(), "wscript" | "cscript" | "mshta") {
            let script = cmd.raw.split_whitespace().map(|t| t.trim_matches('\'')).find(|t| {
                let l = t.to_lowercase();
                [".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh", ".hta"].iter().any(|e| l.ends_with(e)) || (tool == "mshta" && (l.contains('\\') || l.contains(':')))
            });
            if let Some(script) = script {
                let l = script.to_lowercase();
                let downloaded = [r"\downloads\", r"\appdata\local\temp\", r"\windows\temp\", r"\inetcache\", r"\content.outlook\"].iter().any(|s| l.contains(s))
                    || l.starts_with(r"\\")
                    || (places::is_risky_dir(script) && !l.contains(r"\appdata\roaming\"));
                let installed = l.contains(r"\program files") || l.contains(r"\windows\");
                if downloaded && !installed {
                    let a = alert(&B17, true, p.pid, target, shown(&format!("{} ran {script}.", p.name)));
                    self.keep(&mut out, a, &family, &l);
                }
            }
        }

        if places::is_risky_dir(&p.path) && cx.trusts.untrusted(&p.path) && origin.class != Class::Installer {
            let direct = OFFICE.contains(&ptool.as_str()) || ["wscript", "cscript", "mshta", "rundll32", "regsvr32", "wmiprvse"].contains(&ptool.as_str());
            let via_shell = matches!(ptool.as_str(), "cmd" | "powershell" | "pwsh") && origin.class == Class::Risky && !interactive;
            let path_key = p.path.to_lowercase();
            let dropped = ptool != "explorer" && self.created.iter().any(|c| c.path == path_key && c.risky && c.at.elapsed() < Duration::from_secs(600));
            if direct || via_shell || dropped {
                let how = if dropped { "was saved moments ago by a document or script, then started" } else { "was started by a document or script" };
                let a = alert(&B18, true, p.pid, target, shown(&format!("The unsigned program {} {how}.", p.name)));
                self.keep(&mut out, a, &family, &path_key);
            }
        }

        if matches!(tool.as_str(), "powershell" | "pwsh" | "powershell_ise") {
            let direct = downloads_and_runs(&cmd.flat);
            let hidden = decoded.as_deref().is_some_and(downloads_and_runs);
            let developer = interactive && ptool != "explorer" && DEVELOPER_INSTALLERS.iter().any(|d| cmd.flat.contains(d));
            if (direct || hidden) && !developer {
                let a = alert(&B19, true, p.pid, target, shown(if hidden { "PowerShell decoded a hidden command that downloads code and runs it." } else { "PowerShell downloads code and runs it." }));
                self.keep(&mut out, a, &family, &tool);
            } else if let Some(d) = &decoded {
                let layered = d.contains("frombase64string") && (words(d).any(|w| w == "iex") || d.contains("load"));
                if origin.class == Class::Risky || ptool == "explorer" || origin.scheduled_script || origin.tool == "svchost" || layered {
                    let a = alert(&B19, true, p.pid, target, format!("PowerShell ran a scrambled (encoded) command. Decoded: {}", d.chars().take(300).collect::<String>()));
                    self.keep(&mut out, a, &family, &tool);
                }
            }
        }

        let run_box_tools = ["powershell", "pwsh", "cmd", "mshta", "msiexec", "rundll32", "regsvr32", "wscript", "cscript", "certutil", "bitsadmin", "curl", "finger", "forfiles"];
        let headless_console = tool == "conhost" && cmd.has("--headless");
        if ptool == "explorer" && (run_box_tools.contains(&tool.as_str()) || headless_console) {
            let reaches_out = has_url(&cmd.flat) || has_ip_with_port(&cmd.flat) || has_remote_share(&cmd.flat) || DOWNLOADS.iter().any(|d| cmd.flat.contains(d));
            if reaches_out {
                let a = alert(&B20, true, p.pid, target, shown("A command that reaches out to the internet was run from the Run box or Explorer."));
                self.keep(&mut out, a, &family, &tool);
            }
        }

        let b21 = match tool.as_str() {
            "certutil" => {
                (cmd.any(&["-urlcache", "-verifyctl", "-url "]) && has_url(&cmd.flat))
                    || (cmd.any(&["-decode", "-decodehex"]) && (places::is_risky_dir(&cmd.flat) || [".exe", ".dll", ".ps1", ".vbs", ".js", ".hta", ".bat", ".cmd", ".scr"].iter().any(|e| cmd.flat.contains(e))))
            }
            "bitsadmin" => (cmd.any(&["/transfer", "/addfile", "/download"]) && has_url(&cmd.flat) && places::is_risky_dir(&cmd.flat)) || cmd.has("/setnotifycmdline"),
            "finger" => !interactive && words(&cmd.flat).any(|w| w.contains('@')),
            _ => false,
        };
        if b21 {
            let a = alert(&B21, true, p.pid, target, shown(&format!("{} is being used to fetch or unpack a file.", p.name)));
            self.keep(&mut out, a, &family, &tool);
        }

        let b22 = match tool.as_str() {
            "mshta" => has_url(&cmd.flat) || cmd.has("javascript:") || cmd.has("vbscript:") || has_remote_share(&cmd.flat),
            "rundll32" => cmd.has("javascript:") || (cmd.has("mshtml") && (cmd.has("runhtmlapplication") || cmd.has("#135"))) || unsigned_dll_in_user_folder(cx, &cmd, ','),
            "regsvr32" => (cmd.has("/i:") && (has_url(&cmd.flat) || cmd.flat.contains(r"\\"))) || cmd.has("scrobj.dll") || unsigned_dll_in_user_folder(cx, &cmd, ' '),
            "wmic" => (cmd.has("/format:") && (has_url(&cmd.flat) || (cmd.flat.contains(".xsl") && places::is_risky_dir(&cmd.flat)))) || (cmd.has("process call create") && !interactive),
            _ => false,
        };
        if b22 && origin.class != Class::Installer {
            let a = alert(&B22, true, p.pid, target, shown(&format!("{} is running script code or an unsigned file.", p.name)));
            self.keep(&mut out, a, &family, &tool);
        }
        out
    }

    pub fn file(&mut self, op: FileOp, pid: u32, path: &str, from: Option<&str>, cx: &mut Ctx<'_>) -> Vec<Alert> {
        let mut out = Vec::new();
        let writer = cx.procs.get(pid).cloned();
        let family = family_of(writer.as_ref(), pid);
        let lower = path.to_lowercase();
        let name = file_name(&lower).to_owned();
        let ext = extension(&lower);
        self.created.retain(|c| c.at.elapsed() < Duration::from_secs(600));

        match op {
            FileOp::Created => {
                let runnable = RUNNABLE_FILES.iter().any(|e| lower.ends_with(e));
                if runnable || places::is_user_content(&lower) {
                    let risky = runnable && places::is_risky_dir(&lower) && chain(cx, writer.as_ref()).class == Class::Risky;
                    if self.created.len() >= RECENT_CREATIONS {
                        self.created.pop_front();
                    }
                    self.created.push_back(Created { at: Instant::now(), family: family.clone(), path: lower.clone(), risky });
                }
                self.ransom_note(&mut out, pid, path, &name, &ext, &family, cx, writer.as_ref());
                if places::is_startup_folder(&lower) {
                    self.startup_file(&mut out, pid, path, &family, cx, writer.as_ref(), runnable);
                }
                if places::is_task_folder(&lower) {
                    self.task_file(&mut out, pid, path, &family, cx, writer.as_ref());
                }
                if BROWSER_SECRETS.contains(&name.as_str()) && !PROFILE_TREES.iter().any(|t| lower.contains(t)) {
                    let c = chain(cx, writer.as_ref());
                    let tool = tool_name(file_name(&writer.as_ref().map(|w| w.path.clone()).unwrap_or_default()));
                    let writer_untrusted = writer.as_ref().is_some_and(|w| cx.trusts.untrusted(&w.path));
                    if !BROWSERS.contains(&tool.as_str()) && (writer_untrusted || SCRIPT_HOSTS.contains(&tool.as_str()) || PROXIES.contains(&tool.as_str()) || c.class == Class::Risky) {
                        let a = alert(&B12, c.class != Class::Interactive, pid, path, format!("A copy of the browser file \"{}\" was made in {}.", file_name(path), parent_folder(path)));
                        self.keep(&mut out, a, &family, &name);
                    }
                }
                let dump = (name.starts_with("lsass") && name.ends_with(".dmp"))
                    || (["sam", "security", "system"].iter().any(|h| name == *h || [".hiv", ".save", ".sav", ".bak"].iter().any(|e| name == format!("{h}{e}"))) && !lower.contains(r"\system32\config\"));
                let crash_reporter = writer.as_ref().is_some_and(|w| matches!(tool_name(&w.name).as_str(), "werfault" | "werfaultsecure" | "msmpeng" | "mpcmdrun" | "svchost"));
                if dump && !crash_reporter {
                    let a = alert(&B14, true, pid, path, format!("A copy of Windows' password data was saved as {path}."));
                    self.keep(&mut out, a, &family, &name);
                }
            }
            FileOp::Deleted => {
                let copied_then_deleted = self.created.iter().any(|c| {
                    c.family == family && c.at.elapsed() < Duration::from_secs(10) && c.path.len() > lower.len() && c.path.starts_with(&lower) && suffix_marks_encryption(&c.path[lower.len()..])
                });
                if copied_then_deleted && places::is_user_content(&lower) && !places::is_bulk_rename_zone(&lower) {
                    self.mass_rename(&mut out, pid, path, &family, cx, writer.as_ref());
                }
            }
            FileOp::Renamed => {
                if let Some(old) = from {
                    let old_lower = old.to_lowercase();
                    if qualifies_as_encryption(&old_lower, &lower) && places::is_user_content(&lower) && !places::is_bulk_rename_zone(&lower) {
                        self.mass_rename(&mut out, pid, path, &family, cx, writer.as_ref());
                    }
                }
            }
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn ransom_note(&mut self, out: &mut Vec<Alert>, pid: u32, path: &str, name: &str, ext: &str, family: &str, cx: &mut Ctx<'_>, writer: Option<&Proc>) {
        if !NOTE_EXTENSIONS.contains(&ext) || ext == "md" {
            return;
        }
        let squashed: String = name.chars().filter(|c| !matches!(c, ' ' | '_' | '-')).collect();
        let tier_a = RANSOM_WORDS.iter().any(|w| squashed.contains(w)) || KNOWN_NOTES.contains(&name) || name.starts_with("ryukreadme") || (name.starts_with("!!!read_me") && name.ends_with("!!!.txt"));
        let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
        let tier_b = GENERIC_NOTES.contains(&stem);
        if !tier_a && !tier_b {
            return;
        }
        let lower = path.to_lowercase();
        let root = lower.len() <= 3 + name.len();
        if !(places::is_user_content(&lower) || root) || places::is_bulk_rename_zone(&lower) {
            return;
        }
        let window = if tier_a { Duration::from_secs(120) } else { Duration::from_secs(60) };
        let entry = self.notes.entry((family.to_owned(), name.to_owned())).or_insert_with(|| (Instant::now(), HashSet::new()));
        if entry.0.elapsed() > window {
            *entry = (Instant::now(), HashSet::new());
        }
        entry.1.insert(parent_folder(&lower).to_owned());
        let folders = entry.1.len();
        let recent_renames = self.families.get(family).map_or(0, |f| f.renames.iter().filter(|(t, _)| t.elapsed() < Duration::from_secs(600)).count());
        let trusted = writer.is_some_and(|w| cx.trusts.of(&w.path).signed && !cx.trusts.untrusted(&w.path));
        let fire = (tier_a && folders >= 3) || (tier_b && folders >= 10 && !trusted) || recent_renames >= 5;
        if fire {
            let c = chain(cx, writer);
            if c.class == Class::Installer || (trusted && c.class != Class::Risky && recent_renames < 5) {
                return;
            }
            let mut a = alert(&B03, true, pid, path, format!("\"{}\" was written into {folders} folders.", file_name(path)));
            a.stop = true;
            self.keep(out, a, family, name);
        }
    }

    fn mass_rename(&mut self, out: &mut Vec<Alert>, pid: u32, path: &str, family: &str, cx: &mut Ctx<'_>, writer: Option<&Proc>) {
        let folder = parent_folder(&path.to_lowercase()).to_owned();
        let f = self.families.entry(family.to_owned()).or_default();
        f.renames.push_back((Instant::now(), folder));
        while f.renames.front().is_some_and(|(t, _)| t.elapsed() > Duration::from_secs(1800)) || f.renames.len() > 5_000 {
            f.renames.pop_front();
        }
        let recent: Vec<&String> = f.renames.iter().filter(|(t, _)| t.elapsed() < Duration::from_secs(30)).map(|(_, d)| d).collect();
        let folders: HashSet<&String> = recent.iter().copied().collect();
        let busiest = folders.iter().map(|d| recent.iter().filter(|x| **x == *d).count()).max().unwrap_or(0);
        let total = f.renames.len();
        let reason = if recent.len() >= 20 && folders.len() >= 2 {
            format!("{} files renamed in 30 seconds across {} folders", recent.len(), folders.len())
        } else if busiest >= 50 {
            format!("{busiest} files in one folder renamed in 30 seconds")
        } else if total >= 100 {
            format!("{total} files renamed in 30 minutes")
        } else {
            return;
        };
        let c = chain(cx, writer);
        let tool = writer.map(|w| tool_name(&w.name)).unwrap_or_default();
        let malicious = c.class == Class::Risky || SCRIPT_HOSTS.contains(&tool.as_str()) || PROXIES.contains(&tool.as_str());
        let mut a = alert(&B02, malicious, pid, path, format!("{reason}, the latest to {}.", file_name(path)));
        a.stop = malicious;
        self.keep(out, a, family, "");
    }

    #[allow(clippy::too_many_arguments)]
    fn startup_file(&mut self, out: &mut Vec<Alert>, pid: u32, path: &str, family: &str, cx: &mut Ctx<'_>, writer: Option<&Proc>, runnable: bool) {
        let tool = writer.map(|w| tool_name(&w.name)).unwrap_or_default();
        if tool == "explorer" {
            return;
        }
        let c = chain(cx, writer);
        if c.class == Class::Installer || c.class == Class::System {
            return;
        }
        let editor = writer.is_some_and(|w| cx.trusts.of(&w.path).signed) && !SCRIPT_HOSTS.contains(&tool.as_str()) && !PROXIES.contains(&tool.as_str());
        if runnable && !editor && c.risky_origin {
            let a = alert(&B08, true, pid, path, format!("{} was placed in the Startup folder by {}.", file_name(path), c.tool));
            self.keep(out, a, family, &path.to_lowercase());
        } else if writer.is_some_and(|w| cx.trusts.untrusted(&w.path)) {
            let a = alert(&B07, false, pid, path, format!("{} was placed in the Startup folder.", file_name(path)));
            out.extend(self.admit(a, family, "startup", Duration::from_secs(86_400)));
        }
    }

    fn task_file(&mut self, out: &mut Vec<Alert>, pid: u32, path: &str, family: &str, cx: &mut Ctx<'_>, writer: Option<&Proc>) {
        let scheduler = writer.is_some_and(|w| tool_name(&w.name) == "svchost" && is_system32(&w.path));
        let c = chain(cx, writer);
        if c.class == Class::System && !scheduler {
            return;
        }
        if !scheduler && c.class != Class::Installer {
            let a = alert(&B11, true, pid, path, format!("The task file {} was written directly, not through the Task Scheduler.", file_name(path)));
            self.keep(out, a, family, &path.to_lowercase());
            return;
        }
        let Some(action) = task_action(path) else { return };
        if let Some(why) = suspect_target(cx, &action) {
            let a = alert(&B11, c.class != Class::Interactive, pid, path, format!("The scheduled task {} was created and {why}.", file_name(path)));
            self.keep(out, a, family, &path.to_lowercase());
        }
    }

    pub fn registry(&mut self, pid: u32, key: &str, value: &str, data: &str, cx: &mut Ctx<'_>) -> Vec<Alert> {
        let mut out = Vec::new();
        let Some(rel) = registry::relative(key) else { return out };
        let value = value.to_lowercase();
        let writer = cx.procs.get(pid).cloned();
        let family = family_of(writer.as_ref(), pid);
        let c = chain(cx, writer.as_ref());
        let tool = writer.as_ref().map(|w| if w.path.is_empty() { tool_name(&w.name) } else { cx.trusts.tool(&w.path) }).unwrap_or_default();
        if c.class == Class::System || SECURITY_SELF.contains(&tool.as_str()) || pid == std::process::id() {
            return out;
        }
        let place = format!(r"{key}\{}", if value.is_empty() { "(Default)" } else { &value });
        let target = crate::context::program_of(data, None).unwrap_or_default();
        let at = |what: &str| format!("{what} {place} = {data}");
        let writer_untrusted = writer.as_ref().is_some_and(|w| cx.trusts.untrusted(&w.path));

        if rel.starts_with(r"system\currentcontrolset\control\safeboot\minimal\") || rel.starts_with(r"system\currentcontrolset\control\safeboot\network\") {
            if (writer_untrusted || c.class == Class::Risky) && c.class != Class::Installer {
                let a = alert(&B04, c.class != Class::Interactive, pid, &target, at("A program was set to run in Safe Mode:"));
                self.keep(&mut out, a, &family, &rel);
            }
        } else if rel.starts_with(r"software\policies\microsoft\windows nt\systemrestore") && matches!(value.as_str(), "disablesr" | "disableconfig") {
            let a = alert(&B04, c.class != Class::Interactive, pid, &target, at("System Restore was switched off:"));
            self.keep(&mut out, a, &family, &rel);
        }

        let defender = rel.starts_with(r"software\policies\microsoft\windows defender")
            && (matches!(value.as_str(), "disableantispyware" | "disableantivirus") || (rel.contains(r"\real-time protection") && value.starts_with("disable")) || rel.contains(r"\exclusions\"));
        let security_start = value == "start" && rel.strip_prefix(r"system\currentcontrolset\services\").is_some_and(|s| SECURITY_SERVICES.contains(&s));
        let uac_off = rel == r"software\microsoft\windows\currentversion\policies\system" && value == "enablelua" && registry::read_dword(key, "EnableLUA") == Some(0);
        if (defender || security_start || uac_off) && c.class != Class::Installer {
            let a = alert(&B05, c.class != Class::Interactive, pid, &target, at("A protection setting was changed:"));
            self.keep(&mut out, a, &family, &rel);
        }

        if rel == r"system\currentcontrolset\services\eventlog" && value == "start" {
            let a = alert(&B06, c.class == Class::Risky, pid, &target, at("The event log service's start setting was changed:"));
            self.keep(&mut out, a, &family, &rel);
        }

        let run_spot = is_run_spot(&rel, &value);
        let hook_spot = is_hook_spot(&rel, &value);
        let task_spot = rel.starts_with(r"software\microsoft\windows nt\currentversion\schedule\taskcache\");
        if (run_spot || hook_spot || task_spot) && (c.risky_origin || OFFICE.contains(&tool.as_str()) || BROWSERS.contains(&tool.as_str())) && c.class != Class::Installer {
            let own_helper = BROWSERS.contains(&tool.as_str()) && !target.is_empty() && {
                let (w, t) = (writer.as_ref().map(|w| cx.trusts.of(&w.path)).unwrap_or_default(), cx.trusts.of(&target));
                t.signed && !w.signer.is_empty() && w.signer == t.signer
            };
            if !own_helper {
                let a = alert(&B08, true, pid, &target, at(&format!("{} set something to start automatically:", c.tool)));
                self.keep(&mut out, a, &family, &rel);
                return out;
            }
        }
        if run_spot && tool != "explorer" && c.class != Class::Installer && (writer_untrusted || c.class == Class::Risky) {
            let mut a = alert(&B07, false, pid, &target, at("Added to startup:"));
            if !target.is_empty() && (places::is_risky_dir(&target) || cx.trusts.untrusted(&target)) {
                a.evidence.push_str(" The program it starts is unsigned or sits in a user folder.");
            }
            out.extend(self.admit(a, &family, "run", Duration::from_secs(86_400)));
        }
        if hook_spot && c.class != Class::Installer {
            let microsoft_tool = writer.as_ref().is_some_and(|w| cx.trusts.of(&w.path).microsoft) && c.class != Class::Risky;
            if !microsoft_tool {
                let a = alert(&B09, c.class == Class::Risky, pid, &target, at("A hook that runs code at sign-in or program start was set:"));
                self.keep(&mut out, a, &family, &rel);
            }
        }

        let service = rel.strip_prefix(r"system\currentcontrolset\services\").map(|s| s.split('\\').collect::<Vec<_>>());
        if let Some(parts) = service {
            let launch = (parts.len() == 1 && matches!(value.as_str(), "imagepath" | "failurecommand")) || (parts.len() == 2 && parts[1] == "parameters" && value == "servicedll");
            if launch {
                let via_scm = tool == "services";
                if let Some(why) = suspect_target(cx, data) {
                    let a = alert(&B10, true, pid, &target, format!("The service {} was set up and {why}.", parts[0]));
                    self.keep(&mut out, a, &family, &rel);
                } else if !via_scm && c.class != Class::Installer && writer_untrusted {
                    let a = alert(&B10, true, pid, &target, at("A service was written straight into the registry, bypassing Windows' service manager:"));
                    self.keep(&mut out, a, &family, &rel);
                }
            }
        }

        if task_spot && !(tool == "svchost" && writer.as_ref().is_some_and(|w| is_system32(&w.path))) && c.class != Class::Installer {
            let a = alert(&B11, true, pid, &target, at("A scheduled task was written straight into the registry:"));
            self.keep(&mut out, a, &family, &rel);
        }
        out
    }

    /// Remembers what the scanner flagged, so programs and their children count as untrusted.
    pub fn flagged(&mut self, path: &str, cx: &mut Ctx<'_>) {
        cx.trusts.flag(path);
    }

    pub fn exited(&mut self, _pid: u32) {}

    /// A program other than BTA rewrote BTA's settings file, the way malware switches security
    /// software off. The service ignores what that does to protection; this says who tried.
    pub fn settings_tampered(&mut self, pid: u32, cx: &mut Ctx<'_>) -> Vec<Alert> {
        let p = cx.procs.get(pid).cloned();
        let c = chain(cx, p.as_ref());
        let name = p.as_ref().map(|p| p.name.clone()).unwrap_or_else(|| format!("PID {pid}"));
        let malicious = c.class == Class::Risky;
        let evidence = format!("{name} rewrote BTA's settings file, which only the BTA app changes. It can't switch protection off that way: the service keeps its own copy.");
        let mut a = alert(&B05, malicious, pid, &p.map(|p| p.path).unwrap_or_default(), evidence);
        a.stop = malicious;
        let mut out = Vec::new();
        self.keep(&mut out, a, &family_of(c.actor.as_ref(), pid), "settings");
        out
    }

    /// Judges what a program did to a bait file. Scrambling or encrypting one is an attack
    /// whoever did it. Deleting, moving or renaming one is what people and their tools do,
    /// so it only counts from other programs, and only at the second bait file in two minutes
    /// or alongside another warning about the same program. `what` names the file type.
    pub fn bait(&mut self, touch: &Touch, pid: u32, what: &str, test: bool, cx: &mut Ctx<'_>) -> BaitCall {
        let p = cx.procs.get(pid).cloned();
        let c = chain(cx, p.as_ref());
        let name = p.as_ref().map(|p| p.name.clone()).filter(|n| !n.is_empty()).unwrap_or_else(|| "An unknown program".into());
        let family = family_of(c.actor.as_ref(), pid);
        let tool = c.tool.as_str();
        let by_user = c.class == Class::Interactive || KEEPERS.contains(&tool) || OFFICE.contains(&tool) || EDITORS.contains(&tool);
        let routine = by_user || matches!(c.class, Class::System | Class::Installer);
        let ext = |to: &str| extension(to);
        let quiet = BaitCall { alert: None, attack: false, by_user };
        let (malicious, evidence) = match touch {
            Touch::Scrambled => (true, format!("{name} scrambled one of BTA's bait files: it is no longer a valid {what}.")),
            Touch::Encrypted => (true, format!("One of BTA's bait files was encrypted with Windows' file encryption (EFS), which ransomware uses to slip past security tools. The last program at work beside it: {name}.")),
            Touch::Marked(to) if !by_user => (true, format!("{name} renamed one of BTA's bait files to end in \".{}\", the way ransomware marks files it has encrypted.", ext(to))),
            Touch::Replaced if !by_user && p.is_some() => (true, format!("{name} wrote a new file beside one of BTA's bait files and then deleted the bait, the way ransomware replaces files with encrypted copies.")),
            _ if routine || p.is_none() => return quiet,
            _ => {
                let strikes = self.bait_strikes.entry(family.clone()).or_default();
                strikes.retain(|t| t.elapsed() < BAIT_STRIKES);
                strikes.push(Instant::now());
                let n = strikes.len();
                if n >= 2 {
                    (true, format!("{name} deleted, moved or renamed {n} of BTA's bait files within two minutes."))
                } else if c.class == Class::Risky {
                    (false, format!("{name} deleted, moved or renamed one of BTA's bait files."))
                } else {
                    return quiet;
                }
            }
        };
        let path = p.as_ref().map(|p| p.path.clone()).unwrap_or_default();
        let evidence = if test { format!("{evidence} This was in BTA's shield test folder.") } else { evidence };
        let mut a = alert(&B01, malicious, pid, &path, evidence);
        a.climb = true;
        let a = self.admit(a, &family, if malicious { "attack" } else { "suspect" }, QUIET_FOR).map(|mut a| {
            a.stop = a.severity == "malicious" && p.is_some();
            a
        });
        let attack = malicious || a.as_ref().is_some_and(|a| a.severity == "malicious");
        BaitCall { alert: a, attack, by_user: false }
    }

    pub fn tick(&mut self) {
        self.fired.retain(|_, t| t.elapsed() < Duration::from_secs(86_400));
        self.notes.retain(|_, (t, _)| t.elapsed() < Duration::from_secs(600));
        self.bait_strikes.retain(|_, s| s.last().is_some_and(|t| t.elapsed() < BAIT_STRIKES));
        self.families.retain(|_, f| !f.renames.is_empty() || !f.suspicions.is_empty());
        for f in self.families.values_mut() {
            f.suspicions.retain(|(_, t)| t.elapsed() < CORRELATION);
            while f.renames.front().is_some_and(|(t, _)| t.elapsed() > Duration::from_secs(1800)) {
                f.renames.pop_front();
            }
        }
    }
}

fn small_maxsize(flat: &str) -> bool {
    let Some(at) = flat.find("/maxsize=").or_else(|| flat.find("-maxsize=")) else { return false };
    let value: String = flat[at + 9..].chars().take_while(|c| !c.is_whitespace()).collect();
    let digits: String = value.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let Ok(n) = digits.parse::<f64>() else { return false };
    let unit = value[digits.len()..].trim();
    let bytes = match unit {
        "kb" => n * 1e3,
        "mb" => n * 1e6,
        "gb" => n * 1e9,
        "tb" => n * 1e12,
        "" => n,
        _ => return false,
    };
    bytes <= 1.074e9
}

fn defender_tampering(text: &str) -> bool {
    let switches = ["-disablerealtimemonitoring", "-disablebehaviormonitoring", "-disableioavprotection", "-disablescriptscanning", "-disableintrusionpreventionsystem", "-disableblockatfirstseen"];
    let switched_off = text.contains("set-mppreference")
        && switches.iter().any(|s| text.find(s).is_some_and(|i| text[i + s.len()..].trim_start().starts_with(['$', '1', 't']) && !text[i + s.len()..].trim_start().starts_with("$false")));
    let excluded = text.contains("add-mppreference") && {
        let broad_path = slash_value(text, "-exclusionpath").is_some_and(|v| {
            let v = v.trim_matches('\'').trim_end_matches('\\');
            v.len() <= 2 || v.matches('\\').count() <= 2 && v.contains(r"\users\") || places::is_risky_dir(&format!("{v}\\"))
        });
        let risky_ext = slash_value(text, "-exclusionextension").is_some_and(|v| ["exe", "dll", "ps1", "bat", "cmd", "vbs", "js", "scr", "hta"].iter().any(|e| words(&v).any(|w| w.trim_start_matches('.') == *e)));
        let risky_proc = slash_value(text, "-exclusionprocess").is_some_and(|v| SCRIPT_HOSTS.iter().chain(PROXIES).any(|t| v.contains(t)) || places::is_risky_dir(&v));
        broad_path || risky_ext || risky_proc
    };
    switched_off || excluded
}

fn suffix_marks_encryption(suffix: &str) -> bool {
    suffix.starts_with(['.', '[', '_', '-', '{', '(']) && !BENIGN_SUFFIXES.contains(&suffix)
}

/// A rename that looks like ransomware marking an encrypted file.
pub fn qualifies_as_encryption(old: &str, new: &str) -> bool {
    let old_ext = extension(old);
    if TEMPORARY_EXTENSIONS.contains(&old_ext.as_str()) || file_name(old).starts_with("~$") || old == new {
        return false;
    }
    let (old_name, new_name) = (file_name(old), file_name(new));
    if let Some(suffix) = new_name.strip_prefix(old_name) {
        return suffix_marks_encryption(suffix);
    }
    let new_ext = extension(new);
    !new_ext.is_empty() && new_ext != old_ext && !KNOWN_EXTENSIONS.contains(&new_ext.as_str()) && !TEMPORARY_EXTENSIONS.contains(&new_ext.as_str())
}

fn tool_of(cx: &mut Ctx<'_>, p: &Proc) -> String {
    if p.path.is_empty() { tool_name(&p.name) } else { cx.trusts.tool(&p.path) }
}

/// A program started by a Windows tool that raises itself to administrator without the
/// permission prompt, which it doesn't start on its own, or by an elevated COM helper. The
/// alert goes to the program that set the trick up when that is known and not the user's
/// own shell, so pausing it also pauses everything after it. Returns the family to group by.
fn uac_bypass(p: &Proc, broker: Option<&Proc>, cx: &mut Ctx<'_>) -> Option<(Alert, String)> {
    let broker = broker?;
    let (tool, btool) = (tool_of(cx, p), tool_of(cx, broker));
    if ALWAYS_FINE.contains(&tool.as_str()) {
        return None;
    }
    let how = match AUTO_ELEVATE.iter().find(|(name, _)| *name == btool).filter(|_| is_system32(&broker.path)) {
        Some((_, own)) if own.contains(&tool.as_str()) => return None,
        Some(_) => format!("{} started {} with administrator rights, skipping Windows' permission prompt.", broker.name, p.name),
        None if btool == "dllhost" && ELEVATED_COM.iter().any(|c| broker.cmd.to_lowercase().contains(c)) => {
            format!("{} was started with administrator rights by a Windows COM helper that skips the permission prompt.", p.name)
        }
        None => return None,
    };
    let requester = parent_of(cx.procs, broker).cloned().filter(|r| {
        let t = tool_of(cx, r);
        !INTERACTIVE.contains(&t.as_str()) && (SCRIPT_HOSTS.contains(&t.as_str()) || PROXIES.contains(&t.as_str()) || cx.trusts.untrusted(&r.path))
    });
    let (target, who) = match &requester {
        Some(r) => (r, format!(" {} set it up and started {}.", r.name, broker.name)),
        None => (p, String::new()),
    };
    let mut a = alert(&B23, true, target.pid, &target.path, format!("{how}{who} Command: {}", p.cmd));
    a.stop = true;
    Some((a, family_of(Some(target), target.pid)))
}

fn is_run_spot(rel: &str, value: &str) -> bool {
    const KEYS: &[&str] = &[
        r"software\microsoft\windows\currentversion\run",
        r"software\microsoft\windows\currentversion\runonce",
        r"software\microsoft\windows\currentversion\policies\explorer\run",
        r"software\wow6432node\microsoft\windows\currentversion\run",
        r"software\wow6432node\microsoft\windows\currentversion\runonce",
    ];
    KEYS.contains(&rel)
        || rel.starts_with(r"software\microsoft\windows\currentversion\runonceex\")
        || (rel == r"software\microsoft\windows nt\currentversion\windows" && matches!(value, "load" | "run"))
        || ((rel.ends_with(r"explorer\shell folders") || rel.ends_with(r"explorer\user shell folders")) && matches!(value, "startup" | "common startup"))
        || (rel.starts_with(r"software\microsoft\active setup\installed components\") && value == "stubpath")
}

fn is_hook_spot(rel: &str, value: &str) -> bool {
    let under = |prefix: &str| rel.strip_prefix(prefix).is_some_and(|r| !r.is_empty() && !r.contains('\\'));
    (rel == r"software\microsoft\windows nt\currentversion\winlogon" && matches!(value, "shell" | "userinit" | "taskman" | "appsetup"))
        || rel.starts_with(r"software\microsoft\windows nt\currentversion\winlogon\notify\")
        || (under(r"software\microsoft\windows nt\currentversion\image file execution options\") && matches!(value, "debugger" | "globalflag" | "verifierdlls"))
        || (under(r"software\microsoft\windows nt\currentversion\silentprocessexit\") && matches!(value, "monitorprocess" | "reportingmode"))
        || (rel == r"software\microsoft\windows nt\currentversion\windows" && matches!(value, "appinit_dlls" | "loadappinit_dlls"))
        || rel == r"system\currentcontrolset\control\session manager\appcertdlls"
        || (rel == r"system\currentcontrolset\control\session manager" && value == "bootexecute")
        || (rel == r"system\currentcontrolset\control\lsa" && matches!(value, "security packages" | "authentication packages" | "notification packages"))
        || (rel == r"system\currentcontrolset\control\lsa\osconfig" && value == "security packages")
        || rel == r"software\microsoft\netsh"
        || (rel == r"software\microsoft\command processor" && value == "autorun")
}

/// The command a scheduled task's definition runs: its first Exec action with arguments.
fn task_action(path: &str) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let text = if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    };
    let element = |name: &str| {
        let open = format!("<{name}>");
        let start = text.find(&open)? + open.len();
        let end = text[start..].find(&format!("</{name}>"))? + start;
        Some(text[start..end].replace("&quot;", "\"").replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">"))
    };
    let command = element("Command")?;
    Some(match element("Arguments") {
        Some(args) => format!("\"{command}\" {args}"),
        None => command,
    })
}

fn unsigned_dll_in_user_folder(cx: &mut Ctx<'_>, cmd: &Cmd, separator: char) -> bool {
    let (_, args) = crate::context::split_command(&cmd.raw);
    args.split_whitespace().filter(|t| !t.starts_with(['/', '-'])).any(|t| {
        let dll = t.split(separator).next().unwrap_or(t).trim_matches('\'');
        dll.to_lowercase().ends_with(".dll") && places::is_risky_dir(dll) && cx.trusts.untrusted(dll)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::procs::Birth;

    /// A sample from tests/fixtures/attacks.txt, read when the test runs.
    fn sample(name: &str) -> String {
        let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/attacks.txt")).unwrap_or_default();
        text.lines().find_map(|l| l.split_once('\t').filter(|(k, _)| *k == name).map(|(_, v)| v.to_owned())).unwrap_or_else(|| panic!("missing sample {name}"))
    }

    fn windows(name: &str) -> String {
        format!(r"{}\{name}", std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
    }

    fn sys(name: &str) -> String {
        format!(r"{}\System32\{name}", std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
    }

    fn table(chain: &[(u32, &str, &str)]) -> Procs {
        let mut procs = Procs::new();
        let mut ppid = 0;
        for (i, (pid, path, cmd)) in chain.iter().enumerate() {
            procs.born(Birth { pid: *pid, ppid, path: (*path).into(), cmd: (*cmd).into(), time: 1_000 + i as u64, ..Default::default() });
            ppid = *pid;
        }
        procs
    }

    fn fire(chain: &[(u32, &str, &str)]) -> Vec<(&'static str, &'static str)> {
        let procs = table(chain);
        let mut trusts = Trusts::default();
        let mut rules = Rules::new();
        let last = chain.last().map(|c| c.0).unwrap_or_default();
        let p = procs.get(last).cloned().unwrap_or_default();
        rules.started(&p, &mut Ctx { procs: &procs, trusts: &mut trusts }).iter().map(|a| (a.id, a.severity)).collect()
    }

    #[test]
    fn taking_admin_rights_through_an_auto_elevating_tool() {
        let dropper = r"C:\Users\Ann\Downloads\invoice-viewer.exe";
        let hits = fire(&[(970_001, &windows("explorer.exe"), "explorer.exe"), (970_002, dropper, "invoice-viewer.exe"), (970_003, &sys("fodhelper.exe"), "fodhelper.exe"), (970_004, &sys("cmd.exe"), "cmd /c start payload.exe")]);
        assert!(hits.contains(&("BTA-B23", "malicious")), "{hits:?}");
        let com = fire(&[(971_001, &sys("svchost.exe"), "svchost.exe -k DcomLaunch"), (971_002, &sys("dllhost.exe"), r"C:\Windows\system32\DllHost.exe /Processid:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}"), (971_003, &sys(r"WindowsPowerShell\v1.0\powershell.exe"), "powershell -w hidden")]);
        assert!(com.contains(&("BTA-B23", "malicious")), "{com:?}");
    }

    #[test]
    fn auto_elevating_tools_doing_their_own_job_are_fine() {
        let console = fire(&[(972_001, &windows("explorer.exe"), "explorer.exe"), (972_002, &sys("eventvwr.exe"), "eventvwr.exe"), (972_003, &sys("mmc.exe"), r"mmc.exe eventvwr.msc")]);
        assert!(!console.iter().any(|h| h.0 == "BTA-B23"), "{console:?}");
        let crash = fire(&[(973_001, &windows("explorer.exe"), "explorer.exe"), (973_002, &sys("fodhelper.exe"), "fodhelper.exe"), (973_003, &sys("WerFault.exe"), "WerFault.exe -u -p 973002")]);
        assert!(!crash.iter().any(|h| h.0 == "BTA-B23"), "{crash:?}");
        let copied = fire(&[(974_001, &windows("explorer.exe"), "explorer.exe"), (974_002, r"C:\Users\Ann\fodhelper.exe", "fodhelper.exe"), (974_003, &sys("cmd.exe"), "cmd")]);
        assert!(!copied.iter().any(|h| h.0 == "BTA-B23"), "a copy outside System32 doesn't raise itself: {copied:?}");
    }

    #[test]
    fn office_starting_powershell_is_malicious() {
        let word = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE";
        let hits = fire(&[(910_001, &windows("explorer.exe"), "explorer.exe"), (910_002, word, "WINWORD.EXE /n invoice.docm"), (910_003, &sys(r"WindowsPowerShell\v1.0\powershell.exe"), &sample("office_child"))]);
        assert!(hits.contains(&("BTA-B15", "malicious")), "{hits:?}");
    }

    #[test]
    fn download_and_run_powershell_is_caught_also_when_encoded() {
        let ps = sys(r"WindowsPowerShell\v1.0\powershell.exe");
        let plain = fire(&[(920_001, &windows("explorer.exe"), "explorer.exe"), (920_002, &sys("cmd.exe"), "cmd"), (920_003, &ps, &sample("download_cradle"))]);
        assert!(plain.contains(&("BTA-B19", "malicious")), "{plain:?}");
        let script: Vec<u8> = sample("download_run").encode_utf16().flat_map(u16::to_le_bytes).collect();
        let b64 = encode_base64(&script);
        let hidden = fire(&[(930_001, &windows("explorer.exe"), "explorer.exe"), (930_002, &ps, &format!("powershell -NoP -eNc {b64}"))]);
        assert!(hidden.iter().any(|h| h.0 == "BTA-B19"), "{hidden:?}");
        let normal = fire(&[(940_001, &windows("explorer.exe"), "explorer.exe"), (940_002, &sys("cmd.exe"), "cmd"), (940_003, &ps, "powershell Get-ChildItem C:\\")]);
        assert!(normal.is_empty(), "{normal:?}");
    }

    #[test]
    fn destroying_backups_from_a_terminal_is_only_suspicious() {
        let hits = fire(&[(950_001, &windows("explorer.exe"), "explorer.exe"), (950_002, &sys("cmd.exe"), "cmd"), (950_003, &sys("vssadmin.exe"), &sample("shadow_delete"))]);
        assert!(hits.contains(&("BTA-B04", "suspicious")), "{hits:?}");
    }

    #[test]
    fn clickfix_from_the_run_box() {
        let hits = fire(&[(960_001, &windows("explorer.exe"), "explorer.exe"), (960_002, &sys("mshta.exe"), &sample("run_box"))]);
        assert!(hits.contains(&("BTA-B20", "malicious")) && hits.iter().any(|h| h.0 == "BTA-B22"), "{hits:?}");
    }

    #[test]
    fn recognises_encryption_renames() {
        assert!(qualifies_as_encryption(r"c:\users\a\documents\report.docx", r"c:\users\a\documents\report.docx.lockbit"));
        assert!(qualifies_as_encryption(r"c:\users\a\documents\photo.jpg", r"c:\users\a\documents\photo.x9k2q"));
        assert!(!qualifies_as_encryption(r"c:\users\a\downloads\setup.exe.crdownload", r"c:\users\a\downloads\setup.exe"));
        assert!(!qualifies_as_encryption(r"c:\users\a\documents\photo.jpg", r"c:\users\a\documents\photo.jpg.bak"));
        assert!(!qualifies_as_encryption(r"c:\users\a\documents\a.txt", r"c:\users\a\documents\b.md"));
    }

    #[test]
    fn mass_renames_by_a_script_set_off_the_ransomware_rule() {
        let ps = sys(r"WindowsPowerShell\v1.0\powershell.exe");
        let procs = table(&[(970_001, &windows("explorer.exe"), "explorer.exe"), (970_002, &ps, "powershell")]);
        let mut trusts = Trusts::default();
        let mut rules = Rules::new();
        let mut hits = Vec::new();
        for i in 0..25 {
            let folder = if i % 2 == 0 { "a" } else { "b" };
            let old = format!(r"C:\Users\Ann\Documents\{folder}\file{i}.docx");
            hits.extend(rules.file(FileOp::Renamed, 970_002, &format!("{old}.bta-locked"), Some(&old), &mut Ctx { procs: &procs, trusts: &mut trusts }));
        }
        assert_eq!(hits.iter().filter(|a| a.id == "BTA-B02").count(), 1, "{hits:?}");
        assert!(hits[0].severity == "malicious" && hits[0].stop);
    }

    #[test]
    fn ransom_notes_in_three_folders() {
        let procs = table(&[(980_001, r"C:\Users\Ann\AppData\Local\Temp\x.exe", "x.exe")]);
        let mut trusts = Trusts::default();
        let mut rules = Rules::new();
        let mut hits = Vec::new();
        for d in ["a", "b", "c"] {
            let note = format!(r"C:\Users\Ann\Documents\{d}\{}", sample("ransom_note"));
            hits.extend(rules.file(FileOp::Created, 980_001, &note, None, &mut Ctx { procs: &procs, trusts: &mut trusts }));
        }
        assert!(hits.iter().any(|a| a.id == "BTA-B03"), "{hits:?}");
    }

    #[test]
    fn registry_hooks_and_startup() {
        assert!(is_run_spot(r"software\microsoft\windows\currentversion\run", "updater"));
        assert!(is_hook_spot(r"software\microsoft\windows nt\currentversion\image file execution options\sethc.exe", "debugger"));
        assert!(!is_hook_spot(r"software\microsoft\windows nt\currentversion\image file execution options\sethc.exe\x", "debugger"));
        assert!(is_hook_spot(r"software\microsoft\command processor", "autorun"));
    }

    #[test]
    fn helpers() {
        assert!(small_maxsize(&sample("shadow_resize")) && !small_maxsize("x /maxsize=20gb"));
        assert!(has_ip_with_port("curl 10.0.0.5:8080/a") && !has_ip_with_port("version 1.2.3.4"));
        assert!(has_remote_share(r"\\evil.example@ssl\davwwwroot\a") && has_remote_share(r"\\10.1.2.3\s\a.hta"));
        assert_eq!(decode_base64("aGk=").as_deref(), Some(&b"hi"[..]));
        assert!(defender_tampering(&sample("defender_off")) && !defender_tampering(&sample("defender_on")));
        assert!(defender_tampering(&sample("defender_exclusion")));
    }

    fn encode_base64(data: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let n = chunk.iter().enumerate().fold(0u32, |acc, (i, b)| acc | (u32::from(*b) << (16 - 8 * i)));
            for i in 0..4 {
                out.push(if i <= chunk.len() { char::from(A[((n >> (18 - 6 * i)) & 63) as usize]) } else { '=' });
            }
        }
        out
    }
}
