use std::ffi::OsStr;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::data::{Source, is_rule_start, now, parse_hashes, write_atomic, write_json};

pub const YARA_FORGE_CORE: &str = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip";
const NO_WINDOW: u32 = 0x0800_0000;

/// Windows' own curl.exe and tar.exe, by full path so nothing earlier on PATH (like Git's
/// GNU tar, which can't read zip files) is picked up instead.
fn system_tool(name: &str) -> PathBuf {
    PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into())).join("System32").join(name)
}

fn run(tool: &str, args: &[&OsStr]) -> Result<(), String> {
    let out = Command::new(system_tool(tool)).args(args).creation_flags(NO_WINDOW).output().map_err(|e| format!("{tool} didn't start: {e}"))?;
    if out.status.success() { Ok(()) } else { Err(format!("{tool} failed: {}", String::from_utf8_lossy(&out.stderr).trim())) }
}

fn download(url: &str, to: &Path) -> Result<(), String> {
    run("curl.exe", &["-sS".as_ref(), "-L".as_ref(), "--fail".as_ref(), "--max-time".as_ref(), "900".as_ref(), "-o".as_ref(), to.as_os_str(), url.as_ref()])
}

fn extract(zip: &Path, into: &Path) -> Result<(), String> {
    run("tar.exe", &["-xf".as_ref(), zip.as_os_str(), "-C".as_ref(), into.as_os_str()])
}

fn find(dir: &Path, test: &dyn Fn(&Path) -> bool) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if test(&path) {
                out.push(path);
            }
        }
    }
    out
}

fn scratch(dir: &Path) -> Result<PathBuf, String> {
    let tmp = dir.join("download");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    Ok(tmp)
}

/// Downloads YARA Forge's "core" rule package (rules from many researchers, pre-filtered
/// for quality) straight from its GitHub release.
pub fn yara_forge(dir: &Path) -> Result<Source, String> {
    let tmp = scratch(dir)?;
    let zip = tmp.join("yara-forge-core.zip");
    download(YARA_FORGE_CORE, &zip)?;
    extract(&zip, &tmp)?;
    let file = find(&tmp, &|p| p.file_name().is_some_and(|n| n == "yara-rules-core.yar"))
        .into_iter()
        .next()
        .ok_or("The YARA Forge package didn't contain yara-rules-core.yar.")?;
    let text = std::fs::read_to_string(&file).map_err(|e| e.to_string())?;
    let count = text.lines().filter(|l| !l.starts_with([' ', '\t']) && is_rule_start(l)).count();
    write_atomic(&dir.join("rules").join("yara-forge-core.yar"), text.as_bytes())?;
    let source = Source {
        name: "YARA Forge core".into(),
        kind: "rules".into(),
        url: YARA_FORGE_CORE.into(),
        license: "Each rule keeps its author's license (license_url in every rule). Downloaded straight from the source, not redistributed.".into(),
        updated: now(),
        count,
    };
    write_json(&dir.join("sources").join("yara-forge-core.json"), &source)?;
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(source)
}

/// MalwareBazaar's list of recently seen malware, which needs a free abuse.ch Auth-Key.
/// The key is only sent to abuse.ch and is never written into the source record.
pub fn malwarebazaar_recent(dir: &Path, key: &str) -> Result<Source, String> {
    let key = key.trim();
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err("That abuse.ch Auth-Key doesn't look right.".into());
    }
    let tmp = scratch(dir)?;
    let file = tmp.join("malwarebazaar-recent.csv");
    download(&format!("https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv"), &file)?;
    let source = import_hashes(&file, dir, "malwarebazaar-recent", "MalwareBazaar (recent)", "https://bazaar.abuse.ch/export/", "abuse.ch terms of use")?;
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(source)
}

/// Imports every SHA-256 found in a text, CSV or zip file as a known-malware list.
pub fn import_hashes(file: &Path, dir: &Path, id: &str, name: &str, url: &str, license: &str) -> Result<Source, String> {
    let bytes = std::fs::read(file).map_err(|e| e.to_string())?;
    let mut hashes = Vec::new();
    if bytes.starts_with(b"PK") {
        let tmp = dir.join("download").join("unzipped");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
        extract(file, &tmp)?;
        for inner in find(&tmp, &|_| true) {
            parse_hashes(&String::from_utf8_lossy(&std::fs::read(&inner).unwrap_or_default()), &mut hashes);
        }
        let _ = std::fs::remove_dir_all(&tmp);
    } else {
        parse_hashes(&String::from_utf8_lossy(&bytes), &mut hashes);
    }
    hashes.sort_unstable();
    hashes.dedup();
    if hashes.is_empty() {
        return Err("No SHA-256 hashes were found in that file.".into());
    }
    let text: String = hashes.iter().map(|h| h.iter().map(|b| format!("{b:02x}")).collect::<String>() + "\n").collect();
    write_atomic(&dir.join("hashes").join(format!("{id}.txt")), text.as_bytes())?;
    let source = Source { name: name.into(), kind: "hashes".into(), url: url.into(), license: license.into(), updated: now(), count: hashes.len() };
    write_json(&dir.join("sources").join(format!("{id}.json")), &source)?;
    Ok(source)
}
