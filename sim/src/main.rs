//! `bta-sim`: a stand-in for ransomware, for testing BTA's shield. It scrambles the files of
//! one folder the way ransomware would, overwriting each in place and renaming it, but
//! reversibly, and only in a folder BTA set up for it: inside BTA's own `Test` folder, with a
//! marker file holding the token BTA passed on the command line.

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MARKER: &str = "bta-sim-target.txt";
const MARK: &str = ".bta-sim";
const KEY: [u8; 8] = [0xA7, 0xBC, 0xD1, 0xE8, 0x95, 0xC3, 0xF6, 0x8A];
const MAX_SIZE: u64 = 16 * 1024 * 1024;
const USAGE: &str = "usage: bta-sim --folder <folder in BTA's Test folder> --token <token> [--rate <files per second>] [--undo]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut folder, mut token, mut rate, mut undo) = (None, None, 20.0_f64, false);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--folder" => folder = it.next().map(PathBuf::from),
            "--token" => token = it.next().cloned(),
            "--rate" => rate = it.next().and_then(|r| r.parse::<f64>().ok()).filter(|r| *r > 0.0 && *r <= 1000.0).unwrap_or(rate),
            "--undo" => undo = true,
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let (Some(folder), Some(token)) = (folder, token) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let folder = match allowed(&folder, &token) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("bta-sim: {e}");
            return ExitCode::from(3);
        }
    };
    let mut files = targets(&folder, undo);
    shuffle(&mut files);
    for (i, path) in files.iter().enumerate() {
        if i > 0 {
            std::thread::sleep(Duration::from_secs_f64(1.0 / rate));
        }
        let _ = match flip(path, undo) {
            Ok(to) => writeln!(std::io::stdout(), "{}", to.display()),
            Err(e) => writeln!(std::io::stderr(), "bta-sim: {}: {e}", path.display()),
        };
    }
    ExitCode::SUCCESS
}

/// The folder, if it is one BTA prepared: inside a `BTA\Test` folder once links are
/// followed, with the marker holding this token.
fn allowed(folder: &Path, token: &str) -> Result<PathBuf, String> {
    let full = fs::canonicalize(folder).map_err(|e| format!("{}: {e}", folder.display()))?;
    if !full.display().to_string().to_lowercase().contains(r"\bta\test\") {
        return Err(format!("{} is not inside BTA's Test folder", full.display()));
    }
    let marker = fs::read_to_string(full.join(MARKER)).map_err(|_| format!("{} has no marker from BTA", full.display()))?;
    if token.len() < 16 || marker.trim() != token {
        return Err("the marker in that folder doesn't match the token".into());
    }
    Ok(full)
}

/// Plain files directly in the folder, not links, not the marker. Scrambled ones when
/// undoing, the others otherwise.
fn targets(folder: &Path, undo: bool) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(folder) else { return Vec::new() };
    entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()) && e.metadata().is_ok_and(|m| m.len() <= MAX_SIZE))
        .map(|e| e.path())
        .filter(|p| {
            let name = p.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
            name != MARKER && name.ends_with(MARK) == undo
        })
        .collect()
}

/// Ransomware rarely goes in name order, so neither does this.
fn shuffle(files: &mut [PathBuf]) {
    let mut x = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0x2545_F491, |d| d.as_nanos() as u64) | 1;
    for i in (1..files.len()).rev() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        files.swap(i, (x % (i as u64 + 1)) as usize);
    }
}

/// Scrambles a file in place and renames it, or undoes both.
fn flip(path: &Path, undo: bool) -> std::io::Result<PathBuf> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    for (i, b) in bytes.iter_mut().enumerate() {
        *b ^= KEY[i % KEY.len()];
    }
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&bytes)?;
    drop(file);
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let to = if undo { path.with_file_name(&name[..name.len() - MARK.len()]) } else { path.with_file_name(format!("{name}{MARK}")) };
    fs::rename(path, &to)?;
    Ok(to)
}
