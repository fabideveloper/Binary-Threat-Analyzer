use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::scan::Scans;
use crate::store::{Outcome, Store, data_dir, now, random_bytes, random_id, read_json, write_json};

const MAX_SIZE: u64 = 1 << 30;

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Item {
    pub id: String,
    pub name: String,
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub rule: String,
    pub title: String,
    pub time: u64,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    #[serde(flatten)]
    item: Item,
    key: String,
}

fn dir() -> PathBuf {
    data_dir().join("Quarantine")
}

/// XOR with a random per-item key: the stored copy can't run and no scanner will
/// recognise it, which is all quarantine needs. Applying it twice restores the file.
fn transform(data: &mut [u8], key: &[u8]) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= key[i % key.len()];
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).filter_map(|i| u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()).collect()
}

fn load(id: &str) -> Result<Stored, String> {
    if !id.chars().all(|c| c.is_ascii_hexdigit()) || id.is_empty() {
        return Err("Unknown quarantine item.".into());
    }
    read_json(&dir().join(format!("{id}.json"))).ok_or_else(|| "This item is no longer in quarantine.".into())
}

fn name_of(path: &str) -> String {
    Path::new(path).file_name().map_or_else(|| path.to_owned(), |n| n.to_string_lossy().into_owned())
}

#[tauri::command]
pub fn list_quarantine() -> Vec<Item> {
    let Ok(entries) = std::fs::read_dir(dir()) else { return Vec::new() };
    let mut items: Vec<Item> = entries
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| read_json::<Stored>(&e.path()))
        .map(|s| s.item)
        .collect();
    items.sort_by(|a, b| b.time.cmp(&a.time));
    items
}

/// Only files the engine detects right now can be quarantined, so a script driving the
/// UI can't use this to make ordinary files disappear.
#[tauri::command]
pub async fn quarantine_file(path: String, store: tauri::State<'_, Store>, scans: tauri::State<'_, Scans>) -> Result<Outcome, String> {
    let verdict = scans.engine().scan_file(Path::new(&path)).verdict;
    let Some(found) = verdict.matches.iter().find(|m| m.severity != "info").cloned().filter(|_| verdict.detected()) else {
        return Err("BTA only quarantines files it detects, and this file isn't detected.".into());
    };
    let name = name_of(&path);
    if store.developer_mode() {
        let message = format!("Would quarantine {name}. Developer mode is on, so nothing was changed.");
        store.record("quarantine", format!("Simulated: quarantine {name}"), path.clone(), "warn", true, None);
        return Ok(Outcome { simulated: true, message });
    }
    let size = std::fs::metadata(&path).map_err(|e| e.to_string())?.len();
    if size > MAX_SIZE {
        return Err("Files over 1 GB can't be quarantined yet.".into());
    }
    let mut data = std::fs::read(&path).map_err(|e| format!("BTA couldn't read the file: {e}"))?;
    let sha256 = hex(&Sha256::digest(&data));
    let key = random_bytes(32);
    transform(&mut data, &key);
    let id = random_id();
    let (bin, json) = (dir().join(format!("{id}.bin")), dir().join(format!("{id}.json")));
    std::fs::create_dir_all(dir()).map_err(|e| e.to_string())?;
    std::fs::write(&bin, &data).map_err(|e| e.to_string())?;
    let item = Item { id, name: name.clone(), path: path.clone(), size, sha256, rule: found.rule, title: found.title, time: now() };
    if let Err(e) = write_json(&json, &Stored { item, key: hex(&key) }) {
        let _ = std::fs::remove_file(&bin);
        return Err(e.to_string());
    }
    if let Err(e) = std::fs::remove_file(&path) {
        let _ = std::fs::remove_file(&bin);
        let _ = std::fs::remove_file(&json);
        return Err(format!("Windows didn't let BTA move the file. It may be in use or need administrator rights. ({e})"));
    }
    store.record("quarantine", format!("Quarantined {name}"), path, "ok", false, None);
    Ok(Outcome { simulated: false, message: format!("{name} is in quarantine now.") })
}

#[tauri::command]
pub async fn restore_quarantined(id: String, store: tauri::State<'_, Store>) -> Result<Outcome, String> {
    let stored = load(&id)?;
    let item = &stored.item;
    if store.developer_mode() {
        store.record("restore", format!("Simulated: restore {}", item.name), item.path.clone(), "warn", true, None);
        return Ok(Outcome { simulated: true, message: format!("Would restore {}. Developer mode is on, so nothing was changed.", item.name) });
    }
    if Path::new(&item.path).exists() {
        return Err("A file with the same name is already there.".into());
    }
    let bin = dir().join(format!("{id}.bin"));
    let mut data = std::fs::read(&bin).map_err(|e| e.to_string())?;
    transform(&mut data, &unhex(&stored.key));
    if let Some(parent) = Path::new(&item.path).parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(&item.path, &data).map_err(|e| format!("BTA couldn't write the file back: {e}"))?;
    let _ = std::fs::remove_file(&bin);
    let _ = std::fs::remove_file(dir().join(format!("{id}.json")));
    store.record("restore", format!("Restored {}", item.name), item.path.clone(), "ok", false, None);
    Ok(Outcome { simulated: false, message: format!("{} is back in its folder.", item.name) })
}

#[tauri::command]
pub async fn delete_quarantined(id: String, store: tauri::State<'_, Store>) -> Result<Outcome, String> {
    let stored = load(&id)?;
    let item = &stored.item;
    if store.developer_mode() {
        store.record("delete", format!("Simulated: delete {}", item.name), item.path.clone(), "warn", true, None);
        return Ok(Outcome { simulated: true, message: format!("Would delete {}. Developer mode is on, so nothing was changed.", item.name) });
    }
    std::fs::remove_file(dir().join(format!("{id}.bin"))).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(dir().join(format!("{id}.json")));
    store.record("delete", format!("Deleted {}", item.name), item.path.clone(), "ok", false, None);
    Ok(Outcome { simulated: false, message: format!("{} was deleted for good.", item.name) })
}

pub fn skip_dirs() -> Vec<PathBuf> {
    vec![dir()]
}
