use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub const BUILTIN_RULES: &str = include_str!("../rules/v0.yar");

/// One downloaded or imported source of threat data, as recorded in `sources\*.json`.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Source {
    pub name: String,
    pub kind: String,
    pub url: String,
    pub license: String,
    pub updated: u64,
    pub count: usize,
}

/// Rules switched off by the false-positive check, with the reason for each.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Disabled {
    pub rules: BTreeMap<String, String>,
    pub checked: Vec<String>,
    pub time: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Stats {
    pub builtin_rules: usize,
    pub external_rules: usize,
    pub failed_rules: usize,
    pub hashes: usize,
    pub disabled: usize,
    pub disabled_checked: Vec<String>,
    pub sources: Vec<Source>,
    pub data_dir: String,
}

pub struct Data {
    pub rules: yara_x::Rules,
    pub hashes: Vec<[u8; 32]>,
    pub disabled: HashSet<String>,
    pub stats: Stats,
}

/// %LOCALAPPDATA%\BTA\data: rule packs, hash lists and the switched-off list. Shared by
/// the app and bta-cli.
pub fn default_dir() -> PathBuf {
    PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into())).join("BTA").join("data")
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Option<T> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    write_atomic(path, &bytes)
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("partial");
    std::fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn files(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut list: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|d| d.filter_map(Result::ok).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case(ext))).collect())
        .unwrap_or_default();
    list.sort();
    list
}

pub(crate) fn is_rule_start(line: &str) -> bool {
    let mut words = line.split_whitespace();
    loop {
        match words.next() {
            Some("private" | "global") => continue,
            Some("rule") => return true,
            _ => return false,
        }
    }
}

/// Splits a rule file into one chunk per rule, each prefixed with the file's imports,
/// so a rule YARA-X can't compile only costs that rule instead of the whole pack.
fn rule_chunks(source: &str) -> Vec<String> {
    let mut imports = String::new();
    let mut starts = Vec::new();
    let mut offset = 0;
    for line in source.split_inclusive('\n') {
        if line.starts_with("import ") {
            imports.push_str(line);
        } else if !line.starts_with([' ', '\t']) && is_rule_start(line) {
            starts.push(offset);
        }
        offset += line.len();
    }
    starts.push(source.len());
    starts.windows(2).map(|w| format!("{imports}\n{}", &source[w[0]..w[1]])).collect()
}

pub(crate) fn parse_hashes(text: &str, into: &mut Vec<[u8; 32]>) {
    for token in text.split(|c: char| !c.is_ascii_hexdigit()).filter(|t| t.len() == 64) {
        let mut h = [0u8; 32];
        for (i, b) in h.iter_mut().enumerate() {
            *b = u8::from_str_radix(&token[i * 2..i * 2 + 2], 16).unwrap_or(0);
        }
        into.push(h);
    }
}

/// Loads every rule pack and hash list under `dir` (or only the built-in rules when
/// `dir` is None) and compiles the rules in memory. Compiled rules are never written to
/// disk: in compiled form the rules' malware strings sit side by side, and other
/// antivirus products flag such a file as malware.
pub fn load(dir: Option<&Path>) -> Data {
    let rule_files = dir.map(|d| files(&d.join("rules"), "yar")).unwrap_or_default();
    let mut compiler = yara_x::Compiler::new();
    compiler.relaxed_re_syntax(true);
    compiler.add_source(BUILTIN_RULES).expect("the built-in rules compile");
    let (mut external, mut failed) = (0, 0);
    for path in &rule_files {
        let Ok(text) = std::fs::read_to_string(path) else { continue };
        let namespace = path.file_stem().map(|s| s.to_string_lossy().replace(['-', ' ', '.'], "_")).unwrap_or_default();
        compiler.new_namespace(&namespace);
        for chunk in rule_chunks(&text) {
            match compiler.add_source(chunk.as_str()) {
                Ok(_) => external += 1,
                Err(_) => failed += 1,
            }
        }
    }
    let rules = compiler.build();

    let mut hashes = Vec::new();
    if let Some(d) = dir {
        for path in files(&d.join("hashes"), "txt") {
            if let Ok(text) = std::fs::read_to_string(&path) {
                parse_hashes(&text, &mut hashes);
            }
        }
    }
    hashes.sort_unstable();
    hashes.dedup();

    let disabled: Disabled = dir.and_then(|d| read_json(&d.join("disabled.json"))).unwrap_or_default();
    let builtin = rule_chunks(BUILTIN_RULES).len();
    let stats = Stats {
        builtin_rules: builtin,
        external_rules: external,
        failed_rules: failed,
        hashes: hashes.len(),
        disabled: disabled.rules.len(),
        disabled_checked: disabled.checked.clone(),
        sources: dir.map(|d| files(&d.join("sources"), "json").iter().filter_map(|p| read_json(p)).collect()).unwrap_or_default(),
        data_dir: dir.map(|d| d.display().to_string()).unwrap_or_default(),
    };
    Data { rules, hashes, disabled: disabled.rules.into_keys().collect(), stats }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_rules_and_keeps_imports() {
        let src = "import \"pe\"\n\nrule a { condition: true }\nprivate rule b {\n  condition: false\n}\n// rule c in a comment\nglobal private rule d { condition: true }\n";
        let chunks = rule_chunks(src);
        assert_eq!(chunks.len(), 3);
        assert!(chunks.iter().all(|c| c.starts_with("import \"pe\"")));
        assert!(chunks[1].contains("private rule b") && chunks[1].contains("// rule c"));
    }

    #[test]
    fn parses_hashes_from_any_text() {
        let mut list = Vec::new();
        parse_hashes("\"2026-12-01\",\"ab\",\"0a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a\"\n# comment", &mut list);
        assert!(list.is_empty());
        parse_hashes("first_seen,sha256\n2026,00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n", &mut list);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0][1], 0x11);
    }
}
