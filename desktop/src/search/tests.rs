use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bta_engine::Signature;
use serde::Deserialize;

use super::{Batch, Ctx, Item, Kind, Node, Query, Sign, Size, SizeCache, check_signatures, eval, known_folders, now_ms, run_search, run_sizes};
use super::{search_roots, walk_folders};
use crate::files;

#[derive(Deserialize)]
struct Cases {
    now: f64,
    items: Vec<CaseItem>,
    #[serde(default)]
    signatures: HashMap<String, Option<CaseSignature>>,
    #[serde(default, rename = "folderSizes")]
    folder_sizes: HashMap<String, Option<f64>>,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct CaseItem {
    id: String,
    kind: String,
    name: Option<String>,
    path: Option<String>,
    attr: Option<String>,
    bytes: Option<f64>,
    modified: Option<f64>,
    created: Option<f64>,
    accessed: Option<f64>,
    total: Option<f64>,
    free: Option<f64>,
}

#[derive(Deserialize)]
struct CaseSignature {
    status: Option<String>,
    signer: Option<String>,
}

#[derive(Deserialize)]
struct Case {
    #[serde(default)]
    query: String,
    ast: serde_json::Value,
    #[serde(rename = "match")]
    matches: Option<Vec<String>>,
    expect: Option<HashMap<String, Option<bool>>>,
}

struct Data<'a> {
    now: f64,
    signatures: &'a HashMap<String, Signature>,
    folder_sizes: &'a HashMap<String, f64>,
}

impl Ctx for Data<'_> {
    fn now(&self) -> f64 {
        self.now
    }

    fn signature(&self, path: &str) -> Option<&Signature> {
        self.signatures.get(path)
    }

    fn folder_size(&self, path: &str) -> Option<f64> {
        self.folder_sizes.get(path).copied()
    }
}

fn show(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "true",
        Some(false) => "false",
        None => "unknown",
    }
}

struct Checked {
    results: usize,
    problems: Vec<String>,
}

/// Evaluates every case of a cases file (the format of tests/fixtures/search_cases.json)
/// on every item and describes each result that differs from the expected one.
fn check_cases(json: &str) -> Checked {
    let file: Cases = serde_json::from_str(json).expect("a cases file");
    let signatures: HashMap<String, Signature> = file
        .signatures
        .iter()
        .filter_map(|(path, s)| {
            let s = s.as_ref()?;
            let (status, signer) = (s.status.clone().unwrap_or_default(), s.signer.clone().unwrap_or_default());
            Some((path.clone(), Signature { status, signer, kind: String::new(), detail: String::new() }))
        })
        .collect();
    let folder_sizes: HashMap<String, f64> = file.folder_sizes.iter().filter_map(|(path, size)| Some((path.clone(), (*size)?))).collect();
    let data = Data { now: file.now, signatures: &signatures, folder_sizes: &folder_sizes };
    let mut problems = Vec::new();
    let mut items = Vec::new();
    for it in &file.items {
        let kind = match it.kind.as_str() {
            "file" => Kind::File,
            "dir" | "folder" => Kind::Folder,
            "drive" => Kind::Drive,
            other => {
                problems.push(format!("item {} has an unknown kind {other:?}", it.id));
                continue;
            }
        };
        let mut item = Item::new(kind, it.name.as_deref().unwrap_or(""), it.path.as_deref().unwrap_or(""), it.attr.as_deref().unwrap_or(""));
        item.bytes = it.bytes;
        item.modified = it.modified.unwrap_or(0.0);
        item.created = it.created.unwrap_or(0.0);
        item.accessed = it.accessed.unwrap_or(0.0);
        item.total = it.total;
        item.free = it.free;
        items.push((it.id.as_str(), item));
    }
    let mut results = 0;
    for (n, case) in file.cases.iter().enumerate() {
        let node: Node = match serde_json::from_value(case.ast.clone()) {
            Ok(node) => node,
            Err(e) => {
                problems.push(format!("case {n} {:?}: can't read its ast {}: {e}", case.query, case.ast));
                continue;
            }
        };
        let query = Query::new(&node);
        for (id, item) in &items {
            let want = match (&case.expect, &case.matches) {
                (Some(expect), _) => match expect.get(*id) {
                    Some(want) => *want,
                    None => continue,
                },
                (None, Some(ids)) => Some(ids.iter().any(|m| m == id)),
                (None, None) => {
                    problems.push(format!("case {n} {:?} has neither \"match\" nor \"expect\"", case.query));
                    break;
                }
            };
            results += 1;
            let got = eval(&query, item, &data);
            if got != want {
                problems.push(format!("case {n} {:?} {}: {id} should be {} but is {}", case.query, case.ast, show(want), show(got)));
            }
        }
    }
    Checked { results, problems }
}

#[test]
fn conformance_cases_match() {
    let Checked { results, problems } = check_cases(include_str!("../../tests/fixtures/search_cases.json"));
    assert!(problems.is_empty(), "{} of {results} results differ:\n{}", problems.len(), problems.join("\n"));
    assert!(results > 0);
    println!("{results} results agree");
}

#[test]
#[ignore = "needs BTA_SEARCH_DIFF, a cases file generated with the UI's evaluator"]
fn differential_cases_match() {
    let path = std::env::var("BTA_SEARCH_DIFF").expect("BTA_SEARCH_DIFF should name a cases file in the format of tests/fixtures/search_cases.json");
    let json = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("can't read {path}: {e}"));
    let Checked { results, problems } = check_cases(&json);
    for p in &problems {
        println!("{p}");
    }
    println!("{results} results compared, {} differ", problems.len());
    assert!(problems.is_empty(), "{} of {results} results differ from {path}", problems.len());
}

/// A folder tree under .claude/scratch/search/rust-tmp, deleted when dropped.
struct Tree(PathBuf);

impl Tree {
    fn new(name: &str) -> Self {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join(r".claude\scratch\search\rust-tmp").join(name);
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        Tree(root)
    }

    fn at(&self, rel: &str) -> String {
        if rel.is_empty() { self.0.display().to_string() } else { self.0.join(rel).display().to_string() }
    }

    fn file(&self, rel: &str, size: usize) -> String {
        let path = self.0.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, vec![b'x'; size]).unwrap();
        path.display().to_string()
    }

    fn dir(&self, rel: &str) -> String {
        std::fs::create_dir_all(self.0.join(rel)).unwrap();
        self.at(rel)
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn q(json: &str) -> Node {
    serde_json::from_str(json).unwrap_or_else(|e| panic!("{json}: {e}"))
}

fn no_signatures(_: &str) -> Option<Signature> {
    None
}

struct Outcome {
    items: Vec<files::Node>,
    last: Batch,
}

fn search(roots: &[String], node: &Node, limit: u64, sign: Sign<'_>) -> Outcome {
    let stop = AtomicBool::new(false);
    let mut items = Vec::new();
    let mut last = None;
    run_search(roots, node, limit, now_ms(), &stop, sign, &mut |mut batch| {
        items.append(&mut batch.items);
        if batch.done {
            last = Some(batch);
        }
    });
    Outcome { items, last: last.expect("a final batch") }
}

fn names(items: &[files::Node]) -> Vec<&str> {
    let mut names: Vec<&str> = items.iter().map(|n| n.name.as_str()).collect();
    names.sort_unstable();
    names
}

#[test]
fn folders_are_judged_by_their_whole_size() {
    let t = Tree::new("sizes");
    t.file("a.txt", 100);
    t.file(r"sub\b.bin", 1000);
    t.file(r"sub\deep\c.exe", 5000);
    t.dir("empty");
    t.file(r"big\d.dat", 20_000);
    t.file(r"big\e.dat", 30_000);
    let roots = [t.at("")];

    let big = search(
        &roots,
        &q(r#"{"op":"and","args":[{"op":"is","flag":"folder"},{"op":"cmp","field":"size","cmp":">","value":{"num":5000}}]}"#),
        u64::MAX,
        &no_signatures,
    );
    let mut sizes: Vec<(&str, Option<u64>)> = big.items.iter().map(|n| (n.name.as_str(), n.bytes)).collect();
    sizes.sort_unstable();
    assert_eq!(sizes, [("big", Some(50_000)), ("sizes", Some(56_100)), ("sub", Some(6000))]);
    assert_eq!((big.last.dirs, big.last.scanned, big.last.matched), (5, 10, 3));
    assert!(big.last.done && !big.last.truncated && big.last.current.is_empty());

    let empty = search(&roots, &q(r#"{"op":"is","flag":"empty"}"#), u64::MAX, &no_signatures);
    assert_eq!(names(&empty.items), ["empty"]);
    assert_eq!(empty.items[0].bytes, Some(0));

    let exact = search(&roots, &q(r#"{"op":"cmp","field":"size","cmp":"=","value":{"num":5000}}"#), u64::MAX, &no_signatures);
    assert_eq!(names(&exact.items), ["c.exe", "deep"]);

    let small = search(&roots, &q(r#"{"op":"not","arg":{"op":"cmp","field":"size","cmp":">=","value":{"num":1000}}}"#), u64::MAX, &no_signatures);
    assert_eq!(names(&small.items), ["a.txt", "empty"]);
}

#[test]
fn folder_sizes_add_up_and_are_kept() {
    let t = Tree::new("totals");
    let a = t.file("a.txt", 100);
    t.file(r"sub\b.bin", 1000);
    t.file(r"sub\deep\c.exe", 5000);
    t.dir("empty");
    let (root, sub, missing, slash) = (t.at(""), t.at("sub"), t.at("nope"), format!("{}\\", t.at("")));
    let sizes = |cache: &SizeCache| {
        let mut done = HashMap::new();
        let paths = [root.clone(), sub.clone(), missing.clone(), a.clone(), slash.clone(), sub.clone()];
        run_sizes(&paths, &AtomicBool::new(false), cache, &mut |path, size, finished| {
            if finished {
                assert!(done.insert(path.to_owned(), size).is_none(), "{path} finished twice");
            }
        });
        done
    };
    let cache = SizeCache::default();
    let first = sizes(&cache);
    assert_eq!(first.len(), 5);
    assert_eq!(first[&root], Size { bytes: 6100, files: 3, folders: 3, denied: 0 });
    assert_eq!(first[&sub], Size { bytes: 6000, files: 2, folders: 1, denied: 0 });
    assert_eq!(first[&missing], Size { bytes: 0, files: 0, folders: 0, denied: 1 });
    assert_eq!(first[&a], Size { bytes: 100, files: 1, folders: 0, denied: 0 });
    assert_eq!(first[&slash], first[&root]);

    t.file("later.bin", 7);
    assert_eq!(sizes(&cache)[&root], first[&root], "a size from the last 10 minutes comes from the cache");
    assert_eq!(sizes(&SizeCache::default())[&root].bytes, 6107);
}

#[test]
fn measuring_a_folder_remembers_every_folder_inside() {
    let t = Tree::new("subcache");
    t.file(r"sub\b.bin", 1000);
    t.file(r"sub\deep\c.exe", 5000);
    let cache = SizeCache::default();
    run_sizes(&[t.at("")], &AtomicBool::new(false), &cache, &mut |_, _, _| {});
    let kept = |rel: &str| cache.lock().unwrap_or_else(|e| e.into_inner()).get(&t.at(rel).to_lowercase()).map(|(_, size)| size.bytes);
    assert_eq!(kept("sub"), Some(6000));
    assert_eq!(kept(r"sub\deep"), Some(5000));
}

#[test]
fn a_limit_stops_the_search() {
    let t = Tree::new("limit");
    for i in 0..10 {
        t.file(&format!("f{i}.txt"), 10);
    }
    let roots = [t.at("")];
    let files = q(r#"{"op":"is","flag":"file"}"#);
    let capped = search(&roots, &files, 3, &no_signatures);
    assert_eq!(capped.items.len(), 3);
    assert!(capped.last.done && capped.last.truncated && capped.last.matched == 3);
    let all = search(&roots, &files, 100, &no_signatures);
    assert_eq!(all.items.len(), 10);
    assert!(all.last.done && !all.last.truncated && all.last.matched == 10);
}

#[test]
fn cancelling_ends_the_search_at_once() {
    let t = Tree::new("cancel");
    for i in 0..40 {
        t.file(&format!("f{i:02}.exe"), 10);
    }
    let roots = [t.at("")];
    let query = q(r#"{"op":"is","flag":"unsigned"}"#);
    let slow = |_: &str| -> Option<Signature> {
        std::thread::sleep(Duration::from_millis(300));
        None
    };
    let stop = AtomicBool::new(false);
    let ended = Mutex::new(None);
    std::thread::scope(|s| {
        s.spawn(|| {
            run_search(&roots, &query, u64::MAX, now_ms(), &stop, &slow, &mut |batch| {
                if batch.done {
                    *ended.lock().unwrap() = Some(Instant::now());
                }
            })
        });
        std::thread::sleep(Duration::from_millis(150));
        assert!(ended.lock().unwrap().is_none(), "the search should still be checking signatures");
        let cancelled = Instant::now();
        stop.store(true, Ordering::Relaxed);
        while ended.lock().unwrap().is_none() && cancelled.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(2));
        }
        let took = ended.lock().unwrap().expect("a final batch").duration_since(cancelled);
        println!("the final batch came {took:?} after cancelling");
        assert!(took < Duration::from_millis(100), "the final batch came {took:?} after cancelling");
    });
}

#[test]
fn junctions_are_listed_but_not_followed() {
    let t = Tree::new("junction");
    t.file(r"target\t.bin", 7000);
    let (root, target, link) = (t.at(""), t.at("target"), t.at("link"));
    let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J", &link, &target]).output().unwrap();
    assert!(made.status.success(), "mklink /J failed: {}", String::from_utf8_lossy(&made.stderr));
    let roots = [root.clone()];

    let everything = search(&roots, &q(r#"{"op":"true"}"#), u64::MAX, &no_signatures);
    assert_eq!(names(&everything.items), ["junction", "link", "t.bin", "target"]);
    assert!(!everything.items.iter().any(|n| n.path.starts_with(&format!("{link}\\"))));
    let node = everything.items.iter().find(|n| n.name == "link").unwrap();
    assert_eq!((node.attr.as_str(), node.note.as_deref()), ("L", Some("Link to another folder")));

    let links = search(&roots, &q(r#"{"op":"is","flag":"link"}"#), u64::MAX, &no_signatures);
    assert_eq!(names(&links.items), ["link"]);
    let sized = search(&roots, &q(r#"{"op":"cmp","field":"size","cmp":"=","value":{"num":7000}}"#), u64::MAX, &no_signatures);
    assert_eq!(names(&sized.items), ["junction", "t.bin", "target"]);

    let mut done = HashMap::new();
    run_sizes(&[root.clone(), link.clone()], &AtomicBool::new(false), &SizeCache::default(), &mut |path, size, finished| {
        if finished {
            done.insert(path.to_owned(), size);
        }
    });
    assert_eq!(done[&root], Size { bytes: 7000, files: 1, folders: 2, denied: 0 });
    assert_eq!(done[&link], Size::default());

    let listed = tauri::async_runtime::block_on(files::list_dir(root)).unwrap();
    assert_eq!(listed.iter().map(|n| (n.name.as_str(), n.attr.as_str())).collect::<Vec<_>>(), [("link", "L"), ("target", "")]);
    std::fs::remove_dir(&link).unwrap();
    assert!(Path::new(&target).join("t.bin").exists());
}

#[test]
fn in_terms_choose_where_the_walk_starts() {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    assert_eq!(search_roots(&[], &s(&[r"C:\Users\Ann\Downloads"])), s(&[r"C:\Users\Ann\Downloads"]));
    assert_eq!(search_roots(&s(&[r"C:\Users"]), &s(&[r"C:\Users\Ann"])), s(&[r"C:\Users\Ann"]));
    assert_eq!(search_roots(&s(&[r"C:\Users\Ann\Downloads"]), &s(&[r"c:\users"])), s(&[r"C:\Users\Ann\Downloads"]));
    assert_eq!(search_roots(&s(&[r"D:\x"]), &s(&[r"C:\Users"])), s(&[]));
    assert_eq!(search_roots(&[], &s(&[r"C:\Users", r"C:\Users\Ann"])), s(&[r"C:\Users\Ann"]));
    assert_eq!(search_roots(&[], &s(&[r"C:\A", r"D:\B"])), s(&[]));
    assert_eq!(search_roots(&s(&[r"C:\", r"C:\Users", "relative"]), &[]), s(&["C:"]));
    let fixed = search_roots(&[], &[]);
    assert!(!fixed.is_empty() && fixed.iter().all(|r| files::drive_root(r).is_some()), "{fixed:?}");
    let node = q(r#"{"op":"and","args":[{"op":"in","path":"C:\\A\\"},{"op":"not","arg":{"op":"in","path":"C:\\B"}},{"op":"or","args":[{"op":"in","path":"C:\\C"},{"op":"text","value":"x"}]}]}"#);
    assert_eq!(walk_folders(&node), s(&[r"C:\A"]));

    let t = Tree::new("narrow");
    t.file(r"sub\b.bin", 1000);
    t.file(r"sub\deep\c.exe", 5000);
    t.file(r"other\d.dat", 10);
    let inside = q(&format!(r#"{{"op":"in","path":{}}}"#, serde_json::to_string(&t.at("sub")).unwrap()));
    let found = search(&[], &inside, u64::MAX, &no_signatures);
    assert_eq!(names(&found.items), ["b.bin", "c.exe", "deep", "sub"]);
    assert_eq!(found.last.dirs, 2);
}

#[test]
fn signatures_are_checked_only_when_they_decide() {
    let t = Tree::new("signers");
    for name in ["a1.exe", "a2.exe", "b1.exe", "c.txt"] {
        t.file(name, 10);
    }
    let roots = [t.at("")];
    let asked = Mutex::new(Vec::new());
    let sign = |path: &str| {
        let name = path.rsplit('\\').next().unwrap().to_owned();
        let microsoft = name == "a1.exe";
        asked.lock().unwrap().push(name);
        Some(Signature {
            status: if microsoft { "signed" } else { "unsigned" }.into(),
            signer: if microsoft { "Microsoft Windows" } else { "" }.into(),
            kind: String::new(),
            detail: String::new(),
        })
    };
    let take = || {
        let mut names = std::mem::take(&mut *asked.lock().unwrap());
        names.sort();
        names
    };

    let both = search(
        &roots,
        &q(r#"{"op":"and","args":[{"op":"cmp","field":"name","cmp":":","value":{"text":"a"}},{"op":"is","flag":"unsigned"}]}"#),
        u64::MAX,
        &sign,
    );
    assert_eq!(names(&both.items), ["a2.exe"]);
    assert_eq!(take(), ["a1.exe", "a2.exe"]);

    let either = search(
        &roots,
        &q(r#"{"op":"or","args":[{"op":"cmp","field":"name","cmp":":","value":{"text":"b"}},{"op":"is","flag":"microsoft"}]}"#),
        u64::MAX,
        &sign,
    );
    assert_eq!(names(&either.items), ["a1.exe", "b1.exe"]);
    assert_eq!(take(), ["a1.exe", "a2.exe", "c.txt"]);

    let signer = search(&roots, &q(r#"{"op":"cmp","field":"signer","cmp":":","value":{"text":"MICROSOFT"}}"#), u64::MAX, &sign);
    assert_eq!(names(&signer.items), ["a1.exe"]);
    assert_eq!(take().len(), 4);
}

#[test]
fn signatures_say_when_a_file_is_missing() {
    let windows = crate::util::system_root();
    let notepad = format!(r"{windows}\System32\notepad.exe");
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), r"\Cargo.toml").to_owned();
    let missing = format!(r"{windows}\System32\no-such-file-here.exe");
    let paths = [notepad.clone(), manifest.clone(), missing.clone(), windows.clone(), notepad.clone()];
    let out = check_signatures(&paths, &|path| bta_engine::signature::check(path));
    assert_eq!(out.len(), 4);
    assert_eq!(out[&notepad].status, "signed", "{:?}", out[&notepad]);
    assert!(out[&notepad].signer.contains("Microsoft"), "{:?}", out[&notepad]);
    assert_eq!(out[&manifest].status, "unsigned");
    assert_eq!(out[&missing].status, "missing");
    assert_eq!(out[&windows].status, "missing");
}

#[test]
fn known_folders_cover_every_name() {
    let folders = known_folders();
    let names = [
        "downloads", "desktop", "documents", "pictures", "music", "videos", "home", "appdata", "localappdata", "temp", "programfiles", "programfiles86",
        "programdata", "windows", "system32", "startup", "commonstartup",
    ];
    for name in names {
        let path = folders.get(name).unwrap_or_else(|| panic!("no folder for {name}"));
        assert!(!path.is_empty() && !path.ends_with('\\'), "{name}: {path}");
    }
    assert_eq!(folders.len(), names.len());
    assert!(folders["system32"].to_lowercase().ends_with(r"\system32"), "{}", folders["system32"]);
}

#[test]
fn listings_carry_numbers_and_letters() {
    use std::os::windows::fs::OpenOptionsExt;
    let t = Tree::new("listing");
    t.file("plain.txt", 1234);
    std::fs::OpenOptions::new().write(true).create_new(true).attributes(0x2).open(t.at("hidden.txt")).unwrap();
    t.dir("folder");
    let nodes = tauri::async_runtime::block_on(files::list_dir(format!("{}\\", t.at("")))).unwrap();
    assert_eq!(names(&nodes), ["folder", "hidden.txt", "plain.txt"]);
    assert_eq!(nodes.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(), ["folder", "hidden.txt", "plain.txt"]);
    let (folder, hidden, plain) = (&nodes[0], &nodes[1], &nodes[2]);
    assert_eq!((plain.kind, plain.bytes, plain.size.as_deref(), plain.attr.as_str()), ("file", Some(1234), Some("1 KB"), ""));
    assert_eq!(plain.path, t.at("plain.txt"));
    let now = now_ms() as u64;
    assert!(plain.modified > now - 60_000 && plain.modified <= now + 2000 && plain.created > 0 && plain.accessed > 0);
    assert_eq!((hidden.attr.as_str(), hidden.bytes), ("H", Some(0)));
    assert_eq!((folder.kind, folder.bytes, folder.size.as_deref()), ("dir", None, None));

    let drives = tauri::async_runtime::block_on(files::list_dir("PC".into())).unwrap();
    let c = drives.iter().find(|d| d.path == "C:").expect("drive C:");
    assert!(c.total.unwrap() > c.free.unwrap() && c.kind == "drive" && c.note.is_some());
    assert!(tauri::async_runtime::block_on(files::list_dir(t.at("nope"))).is_err());
}

/// Totals the same way as the walk, with std::fs: links (and cloud-only folders) not entered.
fn std_total(dir: &Path) -> (u64, u64, u64) {
    use std::os::windows::fs::MetadataExt;
    let (mut bytes, mut files, mut folders) = (0, 0, 0);
    let Ok(entries) = std::fs::read_dir(dir) else { return (0, 0, 0) };
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else { continue };
        if meta.file_attributes() & 0x10 != 0 {
            folders += 1;
            if !meta.file_type().is_symlink() && meta.file_attributes() & (0x1000 | 0x4_0000 | 0x40_0000) == 0 {
                let (b, f, d) = std_total(&entry.path());
                (bytes, files, folders) = (bytes + b, files + f, folders + d);
            }
        } else {
            files += 1;
            bytes += meta.len();
        }
    }
    (bytes, files, folders)
}

#[test]
#[ignore = "walks a real folder (BTA_SEARCH_WALK, the Windows folder by default) and prints how fast"]
fn walks_a_real_folder() {
    let root = std::env::var("BTA_SEARCH_WALK").unwrap_or_else(|_| crate::util::system_root());
    let started = Instant::now();
    let found = search(std::slice::from_ref(&root), &q(r#"{"op":"cmp","field":"name","cmp":"=","value":{"text":"notepad.exe"}}"#), u64::MAX, &no_signatures);
    let took = started.elapsed();
    println!(
        "{} entries in {} folders in {took:.2?} ({:.0} entries/s), {} named notepad.exe",
        found.last.scanned,
        found.last.dirs,
        found.last.scanned as f64 / took.as_secs_f64(),
        found.items.len()
    );
    let started = Instant::now();
    let mut total = Size::default();
    let mut running = Vec::new();
    run_sizes(std::slice::from_ref(&root), &AtomicBool::new(false), &SizeCache::default(), &mut |_, size, done| {
        if done {
            total = size;
        } else {
            running.push((started.elapsed(), size.bytes));
        }
    });
    println!("folder_sizes: {total:?} in {:.2?}, after {} running totals", started.elapsed(), running.len());
    assert!(running.windows(2).all(|w| w[1].0 - w[0].0 >= Duration::from_millis(450) && w[1].1 >= w[0].1), "{running:?}");
    let started = Instant::now();
    let (bytes, files, folders) = std_total(Path::new(&root));
    println!("std::fs walk: {bytes} bytes, {files} files, {folders} folders in {:.2?}", started.elapsed());
    println!("same totals: {}", (bytes, files, folders) == (total.bytes, total.files, total.folders));
    assert!(found.last.scanned > 0);
}

#[test]
fn events_have_the_shape_the_ui_expects() {
    use super::{FolderSize, Results, SignatureView};
    let file = files::Meta { attrs: 0x2 | 0x4, tag: 0, bytes: 5, created: 1, accessed: 2, modified: 3 }.node("a.exe".into(), r"C:\a.exe".into(), None);
    let batch = Batch { items: vec![file], scanned: 3, matched: 1, dirs: 2, current: r"C:\x".into(), done: false, truncated: false };
    assert_eq!(
        serde_json::to_value(Results { id: 7, batch }).unwrap(),
        serde_json::json!({
            "id": 7, "scanned": 3, "matched": 1, "dirs": 2, "current": r"C:\x", "done": false, "truncated": false,
            "items": [{"name": "a.exe", "path": r"C:\a.exe", "kind": "file", "size": "5 bytes", "bytes": 5, "attr": "HS", "modified": 3, "created": 1, "accessed": 2}]
        })
    );
    let size = FolderSize { id: 7, path: r"C:\x", size: Size { bytes: 1, files: 2, folders: 3, denied: 4 }, done: true };
    assert_eq!(
        serde_json::to_value(size).unwrap(),
        serde_json::json!({"id": 7, "path": r"C:\x", "bytes": 1, "files": 2, "folders": 3, "denied": 4, "done": true})
    );
    let view = SignatureView { status: "signed".into(), signer: "Someone".into(), detail: "Signed by Someone".into() };
    assert_eq!(serde_json::to_value(view).unwrap(), serde_json::json!({"status": "signed", "signer": "Someone", "detail": "Signed by Someone"}));
}
