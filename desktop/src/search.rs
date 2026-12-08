//! The backend half of the search language (.claude/scratch/search/SPEC.md, sections 3–6):
//! the query tree the UI sends, its evaluator for files, folders and drives, and the
//! commands behind the whole-PC file search.

mod glob;
#[cfg(test)]
mod tests;
mod walk;

use std::cell::OnceCell;
use std::collections::HashMap;
use std::ffi::c_void;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bta_engine::Signature;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::{
    FOLDERID_CommonStartup, FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_LocalAppData, FOLDERID_Music,
    FOLDERID_Pictures, FOLDERID_Profile, FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_RoamingAppData,
    FOLDERID_Startup, FOLDERID_System, FOLDERID_Videos, FOLDERID_Windows, SHGetKnownFolderPath,
};

use crate::files::{self, Meta};
use crate::scan::Scans;
use glob::Glob;
use walk::{Done, Root, Visitor};

/// A query as the UI sends it (SPEC 6.2), already normalized: canonical names, units
/// converted, known folders resolved.
#[derive(Deserialize, Debug, Clone)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum Node {
    And { args: Vec<Node> },
    Or { args: Vec<Node> },
    Not { arg: Box<Node> },
    Text { value: String },
    Cmp { field: String, cmp: Op, value: Value },
    Is { flag: String },
    In { path: String },
    True,
}

#[derive(Deserialize, Debug, Clone, Copy, PartialEq)]
pub enum Op {
    #[serde(rename = ":")]
    Has,
    #[serde(rename = "=")]
    Eq,
    #[serde(rename = "!=")]
    Ne,
    #[serde(rename = ">")]
    Gt,
    #[serde(rename = ">=")]
    Ge,
    #[serde(rename = "<")]
    Lt,
    #[serde(rename = "<=")]
    Le,
}

#[derive(Deserialize, Debug, Clone)]
#[serde(rename_all = "lowercase")]
pub enum Value {
    Text(String),
    Num(f64),
    /// A length of time in milliseconds.
    Age(f64),
    /// [start, end) in Unix milliseconds.
    Span([f64; 2]),
    /// No field of a file, folder or drive takes a boolean.
    #[allow(dead_code)]
    Bool(bool),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    File,
    Folder,
    Drive,
}

/// One file, folder or drive as the evaluator sees it. Numbers are f64 like in the UI's
/// evaluator so both compare alike. Times are Unix milliseconds; 0 means unknown.
pub struct Item<'a> {
    pub kind: Kind,
    pub name: &'a str,
    pub path: &'a str,
    pub attr: &'a str,
    pub bytes: Option<f64>,
    pub modified: f64,
    pub created: f64,
    pub accessed: f64,
    pub total: Option<f64>,
    pub free: Option<f64>,
    name_lower: OnceCell<String>,
    path_lower: OnceCell<String>,
}

impl<'a> Item<'a> {
    pub fn new(kind: Kind, name: &'a str, path: &'a str, attr: &'a str) -> Self {
        Item {
            kind,
            name,
            path,
            attr,
            bytes: None,
            modified: 0.0,
            created: 0.0,
            accessed: 0.0,
            total: None,
            free: None,
            name_lower: OnceCell::new(),
            path_lower: OnceCell::new(),
        }
    }

    fn of(kind: Kind, name: &'a str, path: &'a str, attr: &'a str, meta: &Meta) -> Self {
        let mut item = Item::new(kind, name, path, attr);
        item.bytes = (kind == Kind::File).then_some(meta.bytes as f64);
        item.modified = meta.modified as f64;
        item.created = meta.created as f64;
        item.accessed = meta.accessed as f64;
        item
    }

    fn name_lower(&self) -> &str {
        self.name_lower.get_or_init(|| self.name.to_lowercase())
    }

    fn path_lower(&self) -> &str {
        self.path_lower.get_or_init(|| self.path.to_lowercase())
    }
}

/// What an item's evaluation needs besides the item. `signature` and `folder_size` give
/// None while that data isn't loaded, which makes the terms needing it unknown.
pub trait Ctx {
    /// Unix milliseconds.
    fn now(&self) -> f64;
    fn signature(&self, path: &str) -> Option<&Signature>;
    fn folder_size(&self, path: &str) -> Option<f64>;
}

#[derive(Clone, Copy, PartialEq)]
enum Field {
    Name,
    Path,
    Ext,
    Type,
    Attr,
    Signer,
    Size,
    Free,
    Total,
    Modified,
    Created,
    Accessed,
}

fn field_of(name: &str) -> Option<Field> {
    Some(match name {
        "name" => Field::Name,
        "path" => Field::Path,
        "ext" => Field::Ext,
        "type" => Field::Type,
        "attr" => Field::Attr,
        "signer" => Field::Signer,
        "size" => Field::Size,
        "free" => Field::Free,
        "total" => Field::Total,
        "modified" => Field::Modified,
        "created" => Field::Created,
        "accessed" => Field::Accessed,
        _ => return None,
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Flag {
    File,
    Folder,
    Drive,
    Hidden,
    System,
    ReadOnly,
    Link,
    Cloud,
    Exe,
    Empty,
    Signed,
    Unsigned,
    Microsoft,
    /// A flag of another type (`is:running`): false for files, folders and drives.
    Other,
}

fn flag_of(name: &str) -> Flag {
    match name {
        "file" => Flag::File,
        "folder" | "dir" => Flag::Folder,
        "drive" => Flag::Drive,
        "hidden" => Flag::Hidden,
        "system" => Flag::System,
        "readonly" => Flag::ReadOnly,
        "link" => Flag::Link,
        "cloud" => Flag::Cloud,
        "exe" | "executable" => Flag::Exe,
        "empty" => Flag::Empty,
        "signed" => Flag::Signed,
        "unsigned" => Flag::Unsigned,
        "microsoft" => Flag::Microsoft,
        _ => Flag::Other,
    }
}

const EXECUTABLE: &[&str] = &[
    "exe", "dll", "sys", "scr", "com", "cpl", "ocx", "drv", "efi", "msi", "msp", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf",
    "hta", "lnk", "jar",
];

/// A text test on a lower-cased value.
enum Text {
    NotEmpty,
    Empty,
    Contains(String),
    Equals(String),
    Glob(Glob),
    Not(Box<Text>),
}

impl Text {
    fn matches(&self, v: &str) -> bool {
        match self {
            Text::NotEmpty => !v.is_empty(),
            Text::Empty => v.is_empty(),
            Text::Contains(s) => v.contains(s.as_str()),
            Text::Equals(s) => v == s,
            Text::Glob(g) => g.matches(v),
            Text::Not(t) => !t.matches(v),
        }
    }
}

fn wild(v: &str) -> bool {
    v.contains(['*', '?'])
}

fn free_text(value: &str) -> Text {
    let v = value.to_lowercase();
    if wild(&v) { Text::Glob(Glob::new(&v)) } else { Text::Contains(v) }
}

fn text_test(op: Op, value: &str) -> Option<Text> {
    let v = value.to_lowercase();
    let exact = |v: String| {
        if v.is_empty() {
            Text::Empty
        } else if wild(&v) {
            Text::Glob(Glob::new(&v))
        } else {
            Text::Equals(v)
        }
    };
    Some(match op {
        Op::Has if v.is_empty() => Text::NotEmpty,
        Op::Has if wild(&v) => Text::Glob(Glob::new(&v)),
        Op::Has => Text::Contains(v),
        Op::Eq => exact(v),
        Op::Ne => Text::Not(Box::new(exact(v))),
        Op::Gt | Op::Ge | Op::Lt | Op::Le => return None,
    })
}

enum Test {
    Text(Text),
    Num(Op, f64),
    Age(Op, f64),
    Span(Op, f64, f64),
    /// The value can't apply to the field, so the term is false.
    Never,
}

fn compare(op: Op, a: f64, b: f64) -> bool {
    match op {
        Op::Has | Op::Eq => a == b,
        Op::Ne => a != b,
        Op::Gt => a > b,
        Op::Ge => a >= b,
        Op::Lt => a < b,
        Op::Le => a <= b,
    }
}

impl Test {
    fn new(field: Field, op: Op, value: &Value) -> Self {
        use Field::*;
        match (field, value) {
            (Name | Path | Ext | Type | Attr | Signer, Value::Text(s)) => text_test(op, s).map_or(Test::Never, Test::Text),
            (Size | Free | Total, Value::Num(n)) => Test::Num(op, *n),
            (Modified | Created | Accessed, Value::Age(ms)) => Test::Age(op, *ms),
            (Modified | Created | Accessed, Value::Span([start, end])) => Test::Span(op, *start, *end),
            _ => Test::Never,
        }
    }

    fn text(&self, v: &str) -> bool {
        matches!(self, Test::Text(t) if t.matches(v))
    }

    fn num(&self, v: f64) -> bool {
        matches!(*self, Test::Num(op, n) if compare(op, v, n))
    }

    fn time(&self, t: f64, now: f64) -> bool {
        if t == 0.0 {
            return false;
        }
        match *self {
            Test::Age(op, d) => {
                let age = now - t;
                match op {
                    Op::Lt => age < d,
                    Op::Le | Op::Has | Op::Eq => age <= d,
                    Op::Gt | Op::Ne => age > d,
                    Op::Ge => age >= d,
                }
            }
            Test::Span(op, start, end) => match op {
                Op::Has | Op::Eq => start <= t && t < end,
                Op::Ne => !(start <= t && t < end),
                Op::Gt => t >= end,
                Op::Ge => t >= start,
                Op::Lt => t < start,
                Op::Le => t < end,
            },
            _ => false,
        }
    }
}

enum Expr {
    Const(bool),
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
    Text(Text),
    Field(Field, Test),
    Flag(Flag),
    /// Lower-cased, without a trailing `\`.
    In(String),
}

/// A query compiled once and then tested against many items.
pub struct Query {
    expr: Expr,
    /// Some term depends on signatures, so an unknown result for a file means "check it".
    signer: bool,
}

/// Paths compare without a trailing `\`, so `C:\` is `c:`.
fn folder_key(path: &str) -> String {
    path.trim_end_matches('\\').to_lowercase()
}

fn inside(path: &str, folder: &str) -> bool {
    path.strip_prefix(folder).is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
}

fn ext(name: &str) -> String {
    name.rfind('.').map_or_else(String::new, |i| name[i + 1..].to_lowercase())
}

/// (status, signer) of a file; something without a path counts as unsigned, not unknown.
fn signature<'a>(item: &Item, ctx: &'a dyn Ctx) -> Option<(&'a str, &'a str)> {
    if item.path.is_empty() {
        return Some(("unsigned", ""));
    }
    ctx.signature(item.path).map(|s| (s.status.as_str(), s.signer.as_str()))
}

impl Query {
    pub fn new(node: &Node) -> Self {
        let mut signer = false;
        let expr = Self::compile(node, &mut signer);
        Query { expr, signer }
    }

    fn compile(node: &Node, signer: &mut bool) -> Expr {
        match node {
            Node::True => Expr::Const(true),
            Node::And { args } => Expr::And(args.iter().map(|a| Self::compile(a, signer)).collect()),
            Node::Or { args } => Expr::Or(args.iter().map(|a| Self::compile(a, signer)).collect()),
            Node::Not { arg } => Expr::Not(Box::new(Self::compile(arg, signer))),
            Node::Text { value } => Expr::Text(free_text(value)),
            Node::Is { flag } => {
                let flag = flag_of(flag);
                *signer |= matches!(flag, Flag::Signed | Flag::Unsigned | Flag::Microsoft);
                Expr::Flag(flag)
            }
            Node::In { path } => Expr::In(folder_key(path)),
            Node::Cmp { field, cmp, value } => match field_of(field) {
                Some(field) => {
                    let test = Test::new(field, *cmp, value);
                    *signer |= field == Field::Signer && !matches!(test, Test::Never);
                    Expr::Field(field, test)
                }
                None => Expr::Const(false),
            },
        }
    }

    fn eval(expr: &Expr, item: &Item, ctx: &dyn Ctx) -> Option<bool> {
        match expr {
            Expr::Const(b) => Some(*b),
            Expr::And(args) => {
                let mut out = Some(true);
                for a in args {
                    match Self::eval(a, item, ctx) {
                        Some(false) => return Some(false),
                        None => out = None,
                        Some(true) => {}
                    }
                }
                out
            }
            Expr::Or(args) => {
                let mut out = Some(false);
                for a in args {
                    match Self::eval(a, item, ctx) {
                        Some(true) => return Some(true),
                        None => out = None,
                        Some(false) => {}
                    }
                }
                out
            }
            Expr::Not(a) => Self::eval(a, item, ctx).map(|b| !b),
            Expr::Text(t) => Some(t.matches(item.name_lower())),
            Expr::Field(field, test) => Self::field(*field, test, item, ctx),
            Expr::Flag(flag) => Self::flag(*flag, item, ctx),
            Expr::In(folder) => Some(inside(item.path_lower().trim_end_matches('\\'), folder)),
        }
    }

    fn field(field: Field, test: &Test, item: &Item, ctx: &dyn Ctx) -> Option<bool> {
        if matches!(test, Test::Never) {
            return Some(false);
        }
        let file = item.kind == Kind::File;
        let drive = item.kind == Kind::Drive;
        Some(match field {
            Field::Name => test.text(item.name_lower()),
            Field::Path => test.text(item.path_lower()),
            Field::Type => test.text(""),
            Field::Attr => test.text(&item.attr.to_lowercase()),
            Field::Ext => file && test.text(&ext(item.name)),
            Field::Signer if file => return signature(item, ctx).map(|(_, signer)| test.text(&signer.to_lowercase())),
            Field::Signer => false,
            Field::Size => match item.kind {
                Kind::File => item.bytes.is_some_and(|b| test.num(b)),
                Kind::Folder => return ctx.folder_size(item.path).map(|b| test.num(b)),
                Kind::Drive => matches!((item.total, item.free), (Some(total), Some(free)) if test.num(total - free)),
            },
            Field::Free => drive && item.free.is_some_and(|v| test.num(v)),
            Field::Total => drive && item.total.is_some_and(|v| test.num(v)),
            Field::Modified => test.time(item.modified, ctx.now()),
            Field::Created => test.time(item.created, ctx.now()),
            Field::Accessed => test.time(item.accessed, ctx.now()),
        })
    }

    fn flag(flag: Flag, item: &Item, ctx: &dyn Ctx) -> Option<bool> {
        let file = item.kind == Kind::File;
        let has = |letter: char| item.attr.contains([letter, letter.to_ascii_lowercase()]);
        Some(match flag {
            Flag::File => file,
            Flag::Folder => item.kind == Kind::Folder,
            Flag::Drive => item.kind == Kind::Drive,
            Flag::Hidden => has('H'),
            Flag::System => has('S'),
            Flag::ReadOnly => has('R'),
            Flag::Link => has('L'),
            Flag::Cloud => has('C'),
            Flag::Exe => file && EXECUTABLE.contains(&ext(item.name).as_str()),
            Flag::Empty => match item.kind {
                Kind::File => item.bytes == Some(0.0),
                Kind::Folder => return ctx.folder_size(item.path).map(|b| b == 0.0),
                Kind::Drive => false,
            },
            Flag::Signed | Flag::Unsigned | Flag::Microsoft if file => {
                let (status, signer) = signature(item, ctx)?;
                let signed = status == "signed" || status == "package";
                match flag {
                    Flag::Signed => signed,
                    Flag::Unsigned => !signed,
                    _ => signed && signer.to_lowercase().starts_with("microsoft"),
                }
            }
            Flag::Signed | Flag::Unsigned | Flag::Microsoft | Flag::Other => false,
        })
    }
}

/// Evaluates a query for one item: Some(true) when it matches, Some(false) when it doesn't,
/// None while a term depends on a signature or folder size `ctx` doesn't have yet.
pub fn eval(query: &Query, item: &Item, ctx: &dyn Ctx) -> Option<bool> {
    Query::eval(&query.expr, item, ctx)
}

const BATCH_EVERY: Duration = Duration::from_millis(200);
const SIZE_PROGRESS_EVERY: Duration = Duration::from_millis(500);
const SIZES_KEPT_FOR: Duration = Duration::from_secs(600);
/// Folder sizes remembered at most, about 40 MB of paths; a walk of C:\Windows needs 180,000.
const MAX_CACHED_SIZES: usize = 400_000;
/// How often the thread that reports a walk looks for news; bounds how long a cancel takes.
const TICK: Duration = Duration::from_millis(20);

/// Listing folders scales with threads until about 8 on a 16-thread PC; half the CPUs keeps
/// the rest of the PC responsive.
fn threads() -> usize {
    std::thread::available_parallelism().map_or(2, |n| n.get() / 2).clamp(2, 8)
}

fn now_ms() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_millis() as f64)
}

/// The context of one item in a walk: everything is known except what isn't passed here.
#[derive(Clone, Copy)]
struct Known<'a> {
    now: f64,
    signature: Option<&'a Signature>,
    folder_size: Option<f64>,
}

impl Ctx for Known<'_> {
    fn now(&self) -> f64 {
        self.now
    }

    fn signature(&self, _: &str) -> Option<&Signature> {
        self.signature
    }

    fn folder_size(&self, _: &str) -> Option<f64> {
        self.folder_size
    }
}

#[derive(Serialize, Clone, Default)]
pub(crate) struct Batch {
    pub items: Vec<files::Node>,
    pub scanned: u64,
    pub matched: u64,
    pub dirs: u64,
    pub current: String,
    pub done: bool,
    pub truncated: bool,
}

#[derive(Default)]
struct Found {
    items: Vec<files::Node>,
    matched: u64,
    truncated: bool,
}

type Sign<'a> = &'a (dyn Fn(&str) -> Option<Signature> + Sync);

struct Search<'a> {
    query: &'a Query,
    now: f64,
    limit: u64,
    stop: &'a AtomicBool,
    sign: Sign<'a>,
    found: Mutex<Found>,
    scanned: AtomicU64,
    dirs: AtomicU64,
    current: Mutex<String>,
}

impl Search<'_> {
    /// Cheap terms decide first; a file's signature is checked only when the answer still
    /// depends on it.
    fn passes(&self, item: &Item, folder_size: Option<f64>, may_sign: bool) -> bool {
        let known = Known { now: self.now, signature: None, folder_size };
        match eval(self.query, item, &known) {
            Some(hit) => hit,
            None if may_sign && self.query.signer && item.kind == Kind::File && !self.stop.load(Ordering::Relaxed) => {
                (self.sign)(item.path).is_some_and(|sig| eval(self.query, item, &Known { signature: Some(&sig), ..known }) == Some(true))
            }
            None => false,
        }
    }

    fn hit(&self, node: files::Node) {
        let mut found = self.found.lock().unwrap_or_else(|e| e.into_inner());
        if found.matched >= self.limit {
            return;
        }
        found.items.push(node);
        found.matched += 1;
        if found.matched >= self.limit {
            found.truncated = true;
            self.stop.store(true, Ordering::Relaxed);
        }
    }

    fn batch(&self, done: bool) -> Batch {
        let mut found = self.found.lock().unwrap_or_else(|e| e.into_inner());
        Batch {
            items: std::mem::take(&mut found.items),
            scanned: self.scanned.load(Ordering::Relaxed),
            matched: found.matched,
            dirs: self.dirs.load(Ordering::Relaxed),
            current: if done { String::new() } else { self.current.lock().unwrap_or_else(|e| e.into_inner()).clone() },
            done,
            truncated: found.truncated,
        }
    }

    fn drive(&self, letter: char) {
        self.scanned.fetch_add(1, Ordering::Relaxed);
        let node = files::drive(letter);
        let hit = {
            let mut item = Item::new(Kind::Drive, &node.name, &node.path, &node.attr);
            item.total = node.total.map(|v| v as f64);
            item.free = node.free.map(|v| v as f64);
            self.passes(&item, None, false)
        };
        if hit {
            self.hit(node);
        }
    }
}

impl Visitor for Search<'_> {
    fn entered(&self, path: &str) {
        self.dirs.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut current) = self.current.try_lock() {
            current.clear();
            current.push_str(path);
        }
    }

    fn file(&self, _: usize, path: &str, name: &str, meta: &Meta) {
        self.scanned.fetch_add(1, Ordering::Relaxed);
        let letters = meta.letters();
        let item = Item::of(Kind::File, name, path, letters.as_str(), meta);
        if self.passes(&item, None, !meta.is_cloud()) {
            self.hit(meta.node(name.to_owned(), path.to_owned(), None));
        }
    }

    fn folder(&self, _: usize, path: &str, name: &str, meta: &Meta, enter: bool) -> bool {
        self.scanned.fetch_add(1, Ordering::Relaxed);
        // A folder the walk doesn't enter is a link or lives in the cloud: nothing of its own here.
        let size = (!enter).then_some(0);
        let letters = meta.letters();
        let item = Item::of(Kind::Folder, name, path, letters.as_str(), meta);
        match eval(self.query, &item, &Known { now: self.now, signature: None, folder_size: size.map(|s| s as f64) }) {
            Some(true) => {
                self.hit(meta.node(name.to_owned(), path.to_owned(), size));
                false
            }
            Some(false) => false,
            None => enter,
        }
    }

    fn done(&self, dir: &Done) {
        let Some(meta) = dir.meta else { return };
        let name = dir.path.rsplit('\\').next().unwrap_or(dir.path);
        let letters = meta.letters();
        let item = Item::of(Kind::Folder, name, dir.path, letters.as_str(), meta);
        if self.passes(&item, dir.bytes.map(|b| b as f64), false) {
            self.hit(meta.node(name.to_owned(), dir.path.to_owned(), dir.bytes));
        }
    }
}

fn absolute(path: &str) -> bool {
    let b = path.as_bytes();
    path.starts_with(r"\\") || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b.len() == 2 || b[2] == b'\\'))
}

fn inside_ci(path: &str, folder: &str) -> bool {
    inside(&folder_key(path), &folder_key(folder))
}

/// The folders top-level `in:` terms require: the only ones that can narrow the walk,
/// since an `in:` under OR or NOT doesn't rule anything out on its own.
fn walk_folders(node: &Node) -> Vec<String> {
    let trimmed = |p: &str| p.trim_end_matches('\\').to_owned();
    match node {
        Node::In { path } => vec![trimmed(path)],
        Node::And { args } => args.iter().filter_map(|a| if let Node::In { path } = a { Some(trimmed(path)) } else { None }).collect(),
        _ => Vec::new(),
    }
}

/// Where the walk starts: the given roots (every fixed drive when there are none), narrowed
/// to the folder the top-level `in:` terms require.
fn search_roots(roots: &[String], ins: &[String]) -> Vec<String> {
    let mut inner: Option<&str> = None;
    for f in ins.iter().map(String::as_str) {
        inner = match inner {
            None => Some(f),
            Some(cur) if inside_ci(f, cur) => Some(f),
            Some(cur) if inside_ci(cur, f) => Some(cur),
            Some(_) => return Vec::new(),
        };
    }
    let base: Vec<String> = match (roots.is_empty(), inner) {
        (true, Some(f)) => vec![f.to_owned()],
        (true, None) => crate::scan::fixed_drives().iter().map(|d| d.to_string_lossy().trim_end_matches('\\').to_owned()).collect(),
        (false, _) => roots.iter().map(|r| r.trim_end_matches('\\').to_owned()).collect(),
    };
    let mut out: Vec<String> = base
        .into_iter()
        .filter_map(|r| match inner {
            None => Some(r),
            Some(f) if inside_ci(f, &r) => Some(f.to_owned()),
            Some(f) if inside_ci(&r, f) => Some(r),
            Some(_) => None,
        })
        .filter(|r| absolute(r))
        .collect();
    out.sort_by_key(|r| r.len());
    let mut kept: Vec<String> = Vec::new();
    for r in out {
        if !kept.iter().any(|k| inside_ci(&r, k)) {
            kept.push(r);
        }
    }
    kept
}

/// Searches `roots` for files and folders that match `node` and hands batches of matches to
/// `emit` at most every 200 ms; the last batch has `done` set. Setting `stop` ends it.
pub(crate) fn run_search(roots: &[String], node: &Node, limit: u64, now: f64, stop: &AtomicBool, sign: Sign<'_>, emit: &mut dyn FnMut(Batch)) {
    let query = Query::new(node);
    let search = Search {
        query: &query,
        now,
        limit,
        stop,
        sign,
        found: Mutex::default(),
        scanned: AtomicU64::new(0),
        dirs: AtomicU64::new(0),
        current: Mutex::default(),
    };
    let mut walk_roots = Vec::new();
    for root in search_roots(roots, &walk_folders(node)) {
        if let Some(letter) = files::drive_root(&root) {
            if files::stat(&root).is_none() {
                continue;
            }
            search.drive(letter);
            walk_roots.push(Root { path: format!("{letter}:"), meta: None, post: false });
            continue;
        }
        let Some((name, meta)) = files::stat(&root) else { continue };
        if !meta.is_dir() {
            search.file(0, &root, &name, &meta);
            continue;
        }
        let enter = !meta.is_link() && !meta.is_cloud();
        let post = search.folder(0, &root, &name, &meta, enter);
        if enter {
            walk_roots.push(Root { path: root, meta: Some(meta), post });
        }
    }
    std::thread::scope(|s| {
        let walker = s.spawn(|| walk::walk(walk_roots, threads(), stop, &search));
        let mut last = Instant::now();
        loop {
            std::thread::sleep(TICK);
            if walker.is_finished() || stop.load(Ordering::Relaxed) {
                emit(search.batch(true));
                return;
            }
            if last.elapsed() >= BATCH_EVERY {
                emit(search.batch(false));
                last = Instant::now();
            }
        }
    });
}

#[derive(Serialize, Clone, Copy, Default, Debug, PartialEq)]
pub(crate) struct Size {
    pub bytes: u64,
    pub files: u64,
    pub folders: u64,
    pub denied: u64,
}

pub(crate) type SizeCache = Mutex<HashMap<String, (Instant, Size)>>;

struct Sizing<'a> {
    bytes: Vec<AtomicU64>,
    files: Vec<AtomicU64>,
    folders: Vec<AtomicU64>,
    finished: Mutex<Vec<(usize, Size)>>,
    cache: &'a SizeCache,
    stop: &'a AtomicBool,
}

impl Visitor for Sizing<'_> {
    fn entered(&self, _: &str) {}

    fn file(&self, root: usize, _: &str, _: &str, meta: &Meta) {
        self.bytes[root].fetch_add(meta.bytes, Ordering::Relaxed);
        self.files[root].fetch_add(1, Ordering::Relaxed);
    }

    fn folder(&self, root: usize, _: &str, _: &str, _: &Meta, _: bool) -> bool {
        self.folders[root].fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Every folder's total is known once its whole subtree is walked, so measuring a folder
    /// also remembers the size of each folder inside it.
    fn done(&self, dir: &Done) {
        let size = Size { bytes: dir.bytes.unwrap_or(0), files: dir.files, folders: dir.folders, denied: dir.denied };
        if dir.is_root {
            self.finished.lock().unwrap_or_else(|e| e.into_inner()).push((dir.root, size));
        } else if dir.bytes.is_some() && !self.stop.load(Ordering::Relaxed) {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if cache.len() < MAX_CACHED_SIZES {
                cache.insert(dir.path.trim_end_matches('\\').to_lowercase(), (Instant::now(), size));
            }
        }
    }
}

/// Totals the files under each of `paths`, without following links or reading cloud-only
/// files. `emit` gets each path's final size (`done`), and for folders that take longer a
/// running total at most every 500 ms. Finished sizes are kept for 10 minutes.
pub(crate) fn run_sizes(paths: &[String], stop: &AtomicBool, cache: &SizeCache, emit: &mut dyn FnMut(&str, Size, bool)) {
    let mut roots: Vec<(&str, String)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for path in paths.iter().filter(|p| seen.insert(p.as_str())) {
        let dir = path.trim_end_matches('\\');
        let cached = {
            let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.retain(|_, (at, _)| at.elapsed() < SIZES_KEPT_FOR);
            cache.get(&dir.to_lowercase()).map(|(_, size)| *size)
        };
        if let Some(size) = cached {
            emit(path, size, true);
            continue;
        }
        match files::stat(dir) {
            None => emit(path, Size { denied: 1, ..Size::default() }, true),
            Some((_, meta)) if !meta.is_dir() => emit(path, Size { bytes: meta.bytes, files: 1, ..Size::default() }, true),
            Some((_, meta)) if meta.is_link() || meta.is_cloud() => emit(path, Size::default(), true),
            Some(_) => roots.push((path, dir.to_owned())),
        }
    }
    if roots.is_empty() {
        return;
    }
    let counters = || roots.iter().map(|_| AtomicU64::new(0)).collect::<Vec<_>>();
    let sizing = Sizing { bytes: counters(), files: counters(), folders: counters(), finished: Mutex::default(), cache, stop };
    let walk_roots = roots.iter().map(|(_, dir)| Root { path: dir.clone(), meta: None, post: true }).collect();
    std::thread::scope(|s| {
        let walker = s.spawn(|| walk::walk(walk_roots, threads(), stop, &sizing));
        let mut open = vec![true; roots.len()];
        let mut shown = vec![Size::default(); roots.len()];
        let mut last = Instant::now();
        loop {
            std::thread::sleep(TICK);
            let over = walker.is_finished();
            let finished = std::mem::take(&mut *sizing.finished.lock().unwrap_or_else(|e| e.into_inner()));
            for (i, size) in finished {
                open[i] = false;
                cache.lock().unwrap_or_else(|e| e.into_inner()).insert(roots[i].1.to_lowercase(), (Instant::now(), size));
                emit(roots[i].0, size, true);
            }
            if over || stop.load(Ordering::Relaxed) {
                return;
            }
            if last.elapsed() >= SIZE_PROGRESS_EVERY {
                for i in (0..roots.len()).filter(|&i| open[i]) {
                    let running = Size {
                        bytes: sizing.bytes[i].load(Ordering::Relaxed),
                        files: sizing.files[i].load(Ordering::Relaxed),
                        folders: sizing.folders[i].load(Ordering::Relaxed),
                        denied: 0,
                    };
                    if running != shown[i] {
                        emit(roots[i].0, running, false);
                        shown[i] = running;
                    }
                }
                last = Instant::now();
            }
        }
    });
}

#[derive(Serialize, Debug)]
pub struct SignatureView {
    pub status: String,
    pub signer: String,
    pub detail: String,
}

fn signature_of(path: &str, sign: &dyn Fn(&str) -> Signature) -> SignatureView {
    let plain = |status: &str, detail: &str| SignatureView { status: status.into(), signer: String::new(), detail: detail.into() };
    match files::stat(path) {
        None => plain("missing", "The file doesn't exist."),
        Some((_, meta)) if meta.is_dir() => plain("missing", "This is a folder, not a file."),
        Some((_, meta)) if meta.is_cloud() => plain("cloud", "Stored in the cloud only. BTA doesn't download it to check it."),
        Some(_) => {
            let s = sign(path);
            SignatureView { status: s.status, signer: s.signer, detail: s.detail }
        }
    }
}

/// Checks the signatures of `paths` on a few threads at once.
pub(crate) fn check_signatures(paths: &[String], sign: &(dyn Fn(&str) -> Signature + Sync)) -> HashMap<String, SignatureView> {
    let mut unique: Vec<&str> = paths.iter().map(String::as_str).collect();
    unique.sort_unstable();
    unique.dedup();
    let next = AtomicUsize::new(0);
    let out = Mutex::new(HashMap::with_capacity(unique.len()));
    let workers = std::thread::available_parallelism().map_or(2, |n| n.get()).clamp(1, 8).min(unique.len());
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                while let Some(&path) = unique.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let view = signature_of(path, sign);
                    out.lock().unwrap_or_else(|e| e.into_inner()).insert(path.to_owned(), view);
                }
            });
        }
    });
    out.into_inner().unwrap_or_else(|e| e.into_inner())
}

fn known_folder(id: &windows_sys::core::GUID) -> Option<String> {
    let mut raw = null_mut();
    let ok = unsafe { SHGetKnownFolderPath(id, 0, null_mut(), &mut raw) } >= 0;
    let path = if ok { unsafe { crate::util::from_wide(raw) } } else { String::new() };
    unsafe { CoTaskMemFree(raw as *const c_void) };
    Some(path.trim_end_matches('\\').to_owned()).filter(|p| !p.is_empty())
}

/// The folders `in:` knows by name (SPEC 3.4).
#[tauri::command]
pub fn known_folders() -> HashMap<&'static str, String> {
    let ids = [
        ("downloads", FOLDERID_Downloads),
        ("desktop", FOLDERID_Desktop),
        ("documents", FOLDERID_Documents),
        ("pictures", FOLDERID_Pictures),
        ("music", FOLDERID_Music),
        ("videos", FOLDERID_Videos),
        ("home", FOLDERID_Profile),
        ("appdata", FOLDERID_RoamingAppData),
        ("localappdata", FOLDERID_LocalAppData),
        ("programfiles", FOLDERID_ProgramFiles),
        ("programfiles86", FOLDERID_ProgramFilesX86),
        ("programdata", FOLDERID_ProgramData),
        ("windows", FOLDERID_Windows),
        ("system32", FOLDERID_System),
        ("startup", FOLDERID_Startup),
        ("commonstartup", FOLDERID_CommonStartup),
    ];
    let mut out: HashMap<&'static str, String> = ids.iter().filter_map(|(name, id)| known_folder(id).map(|p| (*name, p))).collect();
    let temp = std::env::temp_dir().to_string_lossy().trim_end_matches('\\').to_owned();
    if !temp.is_empty() {
        out.insert("temp", temp);
    }
    out
}

/// Cancel flags of running searches and folder-size jobs by the UI's id, and the sizes
/// computed in the last 10 minutes.
#[derive(Default)]
pub struct Searches {
    searches: Mutex<HashMap<u64, Arc<AtomicBool>>>,
    sizings: Mutex<HashMap<u64, Arc<AtomicBool>>>,
    sizes: SizeCache,
}

type Jobs = Mutex<HashMap<u64, Arc<AtomicBool>>>;

fn begin(jobs: &Jobs, id: u64) -> Arc<AtomicBool> {
    let flag = Arc::new(AtomicBool::new(false));
    if let Some(old) = jobs.lock().unwrap_or_else(|e| e.into_inner()).insert(id, flag.clone()) {
        old.store(true, Ordering::Relaxed);
    }
    flag
}

fn end(jobs: &Jobs, id: u64, flag: &Arc<AtomicBool>) {
    let mut jobs = jobs.lock().unwrap_or_else(|e| e.into_inner());
    if jobs.get(&id).is_some_and(|f| Arc::ptr_eq(f, flag)) {
        jobs.remove(&id);
    }
}

fn cancel(jobs: &Jobs, id: u64) {
    if let Some(flag) = jobs.lock().unwrap_or_else(|e| e.into_inner()).get(&id) {
        flag.store(true, Ordering::Relaxed);
    }
}

#[derive(Serialize, Clone)]
struct Results {
    id: u64,
    #[serde(flatten)]
    batch: Batch,
}

#[derive(Serialize, Clone)]
struct FolderSize<'a> {
    id: u64,
    path: &'a str,
    #[serde(flatten)]
    size: Size,
    done: bool,
}

/// Starts a file search; results arrive as `search-results` events. A `limit` of 0 means
/// no limit.
#[tauri::command]
pub fn search_files(id: u64, roots: Vec<String>, query: Node, limit: u64, app: AppHandle, searches: tauri::State<'_, Searches>) {
    let stop = begin(&searches.searches, id);
    std::thread::spawn(move || {
        let engine = OnceLock::new();
        let sign = |path: &str| Some(engine.get_or_init(|| app.state::<Scans>().engine()).signature(path));
        let limit = if limit == 0 { u64::MAX } else { limit };
        run_search(&roots, &query, limit, now_ms(), &stop, &sign, &mut |batch| {
            let _ = app.emit("search-results", Results { id, batch });
        });
        end(&app.state::<Searches>().searches, id, &stop);
    });
}

#[tauri::command]
pub fn cancel_search(id: u64, searches: tauri::State<'_, Searches>) {
    cancel(&searches.searches, id);
}

/// Starts totalling folders; results arrive as `folder-size` events.
#[tauri::command]
pub fn folder_sizes(id: u64, paths: Vec<String>, app: AppHandle, searches: tauri::State<'_, Searches>) {
    let stop = begin(&searches.sizings, id);
    std::thread::spawn(move || {
        let state = app.state::<Searches>();
        run_sizes(&paths, &stop, &state.sizes, &mut |path, size, done| {
            let _ = app.emit("folder-size", FolderSize { id, path, size, done });
        });
        end(&state.sizings, id, &stop);
    });
}

#[tauri::command]
pub fn cancel_folder_sizes(id: u64, searches: tauri::State<'_, Searches>) {
    cancel(&searches.sizings, id);
}

#[tauri::command]
pub async fn signatures(paths: Vec<String>, app: AppHandle) -> Result<HashMap<String, SignatureView>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let engine = OnceLock::new();
        check_signatures(&paths, &|path| engine.get_or_init(|| app.state::<Scans>().engine()).signature(path))
    })
    .await
    .map_err(|e| e.to_string())
}
