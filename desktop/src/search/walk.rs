//! A parallel directory walk that also reports every folder's total size once everything
//! under it has been listed (post-order). Workers share a stack of folders still to list,
//! so memory grows with the width of the folders being walked, never with the whole tree.
//! Links are listed but never entered, and neither are cloud-only folders.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use crate::files::{Meta, enumerate};

pub(crate) struct Root {
    pub path: String,
    /// The root folder's own entry, handed back in `Done`.
    pub meta: Option<Meta>,
    /// Whether to call `done` for the root.
    pub post: bool,
}

/// A folder whose whole subtree has been walked.
pub(crate) struct Done<'a> {
    pub path: &'a str,
    pub meta: Option<&'a Meta>,
    pub root: usize,
    pub is_root: bool,
    /// The total size of the files under it; None when the folder itself couldn't be listed.
    pub bytes: Option<u64>,
    pub files: u64,
    pub folders: u64,
    /// Folders under it (or it itself) that couldn't be listed.
    pub denied: u64,
}

pub(crate) trait Visitor: Sync {
    fn entered(&self, path: &str);
    fn file(&self, root: usize, path: &str, name: &str, meta: &Meta);
    /// A folder found while listing its parent. `enter` says whether the walk goes into it.
    /// Returning true asks for `done` once its subtree is finished.
    fn folder(&self, root: usize, path: &str, name: &str, meta: &Meta, enter: bool) -> bool;
    fn done(&self, dir: &Done);
}

struct Dir {
    path: String,
    meta: Option<Meta>,
    parent: Option<Arc<Dir>>,
    root: usize,
    post: bool,
    /// Its own listing plus every subfolder not finished yet.
    pending: AtomicUsize,
    bytes: AtomicU64,
    files: AtomicU64,
    folders: AtomicU64,
    denied: AtomicU64,
    unreadable: AtomicBool,
}

impl Dir {
    fn new(path: String, meta: Option<Meta>, parent: Option<Arc<Dir>>, root: usize, post: bool) -> Self {
        Dir {
            path,
            meta,
            parent,
            root,
            post,
            pending: AtomicUsize::new(1),
            bytes: AtomicU64::new(0),
            files: AtomicU64::new(0),
            folders: AtomicU64::new(0),
            denied: AtomicU64::new(0),
            unreadable: AtomicBool::new(false),
        }
    }
}

struct Queue {
    dirs: Vec<Arc<Dir>>,
    busy: usize,
    over: bool,
}

struct Shared<'a, V> {
    queue: Mutex<Queue>,
    wake: Condvar,
    stop: &'a AtomicBool,
    visitor: &'a V,
}

/// Walks `roots` with `threads` threads (the caller's included) until done or `stop` is set.
pub(crate) fn walk<V: Visitor>(roots: Vec<Root>, threads: usize, stop: &AtomicBool, visitor: &V) {
    let dirs = roots.into_iter().enumerate().rev().map(|(i, r)| Arc::new(Dir::new(r.path, r.meta, None, i, r.post))).collect();
    let shared = Shared { queue: Mutex::new(Queue { dirs, busy: 0, over: false }), wake: Condvar::new(), stop, visitor };
    std::thread::scope(|s| {
        for _ in 1..threads.max(1) {
            s.spawn(|| shared.work());
        }
        shared.work();
    });
}

impl<V: Visitor> Shared<'_, V> {
    fn lock(&self) -> std::sync::MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn work(&self) {
        let mut path = String::new();
        while let Some(dir) = self.next() {
            self.list(&dir, &mut path);
            self.release(dir);
            let mut q = self.lock();
            q.busy -= 1;
            if q.busy == 0 && q.dirs.is_empty() {
                self.wake.notify_all();
            }
        }
    }

    fn next(&self) -> Option<Arc<Dir>> {
        let mut q = self.lock();
        loop {
            if q.over || self.stop.load(Ordering::Relaxed) {
                q.over = true;
                self.wake.notify_all();
                return None;
            }
            if let Some(dir) = q.dirs.pop() {
                q.busy += 1;
                return Some(dir);
            }
            if q.busy == 0 {
                q.over = true;
                self.wake.notify_all();
                return None;
            }
            q = self.wake.wait_timeout(q, Duration::from_millis(50)).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    fn list(&self, dir: &Arc<Dir>, path: &mut String) {
        self.visitor.entered(&dir.path);
        let mut children = Vec::new();
        let listed = enumerate(&dir.path, |name, meta| {
            if self.stop.load(Ordering::Relaxed) {
                return false;
            }
            path.clear();
            path.push_str(&dir.path);
            path.push('\\');
            path.push_str(name);
            if meta.is_dir() {
                let enter = !meta.is_link() && !meta.is_cloud();
                let post = self.visitor.folder(dir.root, path, name, meta, enter);
                dir.folders.fetch_add(1, Ordering::Relaxed);
                if enter {
                    dir.pending.fetch_add(1, Ordering::Relaxed);
                    children.push(Arc::new(Dir::new(path.clone(), post.then_some(*meta), Some(dir.clone()), dir.root, post)));
                }
            } else {
                self.visitor.file(dir.root, path, name, meta);
                dir.files.fetch_add(1, Ordering::Relaxed);
                dir.bytes.fetch_add(meta.bytes, Ordering::Relaxed);
            }
            true
        });
        if listed.is_err() {
            dir.unreadable.store(true, Ordering::Relaxed);
        }
        if !children.is_empty() {
            self.lock().dirs.extend(children.into_iter().rev());
            self.wake.notify_all();
        }
    }

    /// Ends one piece of work on `dir`. The last one finishes the folder, which adds its
    /// totals to its parent and may finish the parent in turn.
    fn release(&self, dir: Arc<Dir>) {
        let mut dir = dir;
        loop {
            if dir.pending.fetch_sub(1, Ordering::AcqRel) != 1 {
                return;
            }
            let unreadable = dir.unreadable.load(Ordering::Relaxed);
            let bytes = dir.bytes.load(Ordering::Relaxed);
            let files = dir.files.load(Ordering::Relaxed);
            let folders = dir.folders.load(Ordering::Relaxed);
            let denied = dir.denied.load(Ordering::Relaxed) + u64::from(unreadable);
            if dir.post && !self.stop.load(Ordering::Relaxed) {
                self.visitor.done(&Done {
                    path: &dir.path,
                    meta: dir.meta.as_ref(),
                    root: dir.root,
                    is_root: dir.parent.is_none(),
                    bytes: (!unreadable).then_some(bytes),
                    files,
                    folders,
                    denied,
                });
            }
            let Some(parent) = dir.parent.clone() else { return };
            parent.bytes.fetch_add(bytes, Ordering::Relaxed);
            parent.files.fetch_add(files, Ordering::Relaxed);
            parent.folders.fetch_add(folders, Ordering::Relaxed);
            parent.denied.fetch_add(denied, Ordering::Relaxed);
            dir = parent;
        }
    }
}
