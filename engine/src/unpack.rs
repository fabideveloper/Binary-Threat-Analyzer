//! Content extraction for scanning: members of zip archives, and VBA macro source code from
//! Office documents.
//!
//! Everything works on bytes already in memory and never touches the file system. Inputs are
//! treated as hostile: every allocation is bounded by [`Limits`] or a fixed cap, formats are
//! recognised by their magic bytes rather than their extension, and malformed data produces
//! an error or a flagged, partial result instead of a panic.

mod archive;
mod format;
mod ovba;
#[cfg(test)]
pub(crate) mod testkit;
mod vba;

pub use archive::{Limits, Member, SkipReason, zip_members};
pub use format::{Format, detect};
pub use vba::{VbaModule, vba_macros};

/// Runs a parser over hostile input. The zip and cfb crates are well tested but not proven
/// panic-free, and one malformed file must never take the scanner down with it.
fn contain<T>(parse: impl FnOnce() -> Result<T, String> + std::panic::UnwindSafe) -> Result<T, String> {
    std::panic::catch_unwind(parse).unwrap_or_else(|_| Err("the file is malformed in a way that crashed its parser".into()))
}

fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    data.get(offset..)?.first_chunk().copied().map(u16::from_le_bytes)
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    data.get(offset..)?.first_chunk().copied().map(u32::from_le_bytes)
}
