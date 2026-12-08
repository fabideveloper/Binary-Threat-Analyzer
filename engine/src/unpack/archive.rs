//! Zip member extraction with zip bomb protection.

use std::borrow::Cow;
use std::fmt;
use std::io::{self, Cursor, Read};

use flate2::read::DeflateDecoder;
use memchr::memmem;
use zip::result::ZipResult;
use zip::{CompressionMethod, ZipArchive, ZipReadOptions};

/// Caps that stop hostile archives, such as zip bombs and entry floods, from exhausting time or
/// memory. The defaults follow ClamAV's archive limits, scaled to the scanner's 64 MiB file cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// How many archive levels callers should descend. [`zip_members`] never recurses itself.
    pub max_depth: u32,
    /// Members extracted per archive; later ones are listed as [`SkipReason::TooManyEntries`].
    pub max_entries: usize,
    /// Bytes kept per member; a longer member keeps only its start.
    pub max_member_bytes: u64,
    /// Bytes extracted per call, all members together. [`Limits::spend`] shares what is left
    /// with archives nested inside.
    pub max_total_bytes: u64,
    /// Once a member has expanded past 1 MiB, extraction stops if it has grown to more than
    /// this many times its compressed size.
    pub max_ratio: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_depth: 8, max_entries: 10_000, max_member_bytes: 64 << 20, max_total_bytes: 256 << 20, max_ratio: 100 }
    }
}

impl Limits {
    /// Takes the bytes extracted into `members` off `max_total_bytes`, so that archives nested
    /// inside them draw on the same budget instead of a fresh one.
    pub fn spend(&mut self, members: &[Member]) {
        let spent: u64 = members.iter().map(|member| member.data.len() as u64).sum();
        self.max_total_bytes = self.max_total_bytes.saturating_sub(spent);
    }
}

/// One file inside an archive. Directories are left out, and an archive listing several files
/// under one name also yields a nameless member marked [`SkipReason::DuplicateNames`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// The path stored in the archive, never sanitised: it may contain `..` or a drive letter.
    pub name: String,
    /// The decompressed contents, or as much of them as was extracted before `skipped` applied.
    pub data: Vec<u8>,
    /// The uncompressed size the archive claims. Hostile archives misstate it.
    pub declared_size: u64,
    /// Why some or all of the member is missing from `data`; `None` when it was extracted whole.
    pub skipped: Option<SkipReason>,
}

impl Member {
    pub fn encrypted(&self) -> bool {
        self.skipped == Some(SkipReason::Encrypted)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SkipReason {
    /// Password protected. Nothing is extracted: BTA never guesses passwords.
    Encrypted,
    /// Past [`Limits::max_entries`]. Nothing is extracted.
    TooManyEntries,
    /// Longer than [`Limits::max_member_bytes`]; `data` holds the start.
    TooLarge,
    /// Expanded past [`Limits::max_ratio`], the mark of a zip bomb; `data` holds the start.
    RatioExceeded,
    /// [`Limits::max_total_bytes`] ran out; `data` holds whatever fitted.
    BudgetExhausted,
    /// A compression method BTA can't decode, or one whose decoder would need too much memory.
    Unsupported(String),
    /// Corrupt data, a CRC mismatch or a misstated size; `data` holds what could be decoded.
    Damaged(String),
    /// Several files share a name, a trick to show scanners and extractors different files.
    /// The zip crate exposes only the last file under each name, so this marks that the
    /// others went unseen.
    DuplicateNames,
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encrypted => f.write_str("password protected"),
            Self::TooManyEntries => f.write_str("not extracted: the archive holds too many files"),
            Self::TooLarge => f.write_str("too large; only the start was extracted"),
            Self::RatioExceeded => f.write_str("expands like a zip bomb; only the start was extracted"),
            Self::BudgetExhausted => f.write_str("the archive's extraction budget ran out"),
            Self::Unsupported(why) => write!(f, "can't be decompressed: {why}"),
            Self::Damaged(why) => write!(f, "damaged: {why}"),
            Self::DuplicateNames => f.write_str("the archive lists several files under one name; only the last of each was extracted"),
        }
    }
}

const CENTRAL_HEADER: &[u8] = b"PK\x01\x02";
/// The zip crate keeps every central directory entry in memory, about 190 bytes each, while a
/// hostile entry needs only 46 bytes of input. Archives that could list more are refused before
/// parsing.
const MAX_LISTED_ENTRIES: usize = 1 << 18;
/// Small files of repetitive text compress extremely well and are harmless, so the ratio only
/// counts once a member has expanded past this.
const RATIO_FLOOR: u64 = 1 << 20;
/// Enough of a member to recognise its format before extracting the rest.
const HEAD_LEN: u64 = 8;

/// Extracts the files in the zip archive `data` within `limits`. A member that can't be
/// extracted, or only partly, is still listed with the reason, so callers can tell an archive
/// they saw completely from one they didn't. Archives with a prefix, such as self-extractors,
/// open too.
///
/// Nested archives are left to the caller, which keeps one budget for the whole tree:
///
/// ```ignore
/// fn scan_zip(data: &[u8], limits: &mut Limits, depth: u32) {
///     let Ok(members) = zip_members(data, limits) else { return };
///     limits.spend(&members);
///     for member in &members {
///         scan(&member.data);
///         if depth < limits.max_depth && detect(&member.data) == Format::Zip {
///             scan_zip(&member.data, limits, depth + 1);
///         }
///     }
/// }
/// ```
pub fn zip_members(data: &[u8], limits: &Limits) -> Result<Vec<Member>, String> {
    super::contain(|| extract(data, limits, |_| true))
}

/// Like [`zip_members`], but only extracts members whose first bytes satisfy `wanted`. The
/// others are left out of the result.
pub(crate) fn extract(data: &[u8], limits: &Limits, wanted: impl Fn(&[u8]) -> bool) -> Result<Vec<Member>, String> {
    if memmem::find_iter(data, CENTRAL_HEADER).count() > MAX_LISTED_ENTRIES {
        return Err(format!("the archive could list more than {MAX_LISTED_ENTRIES} files"));
    }
    let mut archive = ZipArchive::new(Cursor::new(data)).map_err(|e| format!("not a readable zip archive: {e}"))?;
    let mut members = Vec::new();
    let mut budget = limits.max_total_bytes;
    let mut opened = 0;
    for index in 0..archive.len() {
        let Some(entry) = Entry::read(&archive, index) else { continue };
        if entry.directory && entry.size == 0 && entry.compressed_size == 0 {
            continue;
        }
        let mut member = Member { name: entry.name.clone(), data: Vec::new(), declared_size: entry.size, skipped: None };
        if entry.encrypted {
            member.skipped = Some(SkipReason::Encrypted);
        } else if opened >= limits.max_entries {
            member.skipped = Some(SkipReason::TooManyEntries);
        } else if budget == 0 {
            member.skipped = Some(SkipReason::BudgetExhausted);
        } else {
            opened += 1;
            match read_member(&mut archive, index, &entry, limits, budget, &wanted) {
                Outcome::Unwanted => continue,
                Outcome::Read(data, skipped) => {
                    budget = budget.saturating_sub(data.len() as u64);
                    member.data = data;
                    member.skipped = skipped;
                }
            }
        }
        members.push(member);
    }
    if archive.has_duplicate_names() {
        members.push(Member { name: String::new(), data: Vec::new(), declared_size: 0, skipped: Some(SkipReason::DuplicateNames) });
    }
    Ok(members)
}

struct Entry {
    name: String,
    size: u64,
    compressed_size: u64,
    crc32: u32,
    encrypted: bool,
    directory: bool,
    method: CompressionMethod,
}

impl Entry {
    fn read(archive: &ZipArchive<Cursor<&[u8]>>, index: usize) -> Option<Self> {
        let entry = archive.by_index_data(index).ok()?;
        Some(Self {
            name: entry.name().map_or_else(|_| String::from_utf8_lossy(entry.name_raw()).into_owned(), Cow::into_owned),
            size: entry.size(),
            compressed_size: entry.compressed_size(),
            crc32: entry.crc32(),
            encrypted: entry.encrypted(),
            directory: entry.is_dir(),
            method: entry.compression(),
        })
    }
}

enum Outcome {
    Unwanted,
    Read(Vec<u8>, Option<SkipReason>),
}

fn read_member(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    index: usize,
    entry: &Entry,
    limits: &Limits,
    budget: u64,
    wanted: &impl Fn(&[u8]) -> bool,
) -> Outcome {
    if let Err(reason) = check_decoder(archive, index, entry, limits) {
        return Outcome::Read(Vec::new(), Some(reason));
    }
    let mut reader = match open(archive, index, entry.method) {
        Ok(reader) => reader,
        Err(e) => return Outcome::Read(Vec::new(), Some(SkipReason::Damaged(e.to_string()))),
    };
    let ratio_cap = entry.compressed_size.saturating_mul(limits.max_ratio).max(RATIO_FLOOR);
    let (mut cap, mut limit) = (limits.max_member_bytes, SkipReason::TooLarge);
    for (other, reason) in [(budget, SkipReason::BudgetExhausted), (ratio_cap, SkipReason::RatioExceeded)] {
        if other < cap {
            (cap, limit) = (other, reason);
        }
    }

    let mut data = Vec::new();
    let head = fill(&mut reader, &mut data, HEAD_LEN.min(cap.saturating_add(1)));
    if head.is_ok() && !wanted(&data) {
        return Outcome::Unwanted;
    }
    let result = head.and_then(|()| fill(&mut reader, &mut data, cap.saturating_add(1)));
    let skipped = match result {
        Err(e) => Some(SkipReason::Damaged(e.to_string())),
        Ok(()) if data.len() as u64 > cap => Some(limit),
        Ok(()) if data.len() as u64 != entry.size => Some(SkipReason::Damaged("the archive misstates its size".into())),
        Ok(()) if crc32fast::hash(&data) != entry.crc32 => Some(SkipReason::Damaged("CRC mismatch".into())),
        Ok(()) => None,
    };
    data.truncate(usize::try_from(cap).unwrap_or(usize::MAX));
    data.shrink_to_fit();
    Outcome::Read(data, skipped)
}

/// Accepts the methods this build decodes, except LZMA members that would make the decoder
/// allocate an attacker-chosen dictionary: lzma-rust2 reserves the smaller of the dictionary
/// size in the member's header and its declared size before decoding a single byte.
fn check_decoder(archive: &mut ZipArchive<Cursor<&[u8]>>, index: usize, entry: &Entry, limits: &Limits) -> Result<(), SkipReason> {
    match entry.method {
        CompressionMethod::Stored | CompressionMethod::Deflated | CompressionMethod::Deflate64 | CompressionMethod::Bzip2 => Ok(()),
        CompressionMethod::Lzma => {
            let mut header = [0; 9];
            archive
                .by_index_raw(index)
                .map_err(|e| e.to_string())
                .and_then(|mut raw| raw.read_exact(&mut header).map_err(|e| e.to_string()))
                .map_err(SkipReason::Damaged)?;
            let [_, _, _, _, _, d0, d1, d2, d3] = header;
            let dictionary = u64::from(u32::from_le_bytes([d0, d1, d2, d3]));
            if dictionary.min(entry.size) > limits.max_member_bytes {
                Err(SkipReason::Unsupported(format!("its LZMA dictionary needs {} MiB", dictionary >> 20)))
            } else {
                Ok(())
            }
        }
        other => Err(SkipReason::Unsupported(format!("compression method {other}"))),
    }
}

/// Stored and deflated members are decoded here rather than by the zip crate, which stops at
/// the declared size: an archive understating it would otherwise hide the rest of a member.
fn open<'a>(archive: &'a mut ZipArchive<Cursor<&[u8]>>, index: usize, method: CompressionMethod) -> ZipResult<Box<dyn Read + 'a>> {
    Ok(match method {
        CompressionMethod::Stored => Box::new(archive.by_index_raw(index)?),
        CompressionMethod::Deflated => Box::new(DeflateDecoder::new(archive.by_index_raw(index)?)),
        _ => Box::new(archive.by_index_with_options(index, ZipReadOptions::new().ignore_crc32(true))?),
    })
}

/// Reads until `buffer` holds `target` bytes or `reader` runs dry.
fn fill(reader: &mut impl Read, buffer: &mut Vec<u8>, target: u64) -> io::Result<()> {
    let missing = target.saturating_sub(buffer.len() as u64);
    reader.by_ref().take(missing).read_to_end(buffer).map(drop)
}

#[cfg(test)]
mod tests {
    use super::super::format::{Format, detect};
    use super::super::testkit::{self, Noise, ZipBuilder};
    use super::*;

    fn named<'a>(members: &'a [Member], name: &str) -> &'a Member {
        members.iter().find(|member| member.name == name).unwrap()
    }

    fn damaged_because(member: &Member, cause: &str) -> bool {
        matches!(&member.skipped, Some(SkipReason::Damaged(why)) if why.contains(cause))
    }

    #[test]
    fn extracts_stored_and_deflated_members_but_not_directories() {
        let zip = ZipBuilder::new().directory("docs/").file("docs/readme.txt", b"hello hello hello").stored("tool.exe", b"MZ\x90\x00").build();
        let members = zip_members(&zip, &Limits::default()).unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!(named(&members, "docs/readme.txt").data, b"hello hello hello");
        assert_eq!(named(&members, "tool.exe").data, b"MZ\x90\x00");
        assert!(members.iter().all(|member| member.skipped.is_none() && member.declared_size == member.data.len() as u64));
    }

    #[test]
    fn stops_a_zip_bomb_at_the_ratio_limit_and_still_extracts_the_rest() {
        let zip = ZipBuilder::new().file("bomb.bin", &vec![0; 4 << 20]).file("after.txt", b"still scanned").build();
        let compressed = ZipArchive::new(Cursor::new(&zip[..])).unwrap().by_index_data(0).unwrap().compressed_size();
        let limits = Limits::default();
        let members = zip_members(&zip, &limits).unwrap();
        let bomb = named(&members, "bomb.bin");
        assert_eq!(bomb.skipped, Some(SkipReason::RatioExceeded));
        assert_eq!(bomb.data.len() as u64, (compressed * limits.max_ratio).max(RATIO_FLOOR));
        assert!(bomb.data.len() < 4 << 20 && bomb.data.iter().all(|&byte| byte == 0));
        assert_eq!(named(&members, "after.txt").data, b"still scanned");
    }

    #[test]
    fn keeps_only_the_start_of_an_oversized_member() {
        let data: Vec<u8> = (0..5000_u32).map(|i| (i % 251) as u8).collect();
        let zip = ZipBuilder::new().stored("big.bin", &data).build();
        let members = zip_members(&zip, &Limits { max_member_bytes: 2000, ..Limits::default() }).unwrap();
        assert_eq!((members[0].data.as_slice(), &members[0].skipped), (&data[..2000], &Some(SkipReason::TooLarge)));
    }

    #[test]
    fn shares_the_total_budget_between_members() {
        let zip = ZipBuilder::new().stored("a", &[1; 1000]).stored("b", &[2; 1000]).stored("c", &[3; 1000]).build();
        let members = zip_members(&zip, &Limits { max_total_bytes: 1500, ..Limits::default() }).unwrap();
        let outcome: Vec<_> = members.iter().map(|member| (member.data.len(), member.skipped.clone())).collect();
        assert_eq!(outcome, [(1000, None), (500, Some(SkipReason::BudgetExhausted)), (0, Some(SkipReason::BudgetExhausted))]);
    }

    #[test]
    fn lists_members_past_the_entry_limit_without_extracting_them() {
        let mut builder = ZipBuilder::new();
        for i in 0..20 {
            builder = builder.file(&format!("f{i}.txt"), b"x");
        }
        let members = zip_members(&builder.build(), &Limits { max_entries: 5, ..Limits::default() }).unwrap();
        assert_eq!(members.len(), 20);
        assert!(members[..5].iter().all(|member| member.skipped.is_none() && member.data == b"x"));
        assert!(members[5..].iter().all(|member| member.skipped == Some(SkipReason::TooManyEntries) && member.data.is_empty()));
    }

    #[test]
    fn reports_encrypted_members_without_extracting_them() {
        let zip = ZipBuilder::new().encrypted("invoice.exe", b"MZ hidden payload").file("readme.txt", b"open").build();
        let members = zip_members(&zip, &Limits::default()).unwrap();
        let invoice = named(&members, "invoice.exe");
        assert!(invoice.encrypted() && invoice.data.is_empty());
        assert_eq!(invoice.skipped.as_ref().map(ToString::to_string).as_deref(), Some("password protected"));
        assert_eq!(named(&members, "readme.txt").data, b"open");
    }

    /// Walks nested archives the way `zip_members` documents for callers.
    fn walk(data: &[u8], limits: &mut Limits, depth: u32, seen: &mut Vec<Member>) {
        let Ok(members) = zip_members(data, limits) else { return };
        limits.spend(&members);
        for member in members {
            if depth < limits.max_depth && detect(&member.data) == Format::Zip {
                walk(&member.data, limits, depth + 1, seen);
            }
            seen.push(member);
        }
    }

    fn nested(levels: usize) -> Vec<u8> {
        let mut archive = ZipBuilder::new().file("payload.txt", b"deepest").build();
        for level in (0..levels).rev() {
            archive = ZipBuilder::new().stored(&format!("level{}.zip", level + 1), &archive).file(&format!("note{level}.txt"), b"note").build();
        }
        archive
    }

    #[test]
    fn unpacks_nested_archives_down_to_the_depth_limit() {
        let archive = nested(4);
        let (mut limits, mut seen) = (Limits::default(), Vec::new());
        walk(&archive, &mut limits, 0, &mut seen);
        assert_eq!(named(&seen, "payload.txt").data, b"deepest");
        let extracted: u64 = seen.iter().map(|member| member.data.len() as u64).sum();
        assert_eq!(limits.max_total_bytes, Limits::default().max_total_bytes - extracted);

        let (mut limits, mut seen) = (Limits { max_depth: 2, ..Limits::default() }, Vec::new());
        walk(&archive, &mut limits, 0, &mut seen);
        let names: Vec<_> = seen.iter().map(|member| member.name.as_str()).collect();
        assert!(names.contains(&"level3.zip") && names.contains(&"note2.txt"));
        assert!(!names.contains(&"note3.txt") && !names.contains(&"payload.txt"));
    }

    #[test]
    fn nested_archives_draw_on_the_same_budget() {
        let archive = nested(2);
        let outer = zip_members(&archive, &Limits::default()).unwrap();
        let outer_bytes: u64 = outer.iter().map(|member| member.data.len() as u64).sum();
        let (mut limits, mut seen) = (Limits { max_total_bytes: outer_bytes, ..Limits::default() }, Vec::new());
        walk(&archive, &mut limits, 0, &mut seen);
        assert_eq!(named(&seen, "level2.zip").skipped, Some(SkipReason::BudgetExhausted));
        assert!(seen.iter().all(|member| member.name != "payload.txt"));
    }

    #[test]
    fn flags_damaged_members_and_keeps_what_decoded() {
        let mut zip = ZipBuilder::new().file("a.txt", b"some text, some text").build();
        let central = testkit::central_header(&zip);
        testkit::patch(&mut zip, central + 16, &0xDEAD_BEEF_u32.to_le_bytes());
        let members = zip_members(&zip, &Limits::default()).unwrap();
        assert_eq!(members[0].data, b"some text, some text");
        assert!(damaged_because(&members[0], "CRC"));

        let text: String = (0..3000).map(|i| format!("line {i} of a long text\n")).collect();
        let mut zip = ZipBuilder::new().file("long.txt", text.as_bytes()).build();
        let data_start = 30 + "long.txt".len();
        let middle = data_start + (testkit::central_header(&zip) - data_start) / 2;
        testkit::patch(&mut zip, middle, &[0xFF; 64]);
        let members = zip_members(&zip, &Limits::default()).unwrap();
        assert!(matches!(members[0].skipped, Some(SkipReason::Damaged(_))));
        assert!(members[0].data.len() > 1000 && members[0].data[..1000] == text.as_bytes()[..1000]);
    }

    #[test]
    fn extracts_members_whose_size_is_understated() {
        let text = b"payload hidden past the declared size. ".repeat(50);
        let mut zip = ZipBuilder::new().file("a.txt", &text).build();
        let central = testkit::central_header(&zip);
        testkit::patch(&mut zip, central + 24, &10_u32.to_le_bytes());
        let members = zip_members(&zip, &Limits::default()).unwrap();
        assert_eq!((members[0].data.as_slice(), members[0].declared_size), (text.as_slice(), 10));
        assert!(damaged_because(&members[0], "misstates"));
    }

    fn lzma_member(dictionary: u32, declared_size: u32) -> Vec<u8> {
        let mut data = vec![0x09, 0x14, 0x05, 0x00, 0x5D];
        data.extend(dictionary.to_le_bytes());
        data.extend([0; 64]);
        let mut zip = ZipBuilder::new().stored("x.bin", &data).build();
        testkit::patch(&mut zip, 8, &14_u16.to_le_bytes());
        let central = testkit::central_header(&zip);
        testkit::patch(&mut zip, central + 10, &14_u16.to_le_bytes());
        testkit::patch(&mut zip, central + 24, &declared_size.to_le_bytes());
        zip
    }

    #[test]
    fn refuses_lzma_members_whose_dictionary_would_exhaust_memory() {
        let members = zip_members(&lzma_member(0xFFFF_FFF0, 0xFFFF_FFF0), &Limits::default()).unwrap();
        assert!(matches!(&members[0].skipped, Some(SkipReason::Unsupported(why)) if why.contains("LZMA dictionary")));
        let members = zip_members(&lzma_member(0xFFFF_FFF0, 4096), &Limits::default()).unwrap();
        assert!(matches!(members[0].skipped, Some(SkipReason::Damaged(_))), "a small declared size bounds the dictionary");
        let members = zip_members(&lzma_member(1 << 20, 0xFFFF_FFF0), &Limits::default()).unwrap();
        assert!(matches!(members[0].skipped, Some(SkipReason::Damaged(_))), "a small dictionary is fine");
    }

    #[test]
    fn reports_compression_methods_it_cannot_decode() {
        let mut zip = ZipBuilder::new().stored("x.bin", b"PPMd data").build();
        testkit::patch(&mut zip, 8, &98_u16.to_le_bytes());
        let central = testkit::central_header(&zip);
        testkit::patch(&mut zip, central + 10, &98_u16.to_le_bytes());
        let members = zip_members(&zip, &Limits::default()).unwrap();
        assert!(matches!(&members[0].skipped, Some(SkipReason::Unsupported(_))) && members[0].data.is_empty());
    }

    #[test]
    fn marks_archives_that_hide_files_behind_a_shared_name() {
        let mut zip = ZipBuilder::new().stored("a.txt", b"first").stored("b.txt", b"second").build();
        let second = memmem::find_iter(&zip, CENTRAL_HEADER).nth(1).unwrap();
        testkit::patch(&mut zip, second + 46, b"a.txt");
        let members = zip_members(&zip, &Limits::default()).unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!((members[0].name.as_str(), members[0].data.as_slice()), ("a.txt", &b"second"[..]));
        assert_eq!((members[1].name.as_str(), &members[1].skipped), ("", &Some(SkipReason::DuplicateNames)));
    }

    #[test]
    fn opens_self_extracting_archives() {
        let mut sfx = b"MZ\x90\x00 a stub that unpacks what follows. ".repeat(20);
        sfx.extend(ZipBuilder::new().file("setup.ini", b"[setup]").build());
        assert_eq!(detect(&sfx), Format::Other);
        assert_eq!(zip_members(&sfx, &Limits::default()).unwrap()[0].data, b"[setup]");
    }

    #[test]
    fn rejects_data_that_is_not_a_zip_archive() {
        assert!(zip_members(b"just some text", &Limits::default()).is_err());
        assert!(zip_members(b"", &Limits::default()).is_err());
    }

    #[test]
    fn survives_damaged_archives() {
        let zip = ZipBuilder::new()
            .file("a.txt", &b"alpha beta gamma ".repeat(200))
            .stored("b.bin", &[7; 300])
            .directory("c/")
            .file("c/d.txt", b"delta")
            .build();
        let mut noise = Noise::new(0x5EED);
        for _ in 0..1000 {
            let _ = extract(&noise.mutate(&zip), &Limits::default(), |_| true);
        }
    }
}
