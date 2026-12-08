//! MS-OVBA: the compression VBA uses for source code and project metadata (section 2.4.1), and
//! the `dir` stream that lists a project's modules (section 2.3.4.2).

use std::fmt;

use encoding_rs::Encoding;

use super::{u16_at, u32_at};

const CHUNK_LEN: usize = 4096;
const DEFAULT_CODE_PAGE: u16 = 1252;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    NotCompressed,
    BadChunkHeader,
    CopyBeforeChunk,
    Truncated,
    OversizedChunk,
    Limit,
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotCompressed => "it isn't MS-OVBA compressed data",
            Self::BadChunkHeader => "a chunk header is invalid",
            Self::CopyBeforeChunk => "a copy token reaches before the start of its chunk",
            Self::Truncated => "it ends in the middle of a chunk",
            Self::OversizedChunk => "a chunk expands past 4096 bytes",
            Self::Limit => "it expands past the size limit",
        })
    }
}

/// A container that decompressed only partly: `partial` holds the bytes decoded before `fault`.
#[derive(Debug)]
pub(crate) struct Damaged {
    pub partial: Vec<u8>,
    pub fault: Fault,
}

/// Decompresses a CompressedContainer (2.4.1.3.1) into at most `limit` bytes.
pub(crate) fn decompress(container: &[u8], limit: usize) -> Result<Vec<u8>, Damaged> {
    let mut out = Vec::new();
    match decompress_into(container, limit, &mut out) {
        Ok(()) => Ok(out),
        Err(fault) => Err(Damaged { partial: out, fault }),
    }
}

fn decompress_into(container: &[u8], limit: usize, out: &mut Vec<u8>) -> Result<(), Fault> {
    let Some((&0x01, mut rest)) = container.split_first() else {
        return Err(Fault::NotCompressed);
    };
    while let Some((header, body)) = rest.split_first_chunk::<2>() {
        let header = u16::from_le_bytes(*header);
        if header & 0x7000 != 0x3000 {
            return Err(Fault::BadChunkHeader);
        }
        if header & 0x8000 == 0 {
            // A raw chunk always holds 4096 bytes, whatever its size field says (2.4.1.3.3).
            let (raw, tail) = body.split_at(body.len().min(CHUNK_LEN));
            append(out, raw, limit)?;
            if raw.len() < CHUNK_LEN {
                return Err(Fault::Truncated);
            }
            rest = tail;
        } else {
            // The specification clamps a chunk to the end of the container; decoding it anyway
            // keeps the text, and the fault records that the container was cut short.
            let size = usize::from(header & 0x0FFF) + 1;
            let (tokens, tail) = body.split_at(body.len().min(size));
            decompress_chunk(tokens, limit, out)?;
            if tokens.len() < size {
                return Err(Fault::Truncated);
            }
            rest = tail;
        }
    }
    if rest.is_empty() { Ok(()) } else { Err(Fault::Truncated) }
}

/// Decodes the token sequences of one compressed chunk (2.4.1.3.2 to 2.4.1.3.5).
fn decompress_chunk(mut tokens: &[u8], limit: usize, out: &mut Vec<u8>) -> Result<(), Fault> {
    let chunk_start = out.len();
    while let Some((&flags, rest)) = tokens.split_first() {
        tokens = rest;
        for bit in 0..8 {
            let produced = out.len() - chunk_start;
            if flags & (1 << bit) == 0 {
                let Some((&literal, rest)) = tokens.split_first() else { break };
                tokens = rest;
                if produced == CHUNK_LEN {
                    return Err(Fault::OversizedChunk);
                }
                append(out, &[literal], limit)?;
            } else {
                if tokens.is_empty() {
                    break;
                }
                let (token, rest) = tokens.split_first_chunk::<2>().ok_or(Fault::Truncated)?;
                tokens = rest;
                let (offset, length) = unpack(u16::from_le_bytes(*token), produced);
                if offset > produced {
                    return Err(Fault::CopyBeforeChunk);
                }
                if produced + length > CHUNK_LEN {
                    return Err(Fault::OversizedChunk);
                }
                copy_back(out, offset, length, limit)?;
            }
        }
    }
    Ok(())
}

/// Splits a CopyToken into offset and length. The split moves as the chunk fills: the offset
/// gets just enough bits to reach back to the chunk's start, the length the rest (2.4.1.3.19).
fn unpack(token: u16, produced: usize) -> (usize, usize) {
    let bit_count = (usize::BITS - produced.saturating_sub(1).leading_zeros()).clamp(4, 12);
    let length = usize::from(token & (0xFFFF >> bit_count)) + 3;
    let offset = usize::from(token >> (16 - bit_count)) + 1;
    (offset, length)
}

fn append(out: &mut Vec<u8>, bytes: &[u8], limit: usize) -> Result<(), Fault> {
    let room = limit.saturating_sub(out.len());
    let (fits, rest) = bytes.split_at(bytes.len().min(room));
    out.extend_from_slice(fits);
    if rest.is_empty() { Ok(()) } else { Err(Fault::Limit) }
}

/// Repeats `length` bytes starting `offset` back. The source may overlap the bytes being
/// written, which is how a run of one character compresses to a single token.
fn copy_back(out: &mut Vec<u8>, offset: usize, length: usize, limit: usize) -> Result<(), Fault> {
    let count = length.min(limit.saturating_sub(out.len()));
    let source = out.len() - offset;
    if offset >= count {
        out.extend_from_within(source..source + count);
    } else {
        for index in source..source + count {
            out.push(out[index]);
        }
    }
    if count < length { Err(Fault::Limit) } else { Ok(()) }
}

const PROJECTCODEPAGE: u16 = 0x0003;
const PROJECTVERSION: u16 = 0x0009;
const DIR_TERMINATOR: u16 = 0x0010;
const MODULENAME: u16 = 0x0019;
const MODULESTREAMNAME: u16 = 0x001A;
const MODULE_TERMINATOR: u16 = 0x002B;
const MODULEOFFSET: u16 = 0x0031;
const MODULESTREAMNAMEUNICODE: u16 = 0x0032;
const MODULENAMEUNICODE: u16 = 0x0047;

pub(crate) struct Project {
    pub code_page: u16,
    pub modules: Vec<Module>,
}

pub(crate) struct Module {
    pub name: String,
    /// Names the module's stream may have, most trustworthy first.
    pub streams: Vec<String>,
    /// Where the compressed source starts in the stream, after the p-code cache.
    pub text_offset: Option<u32>,
}

#[derive(Default)]
struct ModuleRecords<'a> {
    name: &'a [u8],
    name_unicode: &'a [u8],
    stream: &'a [u8],
    stream_unicode: &'a [u8],
    text_offset: Option<u32>,
}

impl ModuleRecords<'_> {
    /// Prefers the Unicode records, which later Office versions write next to the code page
    /// ones, and falls back to the module's name when no stream name survives.
    fn module(&self, code_page: u16) -> Option<Module> {
        let clean = |text: String| text.trim_end_matches('\0').to_string();
        let names = [clean(utf16(self.name_unicode)), clean(decode(self.name, code_page))];
        let stream_names = [clean(utf16(self.stream_unicode)), clean(decode(self.stream, code_page))];
        let mut streams: Vec<String> = Vec::new();
        for candidate in stream_names.into_iter().chain(names.iter().cloned()) {
            if !candidate.is_empty() && !streams.contains(&candidate) {
                streams.push(candidate);
            }
        }
        let name = names.into_iter().find(|name| !name.is_empty()).or_else(|| streams.first().cloned())?;
        Some(Module { name, streams, text_offset: self.text_offset })
    }
}

/// Reads the code page and module list from a decompressed `dir` stream. Records are walked by
/// their size fields rather than in the order the specification lists them, which copes with
/// optional records added in later revisions (such as PROJECTCOMPATVERSION). Parsing stops at
/// the first record that overruns the stream, keeping the modules described up to there.
pub(crate) fn parse_dir(dir: &[u8], max_modules: usize) -> Project {
    let mut code_page = DEFAULT_CODE_PAGE;
    let mut described = Vec::new();
    let mut current: Option<ModuleRecords> = None;
    let mut rest = dir;
    while described.len() < max_modules {
        let Some((id, body, tail)) = next_record(rest) else { break };
        rest = tail;
        match id {
            PROJECTCODEPAGE => code_page = u16_at(body, 0).unwrap_or(code_page),
            MODULENAME => described.extend(current.replace(ModuleRecords { name: body, ..ModuleRecords::default() })),
            MODULE_TERMINATOR => described.extend(current.take()),
            DIR_TERMINATOR => break,
            _ => {
                if let Some(module) = current.as_mut() {
                    match id {
                        MODULENAMEUNICODE => module.name_unicode = body,
                        MODULESTREAMNAME => module.stream = body,
                        MODULESTREAMNAMEUNICODE => module.stream_unicode = body,
                        MODULEOFFSET => module.text_offset = u32_at(body, 0),
                        _ => {}
                    }
                }
            }
        }
    }
    described.extend(current);
    described.truncate(max_modules);
    let modules = described.iter().filter_map(|records| records.module(code_page)).collect();
    Project { code_page, modules }
}

/// Splits off one record: a 2-byte id, a 4-byte size, then the body.
fn next_record(data: &[u8]) -> Option<(u16, &[u8], &[u8])> {
    let id = u16_at(data, 0)?;
    // PROJECTVERSION's size field always reads 4, yet 6 bytes follow it (see its definition
    // under PROJECTINFORMATION, 2.3.4.2.1).
    let size = if id == PROJECTVERSION { 6 } else { usize::try_from(u32_at(data, 2)?).ok()? };
    let (body, rest) = data.get(6..)?.split_at_checked(size)?;
    Some((id, body, rest))
}

fn utf16(bytes: &[u8]) -> String {
    let units = bytes.as_chunks::<2>().0.iter().map(|pair| u16::from_le_bytes(*pair));
    char::decode_utf16(units).map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER)).collect()
}

/// Decodes text in a project's code page (PROJECTCODEPAGE). Unknown code pages fall back to
/// Windows-1252, the most common one, which maps every byte to some character.
pub(crate) fn decode(bytes: &[u8], code_page: u16) -> String {
    encoding(code_page).decode_without_bom_handling(bytes).0.into_owned()
}

fn encoding(code_page: u16) -> &'static Encoding {
    use encoding_rs::*;
    match code_page {
        866 => IBM866,
        874 => WINDOWS_874,
        932 => SHIFT_JIS,
        936 => GBK,
        949 | 51949 => EUC_KR,
        950 => BIG5,
        1250 => WINDOWS_1250,
        1251 => WINDOWS_1251,
        1253 => WINDOWS_1253,
        1254 => WINDOWS_1254,
        1255 => WINDOWS_1255,
        1256 => WINDOWS_1256,
        1257 => WINDOWS_1257,
        1258 => WINDOWS_1258,
        10000 => MACINTOSH,
        10007 => X_MAC_CYRILLIC,
        20866 => KOI8_R,
        20932 | 51932 => EUC_JP,
        21866 => KOI8_U,
        28592 => ISO_8859_2,
        28593 => ISO_8859_3,
        28594 => ISO_8859_4,
        28595 => ISO_8859_5,
        28596 => ISO_8859_6,
        28597 => ISO_8859_7,
        28598 => ISO_8859_8,
        28603 => ISO_8859_13,
        28605 => ISO_8859_15,
        38598 => ISO_8859_8_I,
        50220..=50222 => ISO_2022_JP,
        54936 => GB18030,
        65001 => UTF_8,
        _ => WINDOWS_1252,
    }
}

#[cfg(test)]
mod tests {
    use super::super::testkit::{self, Noise, TestModule};
    use super::*;

    /// [MS-OVBA] 3.2.1, "No Compression Example".
    const SPEC_LITERALS: (&[u8], &[u8]) = (
        &[
            0x01, 0x19, 0xB0, 0x00, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x00, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F, 0x70, 0x00, 0x71,
            0x72, 0x73, 0x74, 0x75, 0x76, 0x2E,
        ],
        b"abcdefghijklmnopqrstuv.",
    );
    /// [MS-OVBA] 3.2.2, "Normal Compression Example".
    const SPEC_NORMAL: (&[u8], &[u8]) = (
        &[
            0x01, 0x2F, 0xB0, 0x00, 0x23, 0x61, 0x61, 0x61, 0x62, 0x63, 0x64, 0x65, 0x82, 0x66, 0x00, 0x70, 0x61, 0x67, 0x68, 0x69, 0x6A, 0x01, 0x38,
            0x08, 0x61, 0x6B, 0x6C, 0x00, 0x30, 0x6D, 0x6E, 0x6F, 0x70, 0x06, 0x71, 0x02, 0x70, 0x04, 0x10, 0x72, 0x73, 0x74, 0x75, 0x76, 0x10, 0x77,
            0x78, 0x79, 0x7A, 0x00, 0x3C,
        ],
        b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa",
    );
    /// [MS-OVBA] 3.2.3, "Maximum Compression Example": one literal, then one copy token
    /// repeating it 72 times.
    const SPEC_MAXIMUM: (&[u8], &[u8]) = (&[0x01, 0x03, 0xB0, 0x02, 0x61, 0x45, 0x00], &[b'a'; 73]);

    #[test]
    fn decompresses_the_specification_examples() {
        for (compressed, expected) in [SPEC_LITERALS, SPEC_NORMAL, SPEC_MAXIMUM] {
            assert_eq!(decompress(compressed, usize::MAX).unwrap(), expected);
        }
    }

    /// The 3.2.2 example came from Office's own compressor, which picks other copy sources
    /// among equally long matches than the pseudocode in 2.4.1.3.19.4 does. Both are valid.
    #[test]
    fn the_test_compressor_agrees_with_the_specification() {
        assert_eq!(testkit::compress(SPEC_LITERALS.1), SPEC_LITERALS.0);
        assert_eq!(testkit::compress(SPEC_MAXIMUM.1), SPEC_MAXIMUM.0);
        let normal = testkit::compress(SPEC_NORMAL.1);
        assert_eq!(normal.len(), SPEC_NORMAL.0.len());
        assert_eq!(decompress(&normal, usize::MAX).unwrap(), SPEC_NORMAL.1);
    }

    /// Containers Excel 2013 wrote, with the first copy token at output positions 31, 32 and 33,
    /// either side of where offsets grow from 5 to 6 bits. Published in the tests of the `ovba`
    /// crate (MIT licence).
    #[test]
    fn decompresses_containers_written_by_excel() {
        let cases: [(&[u8], &[u8]); 3] = [
            (
                b"\x01\x27\xB0\x00\x41\x74\x74\x72\x69\x62\x75\x74\x00\x65\x20\x56\x42\x5F\x4E\x61\x6D\x00\x65\x20\x3D\x20\x22\x61\x22\x0D\x80\x0A\x61\x62\x63\x64\x65\x66\x06\xF0\x00\x0D\x0A",
                b"Attribute VB_Name = \"a\"\r\nabcdefAttribute\r\n",
            ),
            (
                b"\x01\x28\xB0\x00\x41\x74\x74\x72\x69\x62\x75\x74\x00\x65\x20\x56\x42\x5F\x4E\x61\x6D\x00\x65\x20\x3D\x20\x22\x61\x22\x0D\x00\x0A\x61\x62\x63\x64\x65\x66\x67\x01\x06\xF8\x0D\x0A",
                b"Attribute VB_Name = \"a\"\r\nabcdefgAttribute\r\n",
            ),
            (
                b"\x01\x29\xB0\x00\x41\x74\x74\x72\x69\x62\x75\x74\x00\x65\x20\x56\x42\x5F\x4E\x61\x6D\x00\x65\x20\x3D\x20\x22\x61\x22\x0D\x00\x0A\x61\x62\x63\x64\x65\x66\x67\x02\x68\x06\x80\x0D\x0A",
                b"Attribute VB_Name = \"a\"\r\nabcdefghAttribute\r\n",
            ),
        ];
        for (compressed, expected) in cases {
            assert_eq!(decompress(compressed, usize::MAX).unwrap(), expected);
        }
    }

    #[test]
    fn round_trips_multi_chunk_source() {
        let source: String = (0..400).map(|i| format!("Sub Task{i}()\r\n    Call Helper({}, \"step {i}\")\r\nEnd Sub\r\n", i * 37 % 101)).collect();
        assert!(source.len() > 3 * CHUNK_LEN);
        assert_eq!(decompress(&testkit::compress(source.as_bytes()), usize::MAX).unwrap(), source.as_bytes());
    }

    #[test]
    fn decodes_raw_chunks() {
        let noise = Noise::new(7).bytes(2 * CHUNK_LEN);
        let compressed = testkit::compress(&noise);
        assert_eq!(compressed.len(), 1 + 2 * (2 + CHUNK_LEN), "incompressible data must be stored in raw chunks");
        assert_eq!(&compressed[1..3], &[0xFF, 0x3F]);
        assert_eq!(decompress(&compressed, usize::MAX).unwrap(), noise);
    }

    #[test]
    fn keeps_what_decoded_before_a_fault() {
        let fault = |container: &[u8]| decompress(container, usize::MAX).unwrap_err();
        assert_eq!(fault(b"").fault, Fault::NotCompressed);
        assert_eq!(fault(b"\x02\x19\xB0").fault, Fault::NotCompressed);
        assert_eq!(fault(b"\x01\x19\x00\x00abc").fault, Fault::BadChunkHeader);

        let early_copy = fault(b"\x01\x02\xB0\x01\x00\x00");
        assert_eq!(early_copy.fault, Fault::CopyBeforeChunk);

        let cut_token = fault(b"\x01\x02\xB0\x02a\x00");
        assert_eq!((cut_token.partial.as_slice(), cut_token.fault), (&b"a"[..], Fault::Truncated));

        let overlong = fault(b"\x01\x03\xB0\x02a\xFF\x0F");
        assert_eq!((overlong.partial.as_slice(), overlong.fault), (&b"a"[..], Fault::OversizedChunk));

        let mut raw = vec![0x01, 0xFF, 0x3F];
        raw.extend([b'r'; 100]);
        let short_raw = fault(&raw);
        assert_eq!((short_raw.partial.len(), short_raw.fault), (100, Fault::Truncated));

        let stray = fault(&[SPEC_LITERALS.0, &[0x00]].concat());
        assert_eq!((stray.partial.as_slice(), stray.fault), (SPEC_LITERALS.1, Fault::Truncated));

        let cut = fault(&SPEC_NORMAL.0[..30]);
        assert_eq!(cut.fault, Fault::Truncated);
        assert!(cut.partial.len() > 20 && SPEC_NORMAL.1.starts_with(&cut.partial));
    }

    #[test]
    fn stops_at_the_output_limit() {
        let limited = decompress(SPEC_NORMAL.0, 10).unwrap_err();
        assert_eq!((limited.partial.as_slice(), limited.fault), (&SPEC_NORMAL.1[..10], Fault::Limit));
        let limited = decompress(SPEC_MAXIMUM.0, 40).unwrap_err();
        assert_eq!((limited.partial.as_slice(), limited.fault), (&SPEC_MAXIMUM.1[..40], Fault::Limit));
    }

    #[test]
    fn reads_modules_from_a_dir_stream() {
        let (this_document, module1) = (TestModule::new("ThisDocument", ""), TestModule::new("Module1", ""));
        let dir = testkit::dir_stream(1252, &[(&this_document, 1234), (&module1, 5678)]);
        let project = parse_dir(&dir, usize::MAX);
        assert_eq!(project.code_page, 1252);
        let found: Vec<_> = project.modules.iter().map(|m| (m.name.as_str(), m.streams[0].as_str(), m.text_offset)).collect();
        assert_eq!(found, [("ThisDocument", "ThisDocument", Some(1234)), ("Module1", "Module1", Some(5678))]);
    }

    #[test]
    fn decodes_module_names_in_the_projects_code_page() {
        let name = encoding_rs::WINDOWS_1251.encode("Модуль1").0.into_owned();
        let module = TestModule { name: "Модуль1", mbcs_name: name, unicode_records: false, source: Vec::new() };
        let project = parse_dir(&testkit::dir_stream(1251, &[(&module, 0)]), usize::MAX);
        assert_eq!((project.modules[0].name.as_str(), project.modules[0].streams.as_slice()), ("Модуль1", &["Модуль1".to_string()][..]));
    }

    #[test]
    fn keeps_the_modules_described_before_a_dir_stream_breaks_off() {
        let modules = [TestModule::new("First", ""), TestModule::new("Second", "")];
        let dir = testkit::dir_stream(1252, &[(&modules[0], 10), (&modules[1], 20)]);
        let second = memchr::memmem::find(&dir, b"Second").unwrap();
        let project = parse_dir(&dir[..second + 40], usize::MAX);
        let names: Vec<_> = project.modules.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["First", "Second"]);
        assert_eq!(project.modules[1].text_offset, None);
        assert_eq!(parse_dir(&dir, 1).modules.len(), 1);
    }

    #[test]
    fn survives_arbitrary_input() {
        let mut noise = Noise::new(0xD1CE);
        let valid = testkit::compress(SPEC_NORMAL.1);
        let dir = testkit::dir_stream(1252, &[(&TestModule::new("Module1", ""), 0)]);
        for _ in 0..3000 {
            let len = noise.below(700);
            let random = noise.bytes(len);
            let _ = decompress(&random, 1 << 16);
            let _ = decompress(&[&[0x01][..], &random].concat(), 1 << 16);
            let _ = decompress(&noise.mutate(&valid), 1 << 16);
            let _ = parse_dir(&random, 64);
            let _ = parse_dir(&noise.mutate(&dir), 64);
        }
    }
}
