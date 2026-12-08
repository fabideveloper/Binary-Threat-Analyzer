//! Builders for test inputs: zip archives, compound files, MS-OVBA compressed data, dir
//! streams and whole VBA projects.

use std::io::{Cursor, Write};
use std::path::Path;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use zip::unstable::write::FileOptionsExt;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

pub struct ZipBuilder(ZipWriter<Cursor<Vec<u8>>>);

impl ZipBuilder {
    pub fn new() -> Self {
        Self(ZipWriter::new(Cursor::new(Vec::new())))
    }

    pub fn file(self, name: &str, data: &[u8]) -> Self {
        self.with(name, data, SimpleFileOptions::default().compression_method(CompressionMethod::Deflated))
    }

    pub fn stored(self, name: &str, data: &[u8]) -> Self {
        self.with(name, data, SimpleFileOptions::default().compression_method(CompressionMethod::Stored))
    }

    pub fn encrypted(self, name: &str, data: &[u8]) -> Self {
        let options = SimpleFileOptions::default().with_deprecated_encryption(b"infected").unwrap();
        self.with(name, data, options)
    }

    pub fn directory(mut self, name: &str) -> Self {
        self.0.add_directory(name, SimpleFileOptions::default()).unwrap();
        self
    }

    pub fn build(self) -> Vec<u8> {
        self.0.finish().unwrap().into_inner()
    }

    fn with(mut self, name: &str, data: &[u8], options: SimpleFileOptions) -> Self {
        self.0.start_file(name, options).unwrap();
        self.0.write_all(data).unwrap();
        self
    }
}

/// Offset of the first central directory header in `zip`.
pub fn central_header(zip: &[u8]) -> usize {
    memchr::memmem::find(zip, b"PK\x01\x02").unwrap()
}

pub fn patch(data: &mut [u8], at: usize, bytes: &[u8]) {
    data[at..at + bytes.len()].copy_from_slice(bytes);
}

pub fn compound_file(streams: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    for (path, data) in streams {
        let parent = Path::new(path).parent().unwrap();
        if parent != Path::new("/") {
            file.create_storage_all(parent).unwrap();
        }
        file.create_stream(path).unwrap().write_all(data).unwrap();
    }
    file.flush().unwrap();
    file.into_inner().into_inner()
}

/// MS-OVBA compression as section 2.4.1.3 specifies it, matching rule included: the longest
/// match wins, and the nearest among equally long ones.
pub fn compress(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x01];
    for chunk in data.chunks(4096) {
        let start = out.len();
        out.extend([0, 0]);
        let mut pos = 0;
        while pos < chunk.len() {
            let flag_at = out.len();
            out.push(0);
            for bit in 0..8 {
                if pos == chunk.len() {
                    break;
                }
                let (offset, length) = longest_match(chunk, pos);
                if length >= 3 {
                    let bit_count = bit_count(pos);
                    let token = (((offset - 1) as u16) << (16 - bit_count)) | (length - 3) as u16;
                    out.extend(token.to_le_bytes());
                    out[flag_at] |= 1 << bit;
                    pos += length;
                } else {
                    out.push(chunk[pos]);
                    pos += 1;
                }
            }
        }
        let size = out.len() - start;
        if size > 4098 {
            out.truncate(start);
            out.extend(0x3FFF_u16.to_le_bytes());
            out.extend(chunk);
            out.resize(start + 4098, 0);
        } else {
            let header = 0xB000 | (size - 3) as u16;
            out[start..start + 2].copy_from_slice(&header.to_le_bytes());
        }
    }
    out
}

/// An MS-OVBA container of raw chunks only, as a compressor emits for incompressible data,
/// with the last chunk padded with zeros. Much faster to build than [`compress`] for big inputs.
pub fn store(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x01];
    for chunk in data.chunks(4096) {
        out.extend(0x3FFF_u16.to_le_bytes());
        out.extend(chunk);
        out.resize(out.len() + 4096 - chunk.len(), 0);
    }
    out
}

fn bit_count(pos: usize) -> u32 {
    (usize::BITS - pos.saturating_sub(1).leading_zeros()).max(4)
}

fn longest_match(chunk: &[u8], pos: usize) -> (usize, usize) {
    let mut best = (0, 0);
    for candidate in (0..pos).rev() {
        let length = chunk[candidate..].iter().zip(&chunk[pos..]).take_while(|(a, b)| a == b).count();
        if length > best.1 {
            best = (pos - candidate, length);
        }
    }
    (best.0, best.1.min((0xFFFF >> bit_count(pos)) + 3))
}

pub struct TestModule<'a> {
    pub name: &'a str,
    /// The name in the project's code page.
    pub mbcs_name: Vec<u8>,
    /// Whether the dir stream also carries the Unicode name records.
    pub unicode_records: bool,
    pub source: Vec<u8>,
}

impl<'a> TestModule<'a> {
    pub fn new(name: &'a str, source: &str) -> Self {
        Self { name, mbcs_name: name.as_bytes().to_vec(), unicode_records: true, source: source.as_bytes().to_vec() }
    }
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

#[derive(Default)]
struct Records(Vec<u8>);

impl Records {
    fn add(&mut self, id: u16, body: &[u8]) {
        self.0.extend(id.to_le_bytes());
        self.0.extend((body.len() as u32).to_le_bytes());
        self.0.extend(body);
    }
}

fn sized(text: &[u8]) -> Vec<u8> {
    let mut field = (text.len() as u32).to_le_bytes().to_vec();
    field.extend(text);
    field
}

/// A decompressed dir stream with the records Office writes, in the order MS-OVBA 2.3.4.2
/// lists them, including one reference of each kind.
pub fn dir_stream(code_page: u16, modules: &[(&TestModule, u32)]) -> Vec<u8> {
    let mut dir = Records::default();
    dir.add(0x0001, &3_u32.to_le_bytes());
    dir.add(0x004A, &3_u32.to_le_bytes());
    dir.add(0x0002, &0x0409_u32.to_le_bytes());
    dir.add(0x0014, &0x0409_u32.to_le_bytes());
    dir.add(0x0003, &code_page.to_le_bytes());
    dir.add(0x0004, b"VBAProject");
    dir.add(0x0005, b"");
    dir.add(0x0040, b"");
    dir.add(0x0006, b"");
    dir.add(0x003D, b"");
    dir.add(0x0007, &0_u32.to_le_bytes());
    dir.add(0x0008, &0_u32.to_le_bytes());
    // PROJECTVERSION: Reserved (always 4), VersionMajor, VersionMinor.
    dir.0.extend(0x0009_u16.to_le_bytes());
    dir.0.extend(4_u32.to_le_bytes());
    dir.0.extend(0x5B3C_0AE4_u32.to_le_bytes());
    dir.0.extend(0x0011_u16.to_le_bytes());
    dir.add(0x000C, b"");
    dir.add(0x003C, b"");

    let reserved = [0_u8; 6];
    dir.add(0x0016, b"stdole");
    dir.add(0x003E, &utf16("stdole"));
    let libid = b"*\\G{00020430-0000-0000-C000-000000000046}#2.0#0#C:\\Windows\\System32\\stdole2.tlb#OLE Automation";
    dir.add(0x000D, &[sized(libid), reserved.to_vec()].concat());

    dir.add(0x0016, b"MSForms");
    dir.add(0x003E, &utf16("MSForms"));
    dir.add(0x0033, b"*\\G{0D452EE1-E08F-101A-852E-02608C4D0BB4}#2.0#0#FM20.DLL#Microsoft Forms 2.0 Object Library");
    let twiddled = b"*\\G{0D452EE1-E08F-101A-852E-02608C4D0BB4}#2.0#0#C:\\Windows\\SysWOW64\\FM20.DLL#Forms";
    dir.add(0x002F, &[sized(twiddled), reserved.to_vec()].concat());
    dir.add(0x0016, b"MSForms");
    dir.add(0x003E, &utf16("MSForms"));
    let extended = b"*\\G{F1C4A2D6-0E41-4D53-B8A8-1A4C8B3B0F61}#2.0#0#C:\\Temp\\MSForms.exd#Forms";
    dir.add(0x0030, &[sized(extended), reserved.to_vec(), vec![0x11; 16], 0_u32.to_le_bytes().to_vec()].concat());

    let project = [sized(b"*\\CC:\\Templates\\Normal.dotm"), sized(b"*\\CNormal.dotm"), reserved.to_vec()].concat();
    dir.add(0x0016, b"Normal");
    dir.add(0x003E, &utf16("Normal"));
    dir.add(0x000E, &project);

    dir.add(0x000F, &(modules.len() as u16).to_le_bytes());
    dir.add(0x0013, &0xFFFF_u16.to_le_bytes());
    for (module, offset) in modules {
        dir.add(0x0019, &module.mbcs_name);
        if module.unicode_records {
            dir.add(0x0047, &utf16(module.name));
        }
        dir.add(0x001A, &module.mbcs_name);
        if module.unicode_records {
            dir.add(0x0032, &utf16(module.name));
        }
        dir.add(0x001C, b"");
        dir.add(0x0048, b"");
        dir.add(0x0031, &offset.to_le_bytes());
        dir.add(0x001E, &0_u32.to_le_bytes());
        dir.add(0x002C, &0xFFFF_u16.to_le_bytes());
        dir.add(if module.name.starts_with("This") { 0x0022 } else { 0x0021 }, b"");
        dir.add(0x0025, b"");
        dir.add(0x002B, b"");
    }
    dir.add(0x0010, b"");
    dir.0
}

/// A module stream: compiled p-code (here filler) followed by the compressed source.
pub fn module_stream(source: &[u8], pcode_len: usize) -> Vec<u8> {
    let mut stream: Vec<u8> = (0..pcode_len).map(|i| (i * 7 + 1) as u8).collect();
    stream.extend(compress(source));
    stream
}

/// The streams of a VBA project storage below `root` ("" for a bare vbaProject.bin, "Macros"
/// in a Word 97-2003 document, "_VBA_PROJECT_CUR" in an Excel 97-2003 workbook).
pub fn vba_project(root: &str, code_page: u16, modules: &[TestModule]) -> Vec<(String, Vec<u8>)> {
    let base = if root.is_empty() { String::new() } else { format!("/{root}") };
    let pcode_lens: Vec<usize> = (0..modules.len()).map(|i| 300 + 41 * i).collect();
    let listed: Vec<(&TestModule, u32)> = modules.iter().zip(&pcode_lens).map(|(module, &len)| (module, len as u32)).collect();
    let mut streams = vec![
        (format!("{base}/VBA/dir"), compress(&dir_stream(code_page, &listed))),
        (format!("{base}/VBA/_VBA_PROJECT"), vec![0xCC, 0x61, 0xFF, 0xFF, 0x00, 0x00, 0x00]),
    ];
    for (module, len) in modules.iter().zip(pcode_lens) {
        streams.push((format!("{base}/VBA/{}", module.name), module_stream(&module.source, len)));
    }
    let mut project = String::from("ID=\"{00000000-0000-0000-0000-000000000000}\"\r\n");
    for module in modules {
        project.push_str(&format!("Module={}\r\n", module.name));
    }
    project.push_str("Name=\"VBAProject\"\r\n");
    streams.push((format!("{base}/PROJECT"), project.into_bytes()));
    streams
}

/// A PowerPoint 97-2003 "PowerPoint Document" stream holding `storage` in a compressed
/// ExOleObjStg record, between two unrelated records.
pub fn presentation_stream(storage: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(storage).unwrap();
    let compressed = encoder.finish().unwrap();
    let mut stream = Vec::new();
    let mut record = |ver_instance: u16, kind: u16, body: &[u8]| {
        stream.extend(ver_instance.to_le_bytes());
        stream.extend(kind.to_le_bytes());
        stream.extend((body.len() as u32).to_le_bytes());
        stream.extend(body);
    };
    record(0x000F, 0x03E8, &[0x5A; 40]);
    let mut body = (storage.len() as u32).to_le_bytes().to_vec();
    body.extend(compressed);
    record(0x0010, 0x1011, &body);
    record(0x0000, 0x0FF5, &[0x01; 12]);
    stream
}

/// Deterministic pseudo-random bytes (xorshift64).
pub struct Noise(u64);

impl Noise {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    /// `data` with a few bytes overwritten at random.
    pub fn mutate(&mut self, data: &[u8]) -> Vec<u8> {
        let mut copy = data.to_vec();
        for _ in 0..1 + self.below(8) {
            let at = self.below(copy.len());
            copy[at] = self.next() as u8;
        }
        copy
    }
}
