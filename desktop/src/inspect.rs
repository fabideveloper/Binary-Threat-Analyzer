use std::collections::BTreeMap;
use std::io::Read;

use goblin::pe::PE;
use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, IntelFormatter};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::util::{human, version_info};

const READ_LIMIT: u64 = 64 << 20;
const HASH_LIMIT: u64 = 4 << 30;

#[derive(Serialize)]
pub struct Section {
    name: String,
    vaddr: String,
    vsize: String,
    raw: String,
    entropy: f32,
    flags: String,
}

#[derive(Serialize)]
pub struct Library {
    dll: String,
    fns: Vec<String>,
}

#[derive(Serialize)]
pub struct Text {
    off: String,
    s: String,
}

#[derive(Serialize)]
pub struct Line {
    a: String,
    b: String,
    m: String,
    o: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    path: String,
    name: String,
    kind: String,
    size: String,
    sha256: String,
    compiled: Option<u32>,
    entropy: f32,
    desc: String,
    company: String,
    version: String,
    partial: bool,
    sections: Vec<Section>,
    imports: Vec<Library>,
    strings: Vec<Text>,
    disasm: Vec<Line>,
    head: Vec<u8>,
    bars: Vec<f32>,
}

fn entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f32;
    counts.iter().filter(|&&c| c > 0).map(|&c| c as f32 / n).map(|p| -p * p.log2()).sum()
}

fn strings(data: &[u8]) -> Vec<Text> {
    const MIN: usize = 6;
    const MAX: usize = 400;
    let printable = |b: u8| (0x20..0x7f).contains(&b);
    let mut found: Vec<(usize, String)> = Vec::new();
    let mut start = 0;
    for i in 0..=data.len() {
        if i < data.len() && printable(data[i]) {
            continue;
        }
        if i - start >= MIN {
            found.push((start, String::from_utf8_lossy(&data[start..i]).into_owned()));
        }
        start = i + 1;
        if found.len() >= MAX {
            break;
        }
    }
    let mut i = 0;
    let mut wide_found = 0;
    while i + 1 < data.len() && wide_found < MAX / 2 {
        let begin = i;
        let mut s = String::new();
        while i + 1 < data.len() && printable(data[i]) && data[i + 1] == 0 {
            s.push(data[i] as char);
            i += 2;
        }
        if s.len() >= MIN {
            found.push((begin, s));
            wide_found += 1;
        }
        i = if i == begin { i + 1 } else { i };
    }
    found.sort_by_key(|(off, _)| *off);
    found.truncate(MAX);
    found.into_iter().map(|(off, s)| Text { off: format!("{off:08X}"), s }).collect()
}

fn flags(characteristics: u32) -> String {
    [(0x4000_0000, 'R'), (0x8000_0000, 'W'), (0x2000_0000, 'X')]
        .iter()
        .map(|&(bit, c)| if characteristics & bit != 0 { c } else { '-' })
        .collect()
}

fn disassemble(bytes: &[u8], bitness: u32, ip: u64) -> Vec<Line> {
    let mut decoder = Decoder::with_ip(bitness, bytes, ip, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    let mut ins = Instruction::default();
    let mut out = Vec::new();
    while decoder.can_decode() && out.len() < 48 {
        decoder.decode_out(&mut ins);
        let at = (ins.ip() - ip) as usize;
        let (mut m, mut o) = (String::new(), String::new());
        formatter.format_mnemonic(&ins, &mut m);
        formatter.format_all_operands(&ins, &mut o);
        out.push(Line {
            a: if bitness == 64 { format!("{:016X}", ins.ip()) } else { format!("{:08X}", ins.ip()) },
            b: bytes[at..at + ins.len()].iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" "),
            m,
            o,
            label: out.is_empty().then(|| "entry point:".to_owned()),
        });
    }
    out
}

fn pe_details(data: &[u8], report: &mut Report) {
    let Ok(pe) = PE::parse(data) else {
        return;
    };
    let machine = match pe.header.coff_header.machine {
        0x8664 => "x64",
        0x14c => "x86",
        0xaa64 => "ARM64",
        _ => "other CPU",
    };
    let native = pe.header.optional_header.is_some_and(|h| h.windows_fields.subsystem == 1);
    let role = if native { "driver" } else if pe.is_lib { "DLL" } else { "executable" };
    report.kind = format!("{} {role} · {machine}", if pe.is_64 { "PE32+" } else { "PE32" });
    report.compiled = Some(pe.header.coff_header.time_date_stamp).filter(|&t| t != 0);

    let mut entry_offset = None;
    for s in &pe.sections {
        let start = s.pointer_to_raw_data as usize;
        let end = (start + s.size_of_raw_data as usize).min(data.len());
        let raw = data.get(start..end).unwrap_or(&[]);
        if (s.virtual_address..s.virtual_address + s.virtual_size.max(s.size_of_raw_data)).contains(&pe.entry) {
            entry_offset = Some(start + (pe.entry - s.virtual_address) as usize);
        }
        report.sections.push(Section {
            name: s.name().unwrap_or("?").to_owned(),
            vaddr: format!("0x{:08X}", s.virtual_address),
            vsize: format!("0x{:X}", s.virtual_size),
            raw: format!("0x{:X}", s.size_of_raw_data),
            entropy: entropy(raw),
            flags: flags(s.characteristics),
        });
    }

    let mut libs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for imp in &pe.imports {
        let name = if imp.name.is_empty() { format!("Ordinal {}", imp.ordinal) } else { imp.name.to_string() };
        libs.entry(imp.dll.to_owned()).or_default().push(name);
    }
    report.imports = libs.into_iter().map(|(dll, fns)| Library { dll, fns }).collect();

    if let Some(off) = entry_offset.filter(|&o| o < data.len()) {
        let end = (off + 512).min(data.len());
        report.disasm = disassemble(&data[off..end], if pe.is_64 { 64 } else { 32 }, pe.image_base + pe.entry as u64);
    }
}

fn sha256(path: &str) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn inspect(path: &str) -> Result<Report, String> {
    let denied = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::PermissionDenied => "Windows didn't let BTA open this file. It may be in use or protected.".to_owned(),
        std::io::ErrorKind::NotFound => "This file doesn't exist anymore.".to_owned(),
        _ => format!("BTA couldn't read this file: {e}"),
    };
    let size = std::fs::metadata(path).map_err(denied)?.len();
    let mut data = Vec::new();
    std::fs::File::open(path).map_err(denied)?.take(READ_LIMIT).read_to_end(&mut data).map_err(denied)?;
    let info = version_info(path);
    let chunk = data.len().div_ceil(64).max(1);
    let mut report = Report {
        path: path.to_owned(),
        name: path.rsplit('\\').next().unwrap_or(path).to_owned(),
        kind: "Data file".into(),
        size: human(size),
        sha256: if size <= HASH_LIMIT { sha256(path).unwrap_or_default() } else { String::new() },
        compiled: None,
        entropy: entropy(&data),
        desc: info.desc,
        company: info.company,
        version: info.version,
        partial: size > READ_LIMIT,
        sections: Vec::new(),
        imports: Vec::new(),
        strings: strings(&data),
        disasm: Vec::new(),
        head: data.iter().take(256).copied().collect(),
        bars: data.chunks(chunk).map(entropy).collect(),
    };
    if data.starts_with(b"MZ") {
        pe_details(&data, &mut report);
    }
    Ok(report)
}

#[tauri::command]
pub async fn inspect_file(path: String) -> Result<Report, String> {
    tauri::async_runtime::spawn_blocking(move || inspect(&path)).await.map_err(|e| e.to_string())?
}
