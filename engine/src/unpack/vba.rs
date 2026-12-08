//! VBA macro source extraction from Office documents.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::io::{self, Cursor, Read};
use std::path::{Component, Path, PathBuf};

use cfb::CompoundFile;
use flate2::read::ZlibDecoder;
use memchr::memmem;

use super::archive::{self, Limits};
use super::format::{self, CFB_MAGIC, Format};
use super::ovba;
use super::{u16_at, u32_at};

/// One VBA module recovered from a document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VbaModule {
    /// The module's name as the VBA editor shows it. Empty for a project whose module list
    /// couldn't be read at all, which is still reported so that its macros aren't missed.
    pub name: String,
    /// Where the source lives: `Macros/VBA/ThisDocument` in a Word 97-2003 file, or
    /// `word/vbaProject.bin/VBA/Module1` inside an OOXML package.
    pub stream: String,
    /// The decompressed source code, decoded from the project's code page.
    pub code: String,
    /// What went wrong reading the source, if anything; `code` then holds what was recovered.
    pub problem: Option<String>,
}

impl VbaModule {
    fn unreadable(stream: &str, problem: impl Into<String>) -> Self {
        Self { name: String::new(), stream: stream.to_string(), code: String::new(), problem: Some(problem.into()) }
    }
}

type Storage<'a> = CompoundFile<Cursor<&'a [u8]>>;

const PRESENTATION: &str = "/PowerPoint Document";
/// Real module streams are well under a megabyte.
const MAX_STREAM_BYTES: u64 = 64 << 20;
const MAX_EMBEDDED_BYTES: u64 = 64 << 20;
const MAX_EMBEDDED_STORAGES: usize = 64;

/// What one call may still produce. MS-OVBA expands data up to about 700 times and a compound
/// file can hold thousands of VBA projects, so a few megabytes of input could otherwise demand
/// gigabytes of output. Both limits are far above what genuine documents need.
struct Budget {
    bytes: usize,
    modules: usize,
}

impl Budget {
    fn new() -> Self {
        Self { bytes: 64 << 20, modules: 10_000 }
    }

    /// Decompresses within the bytes left and charges them for the output.
    fn decompress(&mut self, container: &[u8]) -> Result<Vec<u8>, ovba::Damaged> {
        let result = ovba::decompress(container, self.bytes);
        let produced = match &result {
            Ok(data) => data.len(),
            Err(damaged) => damaged.partial.len(),
        };
        self.bytes = self.bytes.saturating_sub(produced);
        result
    }
}

/// Extracts the source code of every VBA module in `data`, which may be an Office 97-2003
/// document (Word, Excel, PowerPoint, or anything else keeping VBA in a compound file), an
/// OOXML package (.docm, .xlsm, .pptm, or a macro-enabled file under any other name), or a
/// bare `vbaProject.bin`. Data of any other kind holds no macros and yields none.
pub fn vba_macros(data: &[u8]) -> Result<Vec<VbaModule>, String> {
    super::contain(|| {
        let mut budget = Budget::new();
        match format::detect(data) {
            Format::Ole => from_compound_file(data, "", true, &mut budget),
            Format::Zip => from_package(data, &mut budget),
            Format::Other => Ok(Vec::new()),
        }
    })
}

/// OOXML packages keep the VBA project in a compound file part, normally `vbaProject.bin`.
/// Every compound file part is searched whatever its name, which also finds the macros of
/// legacy documents embedded in the package.
fn from_package(data: &[u8], budget: &mut Budget) -> Result<Vec<VbaModule>, String> {
    let parts = archive::extract(data, &Limits::default(), |head| head.starts_with(&CFB_MAGIC))?;
    let mut modules = Vec::new();
    for part in parts.iter().filter(|part| part.data.starts_with(&CFB_MAGIC)) {
        match from_compound_file(&part.data, &part.name, true, budget) {
            Ok(found) => modules.extend(found),
            Err(e) if budget.modules > 0 && part.name.to_ascii_lowercase().ends_with("vbaproject.bin") => {
                budget.modules -= 1;
                modules.push(VbaModule::unreadable(&part.name, e));
            }
            Err(_) => {}
        }
    }
    Ok(modules)
}

fn from_compound_file(data: &[u8], origin: &str, search_presentation: bool, budget: &mut Budget) -> Result<Vec<VbaModule>, String> {
    check_difat(data)?;
    let mut file = CompoundFile::open(Cursor::new(data)).map_err(|e| format!("not a readable compound file: {e}"))?;
    let projects: Vec<PathBuf> = file
        .walk()
        .filter(|entry| entry.is_storage() && entry.name().eq_ignore_ascii_case("VBA"))
        .map(|entry| entry.path().to_path_buf())
        .collect();
    let mut modules = Vec::new();
    for vba in &projects {
        modules.extend(read_project(&mut file, vba, origin, budget));
    }
    if search_presentation && file.is_stream(PRESENTATION) {
        let origin = join(origin, PRESENTATION.trim_start_matches('/'));
        let stream = read_stream(&mut file, Path::new(PRESENTATION)).unwrap_or_default();
        for storage in embedded_storages(&stream) {
            if let Ok(found) = from_compound_file(&storage, &origin, false, budget) {
                modules.extend(found);
            }
        }
    }
    Ok(modules)
}

/// The streams directly inside a VBA storage as (name, path), keyed by lower-cased name since
/// stream names compare case-insensitively.
type Streams = BTreeMap<String, (String, PathBuf)>;

fn read_project(file: &mut Storage, vba: &Path, origin: &str, budget: &mut Budget) -> Vec<VbaModule> {
    let streams: Streams = file
        .read_storage(vba)
        .map(|entries| {
            entries
                .filter(|entry| entry.is_stream())
                .map(|entry| (entry.name().to_lowercase(), (entry.name().to_string(), entry.path().to_path_buf())))
                .collect()
        })
        .unwrap_or_default();
    let Some((_, dir_path)) = streams.get("dir") else { return Vec::new() };
    if budget.modules == 0 {
        return Vec::new();
    }
    let location = join(origin, &display(vba));
    let modules = match read_stream(file, dir_path) {
        Ok(dir) => read_modules(file, &streams, &location, &dir, budget),
        Err(e) => vec![VbaModule::unreadable(&location, format!("the dir stream can't be read: {e}"))],
    };
    budget.modules = budget.modules.saturating_sub(modules.len());
    modules
}

fn read_modules(file: &mut Storage, streams: &Streams, location: &str, dir: &[u8], budget: &mut Budget) -> Vec<VbaModule> {
    let (dir, dir_fault) = match budget.decompress(dir) {
        Ok(dir) => (dir, None),
        Err(damaged) => (damaged.partial, Some(damaged.fault)),
    };
    let project = ovba::parse_dir(&dir, budget.modules);
    if project.modules.is_empty() {
        let recovered = recover_modules(file, streams, location, project.code_page, budget);
        return match dir_fault {
            Some(fault) if recovered.is_empty() => vec![VbaModule::unreadable(location, format!("the dir stream is damaged: {fault}"))],
            _ => recovered,
        };
    }
    let mut claimed = HashSet::new();
    project.modules.iter().map(|module| read_module(file, streams, location, module, project.code_page, &mut claimed, budget)).collect()
}

fn read_module(
    file: &mut Storage,
    streams: &Streams,
    location: &str,
    module: &ovba::Module,
    code_page: u16,
    claimed: &mut HashSet<PathBuf>,
    budget: &mut Budget,
) -> VbaModule {
    let found = module.streams.iter().find_map(|name| streams.get(&name.to_lowercase()));
    let stream_name = found.map(|(name, _)| name).or(module.streams.first()).unwrap_or(&module.name);
    let mut result = VbaModule { name: module.name.clone(), stream: join(location, stream_name), code: String::new(), problem: None };
    let Some((_, path)) = found else {
        result.problem = Some("its stream is missing".into());
        return result;
    };
    if !claimed.insert(path.clone()) {
        result.problem = Some("another module claims the same stream".into());
        return result;
    }
    match read_stream(file, path) {
        Ok(stream) => {
            let (source, problem) = source_code(&stream, module.text_offset, budget);
            result.code = ovba::decode(&source, code_page);
            result.problem = problem;
        }
        Err(e) => result.problem = Some(format!("its stream can't be read: {e}")),
    }
    result
}

/// Decompresses a module's source, which starts `text_offset` bytes into its stream, after the
/// compiled p-code. A wrong offset or a damaged container falls back to searching the stream.
fn source_code(stream: &[u8], text_offset: Option<u32>, budget: &mut Budget) -> (Vec<u8>, Option<String>) {
    const SEARCHED: &str = "the dir stream gives a wrong source offset; the source was found by searching";
    let offset = text_offset.and_then(|offset| usize::try_from(offset).ok());
    let at_offset = match offset.and_then(|offset| stream.get(offset..)).map(|container| budget.decompress(container)) {
        Some(Ok(source)) => return (source, None),
        Some(Err(damaged)) => Some(damaged),
        None => None,
    };
    let searched = find_source(stream)
        .filter(|&start| Some(start) != offset)
        .map(|start| budget.decompress(stream.get(start..).unwrap_or_default()));
    match (at_offset, searched) {
        (_, Some(Ok(source))) => (source, Some(SEARCHED.into())),
        (at_offset, Some(Err(found))) if at_offset.as_ref().is_none_or(|damaged| found.partial.len() > damaged.partial.len()) => {
            (found.partial, Some(format!("{SEARCHED}, but it is damaged: {}", found.fault)))
        }
        (Some(damaged), _) => (damaged.partial, Some(format!("the source is damaged: {}", damaged.fault))),
        (None, _) => (Vec::new(), Some("the source offset lies outside the stream".into())),
    }
}

/// Every module's source opens with `Attribute VB_Name`, so its compressed form opens with a
/// chunk header, then a zero flag byte and the eight literals "Attribut".
fn find_source(stream: &[u8]) -> Option<usize> {
    memmem::find_iter(stream, b"\x00Attribut").filter_map(|at| at.checked_sub(3)).find(|&start| {
        stream.get(start) == Some(&0x01) && u16_at(stream, start + 1).is_some_and(|header| header & 0xF000 == 0xB000)
    })
}

/// Without a usable dir stream, a stream in the VBA storage whose contents decompress like
/// module source is taken to be a module named after its stream.
fn recover_modules(file: &mut Storage, streams: &Streams, location: &str, code_page: u16, budget: &mut Budget) -> Vec<VbaModule> {
    let mut modules = Vec::new();
    for (lower, (name, path)) in streams {
        if modules.len() == budget.modules {
            break;
        }
        if lower == "dir" || lower == "_vba_project" || lower.starts_with("__srp_") {
            continue;
        }
        let Ok(stream) = read_stream(file, path) else { continue };
        let Some(start) = find_source(&stream) else { continue };
        let source = match budget.decompress(stream.get(start..).unwrap_or_default()) {
            Ok(source) => source,
            Err(damaged) => damaged.partial,
        };
        modules.push(VbaModule {
            name: name.clone(),
            stream: join(location, name),
            code: ovba::decode(&source, code_page),
            problem: Some("the dir stream is unusable; the module was found by searching its storage".into()),
        });
    }
    modules
}

/// PowerPoint 97-2003 keeps its VBA project as a compound file serialised into the
/// "PowerPoint Document" stream, inside an ExOleObjStg record that is usually zlib compressed
/// ([MS-PPT], ExOleObjStgCompressedAtom and ExOleObjStgUncompressedAtom). The records are
/// found by their header rather than by walking the presentation's own structures.
fn embedded_storages(stream: &[u8]) -> Vec<Cow<'_, [u8]>> {
    const EX_OLE_OBJ_STG: [u8; 2] = 0x1011_u16.to_le_bytes();
    let mut storages = Vec::new();
    let mut budget = MAX_EMBEDDED_BYTES;
    for at in memmem::find_iter(stream, &EX_OLE_OBJ_STG) {
        if storages.len() == MAX_EMBEDDED_STORAGES || budget == 0 {
            break;
        }
        let compressed = match at.checked_sub(2).and_then(|start| u16_at(stream, start)) {
            Some(0x0010) => true,
            Some(0x0000) => false,
            _ => continue,
        };
        let body = u32_at(stream, at + 2).and_then(|len| stream.get(at + 6..)?.get(..usize::try_from(len).ok()?));
        let Some(body) = body else { continue };
        let storage = if compressed { inflate(body, &mut budget) } else { Some(Cow::Borrowed(body)) };
        if let Some(storage) = storage.filter(|storage| storage.starts_with(&CFB_MAGIC)) {
            storages.push(storage);
        }
    }
    storages
}

/// Inflates an ExOleObjStgCompressedAtom body: the inflated size, then a zlib stream.
fn inflate(body: &[u8], budget: &mut u64) -> Option<Cow<'static, [u8]>> {
    let size = u64::from(u32_at(body, 0)?);
    let mut storage = Vec::new();
    let result = ZlibDecoder::new(body.get(4..)?).take(size.min(*budget)).read_to_end(&mut storage);
    *budget = budget.saturating_sub(storage.len() as u64);
    result.ok()?;
    Some(Cow::Owned(storage))
}

/// cfb loads every FAT sector the DIFAT lists before validating anything, so a DIFAT chain
/// naming the same sectors over and over makes a small file allocate gigabytes. Legitimate
/// files never list more FAT sectors than they hold; the other malformations cfb rejects
/// itself, so this only measures the chain.
fn check_difat(data: &[u8]) -> Result<(), String> {
    const END_OF_CHAIN: u32 = 0xFFFF_FFFE;
    const FREE_SECTOR: u32 = 0xFFFF_FFFF;
    let sector_len: usize = match u16_at(data, 0x1E) {
        Some(9) => 512,
        Some(12) => 4096,
        _ => return Ok(()),
    };
    let sectors = data.len().div_ceil(sector_len).saturating_sub(1);
    let entries_per_sector = sector_len / 4 - 1;
    let longest_chain = sectors / entries_per_sector + 1;
    let mut next = u32_at(data, 0x44).unwrap_or(END_OF_CHAIN);
    let mut chain = 0;
    while next != END_OF_CHAIN && next != FREE_SECTOR {
        chain += 1;
        if chain > longest_chain {
            return Err("the compound file's DIFAT lists more FAT sectors than the file holds".into());
        }
        let Some(link) = usize::try_from(next).ok().and_then(|sector| sector.checked_add(2)?.checked_mul(sector_len)?.checked_sub(4)) else {
            return Ok(());
        };
        match u32_at(data, link) {
            Some(sector) => next = sector,
            None => return Ok(()),
        }
    }
    Ok(())
}

fn read_stream(file: &mut Storage, path: &Path) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    file.open_stream(path)?.take(MAX_STREAM_BYTES).read_to_end(&mut data)?;
    Ok(data)
}

fn display(path: &Path) -> String {
    let names: Vec<_> = path
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name.to_string_lossy()),
            _ => None,
        })
        .collect();
    names.join("/")
}

fn join(origin: &str, path: &str) -> String {
    if origin.is_empty() { path.to_string() } else { format!("{origin}/{path}") }
}

#[cfg(test)]
mod tests {
    use super::super::testkit::{self, Noise, TestModule, ZipBuilder};
    use super::*;

    const THIS_DOCUMENT: &str = "Attribute VB_Name = \"ThisDocument\"\r\nAttribute VB_Base = \"1Normal.ThisDocument\"\r\n\
        Attribute VB_Creatable = False\r\nPrivate Sub Document_Open()\r\n    Module1.Run\r\nEnd Sub\r\n";
    const MODULE1: &str = "Attribute VB_Name = \"Module1\"\r\nSub Run()\r\n    Dim shell As Object\r\n\
        Set shell = CreateObject(\"WScript.Shell\")\r\n    shell.Run \"powershell -nop -w hidden -enc SQBFAFgA\", 0\r\nEnd Sub\r\n";

    fn modules() -> Vec<TestModule<'static>> {
        vec![TestModule::new("ThisDocument", THIS_DOCUMENT), TestModule::new("Module1", MODULE1)]
    }

    fn vba_project_bin() -> Vec<u8> {
        testkit::compound_file(&testkit::vba_project("", 1252, &modules()))
    }

    fn assert_both_modules(found: &[VbaModule], location: &str) {
        let expected = [("ThisDocument", THIS_DOCUMENT), ("Module1", MODULE1)].map(|(name, code)| VbaModule {
            name: name.into(),
            stream: format!("{location}VBA/{name}"),
            code: code.into(),
            problem: None,
        });
        assert_eq!(found, expected);
    }

    #[test]
    fn reads_a_bare_vba_project() {
        assert_both_modules(&vba_macros(&vba_project_bin()).unwrap(), "");
    }

    #[test]
    fn reads_word_and_excel_97_2003_files() {
        let mut doc = testkit::vba_project("Macros", 1252, &modules());
        doc.push(("/WordDocument".into(), vec![0xEC, 0xA5, 0xC1, 0x00]));
        assert_both_modules(&vba_macros(&testkit::compound_file(&doc)).unwrap(), "Macros/");

        let mut xls = testkit::vba_project("_VBA_PROJECT_CUR", 1252, &modules());
        xls.push(("/Workbook".into(), vec![0x09, 0x08, 0x10, 0x00]));
        assert_both_modules(&vba_macros(&testkit::compound_file(&xls)).unwrap(), "_VBA_PROJECT_CUR/");
    }

    #[test]
    fn reads_powerpoint_97_2003_files() {
        let ppt = testkit::compound_file(&[
            ("/Current User".into(), vec![0x14; 20]),
            ("/PowerPoint Document".into(), testkit::presentation_stream(&vba_project_bin())),
        ]);
        assert_both_modules(&vba_macros(&ppt).unwrap(), "PowerPoint Document/");
    }

    #[test]
    fn finds_uncompressed_storages_in_presentations() {
        let project = vba_project_bin();
        let mut stream = vec![0x00, 0x00, 0x11, 0x10];
        stream.extend((project.len() as u32).to_le_bytes());
        stream.extend(&project);
        let storages = embedded_storages(&stream);
        assert_eq!(storages.len(), 1);
        assert_eq!(&*storages[0], project.as_slice());
    }

    #[test]
    fn finds_the_vba_project_in_ooxml_packages_whatever_its_name() {
        let project = vba_project_bin();
        let docm = ZipBuilder::new()
            .file("[Content_Types].xml", b"<Types/>")
            .file("word/document.xml", b"<w:document/>")
            .file("word/vbaProject.bin", &project)
            .build();
        assert_both_modules(&vba_macros(&docm).unwrap(), "word/vbaProject.bin/");

        let disguised = ZipBuilder::new().file("[Content_Types].xml", b"<Types/>").file("word/media/image1.png", &project).build();
        assert_both_modules(&vba_macros(&disguised).unwrap(), "word/media/image1.png/");

        let docx = ZipBuilder::new().file("[Content_Types].xml", b"<Types/>").file("word/document.xml", b"<w:document/>").build();
        assert!(vba_macros(&docx).unwrap().is_empty());
    }

    #[test]
    fn decodes_names_and_source_in_the_projects_code_page() {
        let source = "Attribute VB_Name = \"Модуль1\"\r\nSub Привет()\r\n    MsgBox \"Здравствуйте\"\r\nEnd Sub\r\n";
        let encode = |text: &str| encoding_rs::WINDOWS_1251.encode(text).0.into_owned();
        let module = TestModule { name: "Модуль1", mbcs_name: encode("Модуль1"), unicode_records: false, source: encode(source) };
        let found = vba_macros(&testkit::compound_file(&testkit::vba_project("", 1251, &[module]))).unwrap();
        assert_eq!((found[0].name.as_str(), found[0].code.as_str(), &found[0].problem), ("Модуль1", source, &None));
    }

    /// A project whose one module keeps its source 300 bytes into the stream, minus `cut` bytes
    /// at the end.
    fn project_with_offset(text_offset: u32, cut: usize) -> Vec<u8> {
        let module = TestModule::new("Module1", MODULE1);
        let mut stream = testkit::module_stream(&module.source, 300);
        stream.truncate(stream.len() - cut);
        testkit::compound_file(&[
            ("/VBA/dir".into(), testkit::compress(&testkit::dir_stream(1252, &[(&module, text_offset)]))),
            ("/VBA/Module1".into(), stream),
        ])
    }

    #[test]
    fn finds_the_source_when_the_dir_stream_gives_a_wrong_offset() {
        for wrong in [5, 299, 301, 1_000_000] {
            let found = vba_macros(&project_with_offset(wrong, 0)).unwrap();
            assert_eq!(found[0].code, MODULE1, "offset {wrong}");
            assert!(found[0].problem.as_deref().is_some_and(|problem| problem.contains("wrong source offset")));
        }
        assert_eq!(vba_macros(&project_with_offset(300, 0)).unwrap()[0].problem, None);
    }

    #[test]
    fn keeps_the_searched_source_when_it_is_damaged_too() {
        let found = vba_macros(&project_with_offset(7, 20)).unwrap();
        assert!(found[0].problem.as_deref().is_some_and(|problem| problem.contains("but it is damaged")), "{:?}", found[0]);
        assert!(found[0].code.len() > 50 && MODULE1.starts_with(&found[0].code));
    }

    #[test]
    fn recovers_modules_when_the_dir_stream_is_unusable() {
        let mut streams = testkit::vba_project("", 1252, &modules());
        streams[0].1 = b"\x01 not a dir stream".to_vec();
        let found = vba_macros(&testkit::compound_file(&streams)).unwrap();
        let recovered: Vec<_> = found.iter().map(|module| (module.name.as_str(), module.code.as_str())).collect();
        assert_eq!(recovered, [("Module1", MODULE1), ("ThisDocument", THIS_DOCUMENT)]);
        assert!(found.iter().all(|module| module.problem.as_deref().is_some_and(|problem| problem.contains("dir stream is unusable"))));
    }

    #[test]
    fn reports_a_project_whose_modules_cannot_be_found() {
        let streams = [
            ("/Macros/VBA/dir".to_string(), b"\x01 not a dir stream".to_vec()),
            ("/Macros/VBA/Module1".to_string(), b"no source in here".to_vec()),
        ];
        let found = vba_macros(&testkit::compound_file(&streams)).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].name.as_str(), found[0].stream.as_str()), ("", "Macros/VBA"));
        assert!(found[0].problem.as_deref().is_some_and(|problem| problem.contains("dir stream is damaged")));
    }

    #[test]
    fn reports_modules_whose_stream_is_missing() {
        let mut streams = testkit::vba_project("", 1252, &modules());
        streams.retain(|(path, _)| path != "/VBA/Module1");
        let found = vba_macros(&testkit::compound_file(&streams)).unwrap();
        assert_eq!((found[0].code.as_str(), &found[0].problem), (THIS_DOCUMENT, &None));
        assert_eq!((found[1].name.as_str(), found[1].problem.as_deref()), ("Module1", Some("its stream is missing")));
    }

    #[test]
    fn keeps_what_decoded_from_damaged_source() {
        let mut streams = testkit::vba_project("", 1252, &modules());
        let module1 = &mut streams.iter_mut().find(|(path, _)| path == "/VBA/Module1").unwrap().1;
        let cut = module1.len() - 20;
        module1.truncate(cut);
        module1.push(0x00);
        module1.push(0xFF);
        let found = vba_macros(&testkit::compound_file(&streams)).unwrap();
        assert!(found[1].problem.as_deref().is_some_and(|problem| problem.contains("damaged")), "{:?}", found[1]);
        assert!(found[1].code.len() > 50 && MODULE1.starts_with(&found[1].code[..50]));
    }

    /// A compound file whose DIFAT chain runs through every sector, each listing sector 1 as a
    /// FAT sector 127 times. Given this 2 MiB file, cfb builds a FAT of 65 million entries
    /// (260 MB) before noticing anything wrong; at 64 MiB it would need 8.5 GB.
    fn difat_bomb(sectors: usize) -> Vec<u8> {
        let mut file = vec![0; 512 * (sectors + 1)];
        testkit::patch(&mut file, 0, &CFB_MAGIC);
        testkit::patch(&mut file, 0x18, &[0x3E, 0x00, 0x03, 0x00, 0xFE, 0xFF, 0x09, 0x00, 0x06, 0x00]);
        testkit::patch(&mut file, 0x2C, &1_u32.to_le_bytes());
        testkit::patch(&mut file, 0x38, &0x1000_u32.to_le_bytes());
        testkit::patch(&mut file, 0x3C, &0xFFFF_FFFE_u32.to_le_bytes());
        testkit::patch(&mut file, 0x44, &0_u32.to_le_bytes());
        testkit::patch(&mut file, 0x48, &(sectors as u32).to_le_bytes());
        let listing = 1_u32.to_le_bytes().repeat(127);
        testkit::patch(&mut file, 0x4C, &1_u32.to_le_bytes().repeat(109));
        for sector in 0..sectors {
            let next = if sector + 1 == sectors { 0xFFFF_FFFE } else { sector as u32 + 1 };
            testkit::patch(&mut file, 512 * (sector + 1), &[listing.as_slice(), &next.to_le_bytes()].concat());
        }
        file
    }

    #[test]
    fn refuses_compound_files_whose_difat_would_exhaust_memory() {
        let bomb = difat_bomb(4000);
        assert!(check_difat(&bomb).is_err());
        assert!(vba_macros(&bomb).unwrap_err().contains("DIFAT"));
    }

    #[test]
    fn accepts_large_compound_files_with_a_genuine_difat() {
        let mut file = cfb::CompoundFile::create_with_version(cfb::Version::V3, Cursor::new(Vec::new())).unwrap();
        std::io::Write::write_all(&mut file.create_stream("/big").unwrap(), &vec![0x5A; 10 << 20]).unwrap();
        file.flush().unwrap();
        let data = file.into_inner().into_inner();
        assert_ne!(u32_at(&data, 0x48), Some(0), "the file should need DIFAT sectors");
        assert_eq!(check_difat(&data), Ok(()));
        assert!(vba_macros(&data).unwrap().is_empty());
    }

    #[test]
    fn ignores_data_without_macros_and_rejects_broken_compound_files() {
        assert!(vba_macros(b"plain text").unwrap().is_empty());
        assert!(vba_macros(&[&CFB_MAGIC[..], &[0; 600]].concat()).is_err());
        assert!(vba_macros(b"PK\x03\x04 broken").is_err());
    }

    #[test]
    fn caps_the_modules_reported_per_document() {
        let names: Vec<String> = (0..3000).map(|i| format!("M{i}")).collect();
        let modules: Vec<TestModule> = names.iter().map(|name| TestModule::new(name, "")).collect();
        let listed: Vec<(&TestModule, u32)> = modules.iter().map(|module| (module, 0)).collect();
        let dir = testkit::store(&testkit::dir_stream(1252, &listed));
        let projects: Vec<(String, Vec<u8>)> = (0..5).map(|project| (format!("/P{project}/VBA/dir"), dir.clone())).collect();
        let found = vba_macros(&testkit::compound_file(&projects)).unwrap();
        assert_eq!(found.len(), Budget::new().modules);
        assert!(found.iter().all(|module| module.problem.as_deref() == Some("its stream is missing")));
    }

    #[test]
    fn survives_damaged_documents() {
        let project = vba_project_bin();
        let docm = ZipBuilder::new().stored("word/vbaProject.bin", &project).build();
        let ppt = testkit::compound_file(&[("/PowerPoint Document".into(), testkit::presentation_stream(&project))]);
        let mut noise = Noise::new(0xBADF00D);
        for _ in 0..400 {
            let mut budget = Budget::new();
            let _ = from_compound_file(&noise.mutate(&project), "", true, &mut budget);
            let _ = from_package(&noise.mutate(&docm), &mut budget);
            let _ = from_compound_file(&noise.mutate(&ppt), "", true, &mut budget);
        }
    }
}
