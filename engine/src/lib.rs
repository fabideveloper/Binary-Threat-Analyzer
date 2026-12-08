pub mod data;
pub mod fileinfo;
mod identity;
mod macros;
mod scanner;
pub mod unpack;
pub mod signature;
pub mod update;

pub use scanner::{Detection, Engine, FileResult, Match, Progress, Summary, Verdict};
pub use data::{Source, Stats};
pub use signature::Signature;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const RULES_VERSION: &str = "2026.12.06";

/// Contents of BTA's harmless test file. Built at run time from two halves so the
/// complete marker never appears inside BTA.exe itself.
pub fn test_file_contents() -> String {
    let marker = ["BTA-HARMLESS-", "TEST-FILE-7f3c"].concat();
    format!("{marker}\r\nThis is BTA's harmless test file. Scanning it should report \"BTA test file\". It isn't malware and is safe to delete.\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_test_files_but_not_its_own_rules() {
        let engine = Engine::new();
        assert!(engine.scan_bytes(test_file_contents().as_bytes()).detected());
        let eicar = ["X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"].concat();
        assert!(engine.scan_bytes(eicar.as_bytes()).detected());
        assert!(!engine.scan_bytes(data::BUILTIN_RULES.as_bytes()).detected());
        assert!(!engine.scan_bytes(b"hello").detected());
    }

    #[test]
    fn flags_files_on_a_hash_list_and_respects_switched_off_rules() {
        use sha2::Digest;
        let stand_in = b"a harmless stand-in for a known-malware file";
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&sha2::Sha256::digest(stand_in));
        let mut d = data::load(None);
        d.hashes = vec![hash];
        d.disabled.insert("BTA_Test_File".into());
        let engine = Engine::from_data(d, false);
        let v = engine.scan_bytes(stand_in);
        assert!(v.detected() && v.matches[0].rule == "Known_Malware_Hash" && v.matches[0].severity == "malicious");
        assert!(!engine.scan_bytes(b"something else").detected());
        assert!(!engine.scan_bytes(test_file_contents().as_bytes()).detected());
    }

    #[test]
    fn looks_inside_nested_archives() {
        use unpack::testkit::ZipBuilder;
        let engine = Engine::new();
        let inner = ZipBuilder::new().file("payload/readme.txt", test_file_contents().as_bytes()).build();
        let outer = ZipBuilder::new().file("note.txt", b"hello").file("docs/inner.zip", &inner).build();
        let v = engine.scan_bytes(&outer);
        assert!(v.detected(), "{v:?}");
        assert_eq!(v.matches[0].inside, "docs/inner.zip \u{203a} payload/readme.txt");
        let locked = ZipBuilder::new().encrypted("secret.exe", b"MZ whatever").file("a.txt", b"x").build();
        let v = engine.scan_bytes(&locked);
        assert!(!v.detected() && v.note.contains("secret.exe"), "{v:?}");
    }

    #[test]
    fn judges_office_macros_inside_documents() {
        use unpack::testkit::{TestModule, ZipBuilder, compound_file, vba_project};
        let engine = Engine::new();
        let source = "Attribute VB_Name = \"Module1\"\r\nSub AutoOpen()\r\n    Shell \"cmd /c calc.exe\", vbHide\r\nEnd Sub\r\n";
        let project = compound_file(&vba_project("", 1252, &[TestModule::new("Module1", source)]));
        let docm = ZipBuilder::new().file("word/document.xml", b"<w:document/>").file("word/vbaProject.bin", &project).build();
        let v = engine.scan_bytes(&docm);
        assert!(v.detected(), "{v:?}");
        assert!(v.matches.iter().any(|m| m.rule == "BTA_Macro_AutoRun_Program" && m.inside == "macros"), "{v:?}");
        assert!(v.matches.iter().any(|m| m.rule == "BTA_Macro_Present"), "{v:?}");
    }

    #[test]
    fn checks_signatures() {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        let notepad = signature::check(&format!("{root}\\System32\\notepad.exe"));
        assert_eq!(notepad.status, "signed", "{notepad:?}");
        assert!(notepad.signer.contains("Microsoft"), "{notepad:?}");
        assert_eq!(signature::check(concat!(env!("CARGO_MANIFEST_DIR"), "\\Cargo.toml")).status, "unsigned");
    }
}
