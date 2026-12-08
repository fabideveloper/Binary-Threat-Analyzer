//! Container recognition by magic bytes. Extensions are chosen by whoever sent the file, so
//! they are never consulted.

pub(crate) const CFB_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

/// The containers this module can look inside.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// A zip archive, which includes OOXML documents (.docx, .xlsm, ...), JAR and APK files.
    Zip,
    /// An OLE compound file: Office 97-2003 documents, MSI and MSG files, `vbaProject.bin`.
    Ole,
    Other,
}

/// Identifies `data` by its leading bytes. Self-extracting archives start with a program and
/// so report [`Format::Other`], though [`zip_members`](super::zip_members) still opens them.
pub fn detect(data: &[u8]) -> Format {
    if data.starts_with(&CFB_MAGIC) {
        Format::Ole
    } else if [b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"].iter().any(|magic| data.starts_with(*magic)) {
        Format::Zip
    } else {
        Format::Other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_containers_by_content() {
        assert_eq!(detect(b"PK\x03\x04rest"), Format::Zip);
        assert_eq!(detect(b"PK\x05\x06"), Format::Zip);
        assert_eq!(detect(&CFB_MAGIC), Format::Ole);
        assert_eq!(detect(b"MZ\x90\x00"), Format::Other);
        assert_eq!(detect(b"PK"), Format::Other);
        assert_eq!(detect(b""), Format::Other);
    }
}
