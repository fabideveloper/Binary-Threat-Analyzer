use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::ptr::{null, null_mut};

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{
    CERT_E_CHAINING, CERT_E_EXPIRED, CERT_E_REVOKED, CERT_E_UNTRUSTEDROOT, INVALID_HANDLE_VALUE, TRUST_E_BAD_DIGEST,
    TRUST_E_EXPLICIT_DISTRUST, TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN,
};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows_sys::Win32::Security::Cryptography::{BCRYPT_SHA256_ALGORITHM, CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW};
use windows_sys::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL,
    WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};

/// Result of Windows' own Authenticode check. Revocation isn't checked and nothing is
/// downloaded, so the check works offline and never waits on the network.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Signature {
    pub status: String,
    pub signer: String,
    pub kind: String,
    pub detail: String,
}

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

struct Verified {
    status: i32,
    signer: String,
}

unsafe fn verify(data: &mut WINTRUST_DATA) -> Verified {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    let status = unsafe { WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, data as *mut WINTRUST_DATA as *mut c_void) };
    let mut signer = String::new();
    if !data.hWVTStateData.is_null() {
        let prov = unsafe { WTHelperProvDataFromStateData(data.hWVTStateData) };
        let sgnr = if prov.is_null() { null_mut() } else { unsafe { WTHelperGetProvSignerFromChain(prov, 0, 0, 0) } };
        if !sgnr.is_null() && unsafe { (*sgnr).csCertChain } > 0 {
            let cert = unsafe { (*(*sgnr).pasCertChain).pCert };
            let mut buf = [0u16; 256];
            let n = unsafe { CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE as u32, 0, null(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
            if n > 1 {
                signer = String::from_utf16_lossy(&buf[..n - 1]);
            }
        }
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe { WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, data as *mut WINTRUST_DATA as *mut c_void) };
    Verified { status, signer }
}

fn trust_data(choice: u32, union: WINTRUST_DATA_0) -> WINTRUST_DATA {
    WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: choice,
        Anonymous: union,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    }
}

/// Most Windows files carry no signature of their own: Windows lists their hashes in a
/// signed catalog instead, so a file without an embedded signature is looked up there.
fn catalog(path: &str, wpath: &[u16]) -> Option<Verified> {
    let file = std::fs::File::open(path).ok()?;
    let handle = file.as_raw_handle();
    for algorithm in [BCRYPT_SHA256_ALGORITHM, null()] {
        let mut admin = 0isize;
        if unsafe { CryptCATAdminAcquireContext2(&mut admin, null(), algorithm, null(), 0) } == 0 {
            continue;
        }
        let found = (|| {
            let mut size = 0u32;
            unsafe { CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut size, null_mut(), 0) };
            if size == 0 {
                return None;
            }
            let mut hash = vec![0u8; size as usize];
            if unsafe { CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut size, hash.as_mut_ptr(), 0) } == 0 {
                return None;
            }
            let context = unsafe { CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), size, 0, null_mut()) };
            if context == 0 {
                return None;
            }
            let mut info = CATALOG_INFO { cbStruct: size_of::<CATALOG_INFO>() as u32, wszCatalogFile: [0; 260] };
            let result = (unsafe { CryptCATCatalogInfoFromContext(context, &mut info, 0) } != 0).then(|| {
                let tag = wide(&hash.iter().map(|b| format!("{b:02X}")).collect::<String>());
                let mut member = WINTRUST_CATALOG_INFO {
                    cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                    dwCatalogVersion: 0,
                    pcwszCatalogFilePath: info.wszCatalogFile.as_ptr(),
                    pcwszMemberTag: tag.as_ptr(),
                    pcwszMemberFilePath: wpath.as_ptr(),
                    hMemberFile: handle,
                    pbCalculatedFileHash: hash.as_mut_ptr(),
                    cbCalculatedFileHash: size,
                    pcCatalogContext: null_mut(),
                    hCatAdmin: admin,
                };
                let mut data = trust_data(WTD_CHOICE_CATALOG, WINTRUST_DATA_0 { pCatalog: &mut member });
                unsafe { verify(&mut data) }
            });
            unsafe { CryptCATAdminReleaseCatalogContext(admin, context, 0) };
            result
        })();
        unsafe { CryptCATAdminReleaseContext(admin, 0) };
        if found.is_some() {
            return found;
        }
    }
    None
}

fn describe(v: Verified, kind: &str) -> Signature {
    let by = if v.signer.is_empty() { String::new() } else { format!("Signed by {}", v.signer) };
    let (status, detail) = match v.status {
        0 => ("signed", by.clone()),
        CERT_E_EXPIRED => ("invalid", format!("{by}, but the certificate has expired")),
        TRUST_E_BAD_DIGEST => ("invalid", "The file was changed after it was signed".to_owned()),
        CERT_E_UNTRUSTEDROOT | CERT_E_CHAINING => ("invalid", "Signed with a certificate Windows doesn't trust".to_owned()),
        CERT_E_REVOKED => ("invalid", "The signing certificate was revoked".to_owned()),
        TRUST_E_EXPLICIT_DISTRUST => ("invalid", "The signing certificate is blocked on this PC".to_owned()),
        other => ("invalid", format!("Windows couldn't verify the signature (0x{:08X})", other as u32)),
    };
    Signature { status: status.into(), signer: v.signer, kind: kind.into(), detail }
}

pub fn check(path: &str) -> Signature {
    let wpath = wide(path);
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wpath.as_ptr(),
        hFile: null_mut(),
        pgKnownSubject: null_mut(),
    };
    let mut data = trust_data(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut info });
    let embedded = unsafe { verify(&mut data) };
    if embedded.status != TRUST_E_NOSIGNATURE && embedded.status != TRUST_E_SUBJECT_FORM_UNKNOWN {
        return describe(embedded, "embedded");
    }
    if let Some(v) = catalog(path, &wpath) {
        return describe(v, "catalog");
    }
    let store_app = path.to_ascii_lowercase().contains("\\windowsapps\\");
    Signature {
        status: if store_app { "package" } else { "unsigned" }.into(),
        signer: String::new(),
        kind: String::new(),
        detail: if store_app { "Part of a Store app. Its package signature isn't checked yet" } else { "Not signed" }.into(),
    }
}
