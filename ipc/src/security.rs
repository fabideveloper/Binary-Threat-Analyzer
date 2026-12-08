use std::ffi::OsStr;
use std::io;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser, WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid,
    WinLocalSystemSid,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::win::{from_wide, raw, to_wide};

/// Security descriptor of the service pipe.
///
/// - `SY`, `BA`: LocalSystem and Administrators get full control.
/// - `OW`: the pipe's owner gets full control. For the service that is SYSTEM or Administrators
///   anyway; it lets `bta-service run` and the tests, which run as a normal user, create the
///   further pipe instances that serve concurrent clients.
/// - `IU`: interactively logged-on users get `0x12019b`, which is
///   `FILE_GENERIC_READ | FILE_GENERIC_WRITE` minus `FILE_CREATE_PIPE_INSTANCE` (0x4). Plain
///   `GRGW` would include that right and let any user add a rogue server instance that steals
///   clients.
///
/// Network logons are not `IU`, and the pipe also rejects remote clients outright. Low-integrity
/// processes cannot write to it because the descriptor carries no label, which means medium.
pub const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x12019b;;;IU)";

/// Which pipe owners a client accepts as the real BTA service. Only SYSTEM, or an elevated
/// administrator, can create a pipe owned by SYSTEM or Administrators, so the check defeats a
/// lower-privileged process that claims the pipe name while the service is down.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ServerTrust {
    /// The installed service (LocalSystem) or an elevated administrator.
    #[default]
    Privileged,
    /// Also a server running as the current user: `bta-service run` from a normal prompt, tests.
    PrivilegedOrCurrentUser,
}

/// A self-relative security descriptor allocated by the system.
pub(crate) struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is an immutable heap block owned solely by this value.
unsafe impl Send for SecurityDescriptor {}
// SAFETY: as above; it is only ever read.
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    pub(crate) fn from_sddl(sddl: &str) -> io::Result<Self> {
        let sddl = to_wide(OsStr::new(sddl))?;
        let mut descriptor = null_mut();
        // SAFETY: `sddl` is NUL-terminated; on success the system allocates `descriptor` for us.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut descriptor, null_mut())
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }

    /// The returned value borrows the descriptor; keep `self` alive while it is used.
    pub(crate) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: allocated with LocalAlloc by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(self.0) };
    }
}

/// Checks the owner of a connected pipe against `trust`.
pub(crate) fn verify_server(pipe: HANDLE, trust: ServerTrust) -> io::Result<()> {
    let owner = PipeOwner::query(pipe)?;
    if owner.is_well_known(WinLocalSystemSid) || owner.is_well_known(WinBuiltinAdministratorsSid) {
        return Ok(());
    }
    if trust == ServerTrust::PrivilegedOrCurrentUser && owner.equals(CurrentUser::query()?.sid()) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("the pipe belongs to {}, not to the BTA service", owner.sid_string()),
    ))
}

struct PipeOwner {
    sid: PSID,
    descriptor: PSECURITY_DESCRIPTOR,
}

impl PipeOwner {
    fn query(pipe: HANDLE) -> io::Result<Self> {
        let mut sid = null_mut();
        let mut descriptor = null_mut();
        // SAFETY: `pipe` is a valid handle with READ_CONTROL; on success `descriptor` is a
        // LocalAlloc'd block that `sid` points into.
        let status = unsafe {
            GetSecurityInfo(
                pipe,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut sid,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let owner = Self { sid, descriptor };
        if owner.sid.is_null() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "the pipe has no owner"));
        }
        Ok(owner)
    }

    fn is_well_known(&self, kind: WELL_KNOWN_SID_TYPE) -> bool {
        // SAFETY: `self.sid` points into the descriptor this value owns.
        unsafe { IsWellKnownSid(self.sid, kind) != 0 }
    }

    fn equals(&self, other: PSID) -> bool {
        // SAFETY: both SIDs are valid for the duration of the call.
        unsafe { EqualSid(self.sid, other) != 0 }
    }

    fn sid_string(&self) -> String {
        let mut text = null_mut();
        // SAFETY: valid SID; on success the system allocates `text`, freed below.
        if unsafe { ConvertSidToStringSidW(self.sid, &mut text) } == 0 {
            return "an unknown account".to_owned();
        }
        // SAFETY: `text` is the NUL-terminated string the call above returned.
        let sid = unsafe { from_wide(text) };
        // SAFETY: allocated with LocalAlloc by ConvertSidToStringSidW.
        unsafe { LocalFree(text.cast()) };
        sid
    }
}

impl Drop for PipeOwner {
    fn drop(&mut self) {
        // SAFETY: allocated with LocalAlloc by GetSecurityInfo.
        unsafe { LocalFree(self.descriptor) };
    }
}

/// The `TOKEN_USER` of this process, kept in an 8-byte aligned buffer.
struct CurrentUser(Vec<u64>);

impl CurrentUser {
    fn query() -> io::Result<Self> {
        let mut token = null_mut();
        // SAFETY: the pseudo handle of the current process needs no closing; `token` is checked.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: freshly opened token handle that nothing else owns.
        let owned = unsafe { OwnedHandle::from_raw_handle(token) };
        let token = raw(&owned);
        let mut needed = 0;
        // SAFETY: size query with an empty buffer; failure is expected and `needed` is checked.
        unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed) };
        if (needed as usize) < size_of::<TOKEN_USER>() {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: `buffer` holds at least `needed` bytes.
        if unsafe { GetTokenInformation(token, TokenUser, buffer.as_mut_ptr().cast(), needed, &mut needed) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(buffer))
    }

    fn sid(&self) -> PSID {
        // SAFETY: the buffer starts with the TOKEN_USER that GetTokenInformation wrote.
        unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Storage::FileSystem::{FILE_CREATE_PIPE_INSTANCE, FILE_GENERIC_READ, FILE_GENERIC_WRITE};

    use super::*;
    use crate::pipe::CLIENT_ACCESS;

    const USER_ACCESS: u32 = 0x12019b;

    #[test]
    fn user_access_is_read_write_without_creating_instances() {
        assert!(PIPE_SDDL.contains(&format!("(A;;{USER_ACCESS:#x};;;IU)")));
        assert_eq!(USER_ACCESS, (FILE_GENERIC_READ | FILE_GENERIC_WRITE) & !FILE_CREATE_PIPE_INSTANCE);
        assert_eq!(CLIENT_ACCESS & !USER_ACCESS, 0, "clients must not ask for more than users are granted");
    }

    #[test]
    fn sddl_parses() {
        SecurityDescriptor::from_sddl(PIPE_SDDL).unwrap();
    }
}
