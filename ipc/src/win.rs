use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects};

/// NUL-terminated UTF-16 copy of `s`, refusing interior NULs that would silently truncate it.
pub(crate) fn to_wide(s: &OsStr) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = s.encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "string contains a NUL character"));
    }
    wide.push(0);
    Ok(wide)
}

/// # Safety
/// `text` must point to a NUL-terminated UTF-16 string.
pub(crate) unsafe fn from_wide(text: *const u16) -> String {
    let mut len = 0;
    // SAFETY: the caller guarantees a terminator, so every unit up to it is readable.
    while unsafe { *text.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: the `len` units before the terminator were just read.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) })
}

pub(crate) fn raw(handle: &OwnedHandle) -> HANDLE {
    handle.as_raw_handle()
}

/// Takes ownership of a handle from an API that reports failure as `INVALID_HANDLE_VALUE`.
pub(crate) fn file_handle(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the API just returned this handle to us and nothing else owns it.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) struct Event(OwnedHandle);

impl Event {
    /// Stays signaled until reset, so every waiter sees it.
    pub(crate) fn manual() -> io::Result<Self> {
        Self::create(true)
    }

    /// Wakes one waiter, then resets itself.
    pub(crate) fn auto() -> io::Result<Self> {
        Self::create(false)
    }

    fn create(manual_reset: bool) -> io::Result<Self> {
        // SAFETY: unnamed event with default security; the result is checked below.
        let handle = unsafe { CreateEventW(null(), manual_reset.into(), 0, null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: freshly created handle that nothing else owns.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(handle) }))
    }

    pub(crate) fn raw(&self) -> HANDLE {
        raw(&self.0)
    }

    pub(crate) fn set(&self) {
        // SAFETY: `self.0` is a valid event handle for the lifetime of `self`.
        unsafe { SetEvent(self.raw()) };
    }

    /// Waits up to `timeout`; returns whether the event was signaled.
    pub(crate) fn wait(&self, timeout: Duration) -> bool {
        matches!(wait_any(&[self.raw()], Some(timeout)), Ok(Some(0)))
    }

    pub(crate) fn is_set(&self) -> bool {
        is_signaled(self.raw())
    }
}

pub(crate) fn is_signaled(handle: HANDLE) -> bool {
    matches!(wait_any(&[handle], Some(Duration::ZERO)), Ok(Some(0)))
}

/// Waits until one of `handles` is signaled and returns its index, or `None` on timeout.
/// When several are signaled the lowest index wins.
pub(crate) fn wait_any(handles: &[HANDLE], timeout: Option<Duration>) -> io::Result<Option<usize>> {
    let millis = timeout.map_or(INFINITE, |t| u32::try_from(t.as_millis()).unwrap_or(u32::MAX).min(INFINITE - 1));
    let count = u32::try_from(handles.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: `handles` is a live slice of valid waitable handles for the duration of the call.
    let result = unsafe { WaitForMultipleObjects(count, handles.as_ptr(), 0, millis) };
    match result {
        WAIT_TIMEOUT => Ok(None),
        WAIT_FAILED => Err(io::Error::last_os_error()),
        signaled if signaled.wrapping_sub(WAIT_OBJECT_0) < count => Ok(Some((signaled - WAIT_OBJECT_0) as usize)),
        other => Err(io::Error::other(format!("unexpected wait result {other:#x}"))),
    }
}
