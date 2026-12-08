use std::io;
use std::mem::ManuallyDrop;
use std::os::windows::io::OwnedHandle;
use std::ptr::{null, null_mut};
use std::sync::Arc;

use windows_sys::Win32::Foundation::{
    ERROR_IO_INCOMPLETE, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, STATUS_PENDING,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_WRITE_DATA,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

use crate::security::SecurityDescriptor;
use crate::win::{self, Event};

const BUFFER_LEN: usize = 64 * 1024;

/// What the client asks for when opening the pipe. It must stay within what `PIPE_SDDL` grants
/// interactive users, and it deliberately omits `FILE_CREATE_PIPE_INSTANCE`.
pub(crate) const CLIENT_ACCESS: u32 = FILE_GENERIC_READ | FILE_WRITE_DATA;

/// Creates one server instance of `name`. The first instance must be created with `first` so that
/// a name already claimed by another process is an error instead of a shared pipe.
pub(crate) fn create_instance(name: &[u16], security: &SecurityDescriptor, first: bool) -> io::Result<OwnedHandle> {
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    let attributes = security.attributes();
    let buffer = BUFFER_LEN as u32;
    // SAFETY: `name` is NUL-terminated and `attributes` points at a descriptor that outlives the call.
    let handle = unsafe {
        CreateNamedPipeW(name.as_ptr(), open_mode, pipe_mode, PIPE_UNLIMITED_INSTANCES, buffer, buffer, 0, &attributes)
    };
    win::file_handle(handle)
}

/// Opens the client end. Identification-level impersonation lets the server learn who we are
/// without being able to act as us, which matters if a rogue process holds the name.
pub(crate) fn open_client(name: &[u16]) -> io::Result<OwnedHandle> {
    let flags = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;
    // SAFETY: `name` is NUL-terminated; the optional pointers are null.
    let handle = unsafe { CreateFileW(name.as_ptr(), CLIENT_ACCESS, 0, null(), OPEN_EXISTING, flags, null_mut()) };
    win::file_handle(handle)
}

/// One overlapped operation slot. `pending` means the kernel may still write to `overlapped` and
/// the buffer the operation was started with.
struct Op {
    overlapped: OVERLAPPED,
    event: Event,
    pending: bool,
}

// SAFETY: the only pointer inside is the handle of `event`, which this slot owns. Overlapped I/O
// belongs to the file handle rather than to a thread (it is cancelled with CancelIoEx), so the
// slot may move to another thread, even with an operation in flight.
unsafe impl Send for Op {}

impl Op {
    fn new() -> io::Result<Self> {
        let event = Event::manual()?;
        Ok(Self { overlapped: OVERLAPPED { hEvent: event.raw(), ..Default::default() }, event, pending: false })
    }

    fn begin(&mut self) -> *mut OVERLAPPED {
        self.overlapped = OVERLAPPED { hEvent: self.event.raw(), ..Default::default() };
        &mut self.overlapped
    }

    /// Records the outcome of the call that used `begin()`. A synchronous success still signals
    /// the event, so it is handled like a pending operation.
    fn started(&mut self, ok: i32) -> io::Result<()> {
        if ok == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(error);
            }
        }
        self.pending = true;
        Ok(())
    }

    /// Collects the result once the event is signaled.
    fn finish(&mut self, file: HANDLE) -> io::Result<u32> {
        let mut transferred = 0;
        // SAFETY: the operation was started on `file` with this OVERLAPPED.
        let ok = unsafe { GetOverlappedResult(file, &self.overlapped, &mut transferred, 0) };
        if ok != 0 {
            self.pending = false;
            return Ok(transferred);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_IO_INCOMPLETE as i32) {
            self.pending = false;
        }
        Err(error)
    }

    /// Blocks until a pending (usually cancelled) operation has completed. Returns false if the
    /// kernel still appears to own the memory.
    fn settle(&mut self, file: HANDLE) -> bool {
        if !self.pending {
            return true;
        }
        let mut transferred = 0;
        // SAFETY: as in `finish`; waiting makes the call return only after completion.
        unsafe { GetOverlappedResult(file, &self.overlapped, &mut transferred, 1) };
        // SAFETY: plain read of the status word the kernel sets on completion (HasOverlappedIoCompleted).
        let status = unsafe { std::ptr::read_volatile(&self.overlapped.Internal) };
        self.pending = status == STATUS_PENDING as usize;
        !self.pending
    }
}

struct PipeIo {
    read: Op,
    read_buf: Box<[u8]>,
    write: Op,
    write_frame: Option<Arc<[u8]>>,
    write_offset: usize,
}

/// A pipe handle opened for overlapped I/O, with one read slot (also used to wait for a client)
/// and one write slot. Dropping it cancels outstanding I/O and waits for the kernel to let go of
/// the buffers before freeing them.
pub(crate) struct OverlappedPipe {
    handle: OwnedHandle,
    io: ManuallyDrop<Box<PipeIo>>,
}

impl OverlappedPipe {
    pub(crate) fn new(handle: OwnedHandle) -> io::Result<Self> {
        let io = PipeIo {
            read: Op::new()?,
            read_buf: vec![0; BUFFER_LEN].into_boxed_slice(),
            write: Op::new()?,
            write_frame: None,
            write_offset: 0,
        };
        Ok(Self { handle, io: ManuallyDrop::new(Box::new(io)) })
    }

    pub(crate) fn raw(&self) -> HANDLE {
        win::raw(&self.handle)
    }

    pub(crate) fn read_event(&self) -> HANDLE {
        self.io.read.event.raw()
    }

    pub(crate) fn write_event(&self) -> HANDLE {
        self.io.write.event.raw()
    }

    pub(crate) fn is_writing(&self) -> bool {
        self.io.write.pending
    }

    /// Server side: starts waiting for a client. Returns true if one is already connected.
    pub(crate) fn start_connect(&mut self) -> io::Result<bool> {
        let file = self.raw();
        let overlapped = self.io.read.begin();
        // SAFETY: `file` is a server instance opened for overlapped I/O and `overlapped` lives in
        // the boxed `PipeIo`, which outlives the operation (see `Drop`).
        if unsafe { ConnectNamedPipe(file, overlapped) } != 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error().map(|code| code as u32) {
            Some(ERROR_PIPE_CONNECTED) => Ok(true),
            Some(ERROR_IO_PENDING) => {
                self.io.read.pending = true;
                Ok(false)
            }
            _ => Err(error),
        }
    }

    /// Server side: drops a client that left before it was accepted, so the instance can listen
    /// again. Only valid while no operation is pending.
    pub(crate) fn disconnect(&mut self) -> io::Result<()> {
        // SAFETY: plain call on our own server instance; nothing is in flight on it.
        if unsafe { DisconnectNamedPipe(self.raw()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) fn finish_connect(&mut self) -> io::Result<()> {
        let file = self.raw();
        self.io.read.finish(file).map(drop)
    }

    pub(crate) fn start_read(&mut self) -> io::Result<()> {
        let file = self.raw();
        let io = &mut **self.io;
        let overlapped = io.read.begin();
        // SAFETY: the buffer and OVERLAPPED live in the boxed `PipeIo`, which outlives the operation.
        let ok = unsafe { ReadFile(file, io.read_buf.as_mut_ptr(), io.read_buf.len() as u32, null_mut(), overlapped) };
        io.read.started(ok)
    }

    pub(crate) fn finish_read(&mut self) -> io::Result<&[u8]> {
        let file = self.raw();
        let read = self.io.read.finish(file)? as usize;
        Ok(&self.io.read_buf[..read.min(BUFFER_LEN)])
    }

    pub(crate) fn start_write(&mut self, frame: Arc<[u8]>) -> io::Result<()> {
        self.io.write_frame = Some(frame);
        self.io.write_offset = 0;
        self.issue_write()
    }

    /// Returns true once the whole frame is written; false if the rest was handed to a new write.
    pub(crate) fn finish_write(&mut self) -> io::Result<bool> {
        let file = self.raw();
        let written = self.io.write.finish(file)? as usize;
        let io = &mut **self.io;
        io.write_offset += written;
        if io.write_frame.as_ref().is_none_or(|frame| io.write_offset >= frame.len()) {
            io.write_frame = None;
            return Ok(true);
        }
        self.issue_write().map(|()| false)
    }

    fn issue_write(&mut self) -> io::Result<()> {
        let file = self.raw();
        let io = &mut **self.io;
        let Some(frame) = &io.write_frame else {
            return Ok(());
        };
        let rest = &frame[io.write_offset.min(frame.len())..];
        let len = u32::try_from(rest.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let overlapped = io.write.begin();
        // SAFETY: `rest` points into the `Arc` held in `write_frame` until the write completes, and
        // the OVERLAPPED lives in the boxed `PipeIo`, which outlives the operation.
        let ok = unsafe { WriteFile(file, rest.as_ptr(), len, null_mut(), overlapped) };
        io.write.started(ok)
    }

    /// Cancels an outstanding read and waits until the kernel has released its buffer.
    pub(crate) fn cancel_read(&mut self) {
        let file = self.raw();
        if self.io.read.pending {
            // SAFETY: cancels only the read started on our own handle with this OVERLAPPED.
            unsafe { CancelIoEx(file, &self.io.read.overlapped) };
            self.io.read.settle(file);
        }
    }
}

impl Drop for OverlappedPipe {
    fn drop(&mut self) {
        let file = self.raw();
        let io = &mut **self.io;
        if io.read.pending || io.write.pending {
            // SAFETY: cancels I/O started on our own handle; completion is awaited below.
            unsafe { CancelIoEx(file, null()) };
        }
        let read_released = io.read.settle(file);
        let write_released = io.write.settle(file);
        // SAFETY: `self.io` is not used again after being taken here.
        let io = unsafe { ManuallyDrop::take(&mut self.io) };
        if !(read_released && write_released) {
            // The kernel may still write into these buffers, so leaking them is the only safe option.
            Box::leak(io);
        }
    }
}
