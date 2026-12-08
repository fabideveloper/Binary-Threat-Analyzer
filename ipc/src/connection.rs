use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;
use windows_sys::Win32::Foundation::{ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED};

use crate::MAX_MESSAGE_LEN;
use crate::frame::LineReader;
use crate::pipe::OverlappedPipe;
use crate::win::{Event, is_signaled, lock, wait_any};

/// Outgoing data allowed to pile up for a peer that is not reading before it is dropped.
const MAX_QUEUED_BYTES: usize = 4 * MAX_MESSAGE_LEN;

/// How long a stopping connection keeps writing what was already queued.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(1);

/// Why a connection ended.
#[derive(Debug)]
pub enum DisconnectReason {
    /// The other end closed the pipe.
    PeerClosed,
    /// This end closed it: shutdown, `stop`, or a server-side `disconnect`.
    Stopped,
    /// The other end sent an oversized message or one that is not valid JSON.
    Protocol(String),
    /// The other end stopped reading and too much outgoing data piled up.
    Overflow,
    Io(io::Error),
}

impl DisconnectReason {
    fn from_io(error: io::Error) -> Self {
        match error.raw_os_error().map(|code| code as u32) {
            Some(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_NO_DATA) => Self::PeerClosed,
            _ => Self::Io(error),
        }
    }
}

impl fmt::Display for DisconnectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PeerClosed => f.write_str("the other end closed the connection"),
            Self::Stopped => f.write_str("the connection was closed locally"),
            Self::Protocol(detail) => write!(f, "protocol violation: {detail}"),
            Self::Overflow => f.write_str("the other end stopped reading"),
            Self::Io(error) => write!(f, "I/O error: {error}"),
        }
    }
}

pub(crate) enum Next {
    Frame(Arc<[u8]>),
    Idle,
    Closed,
    Overflowed,
}

#[derive(Default)]
struct Queue {
    frames: VecDeque<Arc<[u8]>>,
    bytes: usize,
    closing: bool,
    overflowed: bool,
}

/// Messages waiting to be written to one connection. Any thread may push; the connection's own
/// thread drains it.
pub(crate) struct Outbox {
    queue: Mutex<Queue>,
    wake: Event,
}

impl Outbox {
    fn new() -> io::Result<Self> {
        Ok(Self { queue: Mutex::default(), wake: Event::auto()? })
    }

    pub(crate) fn push(&self, frame: Arc<[u8]>) -> io::Result<()> {
        let mut queue = lock(&self.queue);
        if queue.overflowed || queue.closing {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "the connection is closing"));
        }
        if queue.bytes + frame.len() > MAX_QUEUED_BYTES {
            queue.overflowed = true;
            queue.frames.clear();
            queue.bytes = 0;
            drop(queue);
            self.wake.set();
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "the other end stopped reading; dropping it"));
        }
        queue.bytes += frame.len();
        queue.frames.push_back(frame);
        drop(queue);
        self.wake.set();
        Ok(())
    }

    /// Refuses new messages; what is already queued is still written before the connection ends.
    pub(crate) fn close(&self) {
        lock(&self.queue).closing = true;
        self.wake.set();
    }

    pub(crate) fn is_open(&self) -> bool {
        let queue = lock(&self.queue);
        !queue.closing && !queue.overflowed
    }

    fn next(&self) -> Next {
        let mut queue = lock(&self.queue);
        if queue.overflowed {
            return Next::Overflowed;
        }
        match queue.frames.pop_front() {
            Some(frame) => {
                queue.bytes -= frame.len();
                Next::Frame(frame)
            }
            None if queue.closing => Next::Closed,
            None => Next::Idle,
        }
    }
}

/// One connected pipe end speaking newline-delimited JSON, driven by a single thread.
pub(crate) struct Connection {
    pipe: OverlappedPipe,
    outbox: Arc<Outbox>,
    lines: LineReader,
}

impl Connection {
    pub(crate) fn new(pipe: OverlappedPipe) -> io::Result<Self> {
        Ok(Self { pipe, outbox: Arc::new(Outbox::new()?), lines: LineReader::default() })
    }

    pub(crate) fn outbox(&self) -> &Arc<Outbox> {
        &self.outbox
    }

    /// Reads messages into `on_message` and writes queued ones until the peer goes away, the
    /// stream breaks the protocol, `on_message` fails, or `stop` is set. On a local stop, already
    /// queued messages are flushed for up to a second.
    pub(crate) fn run(&mut self, stop: &Event, on_message: impl FnMut(Value) -> io::Result<()>) -> DisconnectReason {
        let reason = self.pump(stop, on_message);
        self.outbox.close();
        if matches!(reason, DisconnectReason::Stopped) {
            self.flush(Instant::now() + FLUSH_TIMEOUT);
        }
        reason
    }

    fn pump(&mut self, stop: &Event, mut on_message: impl FnMut(Value) -> io::Result<()>) -> DisconnectReason {
        if let Err(error) = self.pipe.start_read() {
            return DisconnectReason::from_io(error);
        }
        loop {
            // Polled here rather than only when the wait reports it, because a peer that floods
            // us would otherwise keep the read event first in line and stall our writes.
            if self.pipe.is_writing()
                && is_signaled(self.pipe.write_event())
                && let Err(error) = self.pipe.finish_write()
            {
                return DisconnectReason::from_io(error);
            }
            if !self.pipe.is_writing() {
                match self.outbox.next() {
                    Next::Frame(frame) => {
                        if let Err(error) = self.pipe.start_write(frame) {
                            return DisconnectReason::from_io(error);
                        }
                    }
                    Next::Idle => {}
                    Next::Closed => return DisconnectReason::Stopped,
                    Next::Overflowed => return DisconnectReason::Overflow,
                }
            }
            let write_side = if self.pipe.is_writing() { self.pipe.write_event() } else { self.outbox.wake.raw() };
            match wait_any(&[stop.raw(), self.pipe.read_event(), write_side], None) {
                Ok(Some(0)) => return DisconnectReason::Stopped,
                Ok(Some(1)) => {
                    let bytes = match self.pipe.finish_read() {
                        Ok(bytes) => bytes,
                        Err(error) => return DisconnectReason::from_io(error),
                    };
                    if let Err(reason) = self.lines.push(bytes, &mut on_message) {
                        return reason;
                    }
                    if let Err(error) = self.pipe.start_read() {
                        return DisconnectReason::from_io(error);
                    }
                }
                Ok(_) => {}
                Err(error) => return DisconnectReason::Io(error),
            }
        }
    }

    fn flush(&mut self, deadline: Instant) {
        self.pipe.cancel_read();
        loop {
            if !self.pipe.is_writing() {
                match self.outbox.next() {
                    Next::Frame(frame) => {
                        if self.pipe.start_write(frame).is_err() {
                            return;
                        }
                    }
                    Next::Idle | Next::Closed | Next::Overflowed => return,
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            match wait_any(&[self.pipe.write_event()], Some(remaining)) {
                Ok(Some(_)) => {
                    if self.pipe.finish_write().is_err() {
                        return;
                    }
                }
                Ok(None) | Err(_) => return,
            }
        }
    }
}
