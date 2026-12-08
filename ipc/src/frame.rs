use std::io;
use std::sync::Arc;

use serde::Serialize;
use serde_json::Value;

use crate::MAX_MESSAGE_LEN;
use crate::connection::DisconnectReason;

const KEEP_CAPACITY: usize = 64 * 1024;

/// Serializes `message` as one compact JSON line, newline included.
pub(crate) fn encode<T: Serialize + ?Sized>(message: &T) -> io::Result<Arc<[u8]>> {
    let mut line = serde_json::to_vec(message)?;
    if line.contains(&b'\n') {
        // Only embedded raw JSON values can carry a literal newline; a round trip compacts them.
        line = serde_json::to_vec(&serde_json::from_slice::<Value>(&line)?)?;
    }
    if line.len() > MAX_MESSAGE_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("message is {} bytes, the limit is {MAX_MESSAGE_LEN}", line.len()),
        ));
    }
    line.push(b'\n');
    Ok(line.into())
}

/// Splits a byte stream into newline-terminated JSON messages.
#[derive(Default)]
pub(crate) struct LineReader {
    partial: Vec<u8>,
}

impl LineReader {
    /// Feeds `bytes` and hands every complete message to `on_message`. Stops at the first message
    /// that is oversized or not valid JSON, or at the first error `on_message` returns.
    pub(crate) fn push(
        &mut self,
        mut bytes: &[u8],
        mut on_message: impl FnMut(Value) -> io::Result<()>,
    ) -> Result<(), DisconnectReason> {
        while let Some(end) = bytes.iter().position(|&b| b == b'\n') {
            let (head, rest) = bytes.split_at(end);
            bytes = &rest[1..];
            if self.partial.is_empty() {
                deliver(head, &mut on_message)?;
            } else {
                check_len(self.partial.len() + head.len())?;
                self.partial.extend_from_slice(head);
                let result = deliver(&self.partial, &mut on_message);
                self.partial.clear();
                self.partial.shrink_to(KEEP_CAPACITY);
                result?;
            }
        }
        check_len(self.partial.len() + bytes.len())?;
        self.partial.extend_from_slice(bytes);
        Ok(())
    }
}

fn check_len(len: usize) -> Result<(), DisconnectReason> {
    if len > MAX_MESSAGE_LEN {
        return Err(DisconnectReason::Protocol(format!("message exceeds {MAX_MESSAGE_LEN} bytes")));
    }
    Ok(())
}

fn deliver(line: &[u8], on_message: &mut impl FnMut(Value) -> io::Result<()>) -> Result<(), DisconnectReason> {
    check_len(line.len())?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.iter().all(u8::is_ascii_whitespace) {
        return Ok(());
    }
    let message = serde_json::from_slice(line)
        .map_err(|error| DisconnectReason::Protocol(format!("invalid JSON message: {error}")))?;
    on_message(message).map_err(DisconnectReason::Io)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn collect(reader: &mut LineReader, chunks: &[&[u8]]) -> Result<Vec<Value>, DisconnectReason> {
        let mut out = Vec::new();
        for chunk in chunks {
            reader.push(chunk, |message| {
                out.push(message);
                Ok(())
            })?;
        }
        Ok(out)
    }

    #[test]
    fn encode_appends_exactly_one_newline() {
        let frame = encode(&json!({"text": "line one\nline two"})).unwrap();
        assert_eq!(&*frame, b"{\"text\":\"line one\\nline two\"}\n");
    }

    #[test]
    fn encode_rejects_oversized_messages() {
        let error = encode(&"x".repeat(MAX_MESSAGE_LEN)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn messages_split_across_reads_are_reassembled() {
        let mut reader = LineReader::default();
        let messages = collect(&mut reader, &[b"{\"a\":", b"1}\n{\"b\"", b":2}\r\n\n  \n{\"c\":3}"]).unwrap();
        assert_eq!(messages, vec![json!({"a": 1}), json!({"b": 2})]);
        let messages = collect(&mut reader, &[b"\n"]).unwrap();
        assert_eq!(messages, vec![json!({"c": 3})]);
    }

    #[test]
    fn invalid_json_is_a_protocol_error() {
        let mut reader = LineReader::default();
        assert!(matches!(collect(&mut reader, &[b"{\"a\":1}\nnot json\n"]), Err(DisconnectReason::Protocol(_))));
        let mut reader = LineReader::default();
        assert!(matches!(collect(&mut reader, &[b"{\"a\":1} {\"b\":2}\n"]), Err(DisconnectReason::Protocol(_))));
    }

    #[test]
    fn oversized_line_fails_before_its_newline_arrives() {
        let mut reader = LineReader::default();
        let chunk = vec![b'x'; 1024 * 1024];
        let chunks: Vec<&[u8]> = std::iter::repeat_n(chunk.as_slice(), 5).collect();
        assert!(matches!(collect(&mut reader, &chunks), Err(DisconnectReason::Protocol(_))));
    }

    #[test]
    fn callback_errors_stop_the_stream() {
        let mut reader = LineReader::default();
        let result = reader.push(b"{}\n{}\n", |_| Err(io::Error::other("rejected")));
        assert!(matches!(result, Err(DisconnectReason::Io(_))));
    }
}
