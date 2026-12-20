//! Reassembling fragmented WebSocket messages, with a cap on the total.
//!
//! fastwebsockets' `FragmentCollectorRead` checks its size limit per frame
//! only: a peer could open a message with `FIN = 0` and append continuation
//! frames, each under the limit, until the process ran out of memory, which
//! aborts it outright. That works before authentication and needs nothing more
//! than a plain `ws://` path or a hostile Miniserver. [`MessageReader`] does
//! the same reassembly and counts the whole message against
//! [`MAX_MESSAGE_BYTES`].

use bytes::BytesMut;
use fastwebsockets::{Frame, OpCode, Payload, WebSocketError, WebSocketRead};
use std::future::Future;
use tokio::io::AsyncRead;

/// Largest message, fragmented or not, the client accepts: the limit
/// fastwebsockets already applies to a single frame. A structure file, the
/// largest thing a Miniserver sends, is a few megabytes.
pub(crate) const MAX_MESSAGE_BYTES: usize = 64 << 20;

/// Reads whole messages off a [`WebSocketRead`].
///
/// Unfragmented frames, which is everything a Miniserver sends in practice,
/// pass through without a copy.
pub(crate) struct MessageReader<S> {
    read: WebSocketRead<S>,
    /// Opcode and bytes of a message whose final frame has not arrived yet.
    partial: Option<(OpCode, BytesMut)>,
    limit: usize,
}

impl<S> std::fmt::Debug for MessageReader<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessageReader")
            .field("partial", &self.partial.as_ref().map(|(_, b)| b.len()))
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + Unpin> MessageReader<S> {
    pub(crate) fn new(read: WebSocketRead<S>) -> Self {
        Self::with_limit(read, MAX_MESSAGE_BYTES)
    }

    pub(crate) fn with_limit(read: WebSocketRead<S>, limit: usize) -> Self {
        Self {
            read,
            partial: None,
            limit,
        }
    }

    /// The next complete message, or a control frame.
    ///
    /// `send_fn` gets the frames the protocol obliges the client to send
    /// (close echo, pong), exactly as with `FragmentCollectorRead`.
    pub(crate) async fn read_frame<'f, R, E>(
        &mut self,
        send_fn: &mut impl FnMut(Frame<'f>) -> R,
    ) -> Result<Frame<'f>, WebSocketError>
    where
        E: Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
        R: Future<Output = std::result::Result<(), E>>,
    {
        loop {
            let frame = self.read.read_frame(send_fn).await?;
            let (fin, opcode) = (frame.fin, frame.opcode);
            let payload = owned(frame.payload);
            match opcode {
                OpCode::Text | OpCode::Binary => {
                    if self.partial.is_some() {
                        return Err(WebSocketError::InvalidFragment);
                    }
                    if fin {
                        return Ok(Frame::new(true, opcode, None, Payload::Bytes(payload)));
                    }
                    if payload.len() > self.limit {
                        return Err(WebSocketError::FrameTooLarge);
                    }
                    self.partial = Some((opcode, payload));
                }
                OpCode::Continuation => {
                    let Some((_, buf)) = self.partial.as_mut() else {
                        return Err(WebSocketError::InvalidContinuationFrame);
                    };
                    if buf.len().saturating_add(payload.len()) > self.limit {
                        self.partial = None;
                        return Err(WebSocketError::FrameTooLarge);
                    }
                    buf.extend_from_slice(&payload);
                    if fin {
                        let (opcode, buf) = self.partial.take().expect("checked above");
                        if opcode == OpCode::Text && std::str::from_utf8(&buf).is_err() {
                            return Err(WebSocketError::InvalidUTF8);
                        }
                        return Ok(Frame::new(true, opcode, None, Payload::Bytes(buf)));
                    }
                }
                // Control frames may arrive between the fragments of a message.
                _ => return Ok(Frame::new(fin, opcode, None, Payload::Bytes(payload))),
            }
        }
    }
}

/// The payload as owned bytes; fastwebsockets reads into `Payload::Bytes`, so
/// this moves rather than copies.
fn owned(payload: Payload<'_>) -> BytesMut {
    match payload {
        Payload::Bytes(bytes) => bytes,
        Payload::Owned(vec) => BytesMut::from(&vec[..]),
        Payload::Borrowed(slice) => BytesMut::from(slice),
        Payload::BorrowedMut(slice) => BytesMut::from(&slice[..]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastwebsockets::{Role, WebSocket};
    use tokio::io::{AsyncWriteExt, DuplexStream, duplex};

    /// An unmasked server-to-client frame.
    fn frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![if fin { 0x80 } else { 0 } | opcode];
        match payload.len() {
            n if n < 126 => out.push(n as u8),
            n if n <= 0xffff => {
                out.push(126);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                out.push(127);
                out.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        out.extend_from_slice(payload);
        out
    }

    fn reader(
        limit: usize,
    ) -> (
        MessageReader<tokio::io::ReadHalf<DuplexStream>>,
        DuplexStream,
    ) {
        let (client, server) = duplex(1 << 20);
        let (read, _write) =
            WebSocket::after_handshake(client, Role::Client).split(tokio::io::split);
        (MessageReader::with_limit(read, limit), server)
    }

    async fn next(
        r: &mut MessageReader<tokio::io::ReadHalf<DuplexStream>>,
    ) -> Result<(OpCode, Vec<u8>), WebSocketError> {
        let mut no_send = |_f: Frame<'_>| async { Ok::<(), std::io::Error>(()) };
        let f = r.read_frame(&mut no_send).await?;
        Ok((f.opcode, f.payload.to_vec()))
    }

    #[tokio::test]
    async fn fragments_are_joined_and_control_frames_pass_between_them() {
        let (mut r, mut server) = reader(1024);
        let mut wire = frame(true, 0x2, b"whole");
        wire.extend(frame(false, 0x1, b"he"));
        wire.extend(frame(true, 0xA, b"")); // pong between fragments
        wire.extend(frame(false, 0x0, b"ll"));
        wire.extend(frame(true, 0x0, b"o"));
        server.write_all(&wire).await.unwrap();

        assert_eq!(
            next(&mut r).await.unwrap(),
            (OpCode::Binary, b"whole".to_vec())
        );
        assert_eq!(next(&mut r).await.unwrap().0, OpCode::Pong);
        assert_eq!(
            next(&mut r).await.unwrap(),
            (OpCode::Text, b"hello".to_vec())
        );
    }

    /// The attack: every frame under the limit, the message far over it.
    #[tokio::test]
    async fn a_fragmented_message_over_the_limit_is_refused() {
        let (mut r, mut server) = reader(100);
        let chunk = [0u8; 60];
        let writer = tokio::spawn(async move {
            let _ = server.write_all(&frame(false, 0x2, &chunk)).await;
            for _ in 0..1000 {
                if server.write_all(&frame(false, 0x0, &chunk)).await.is_err() {
                    break;
                }
            }
        });
        assert!(matches!(
            next(&mut r).await,
            Err(WebSocketError::FrameTooLarge)
        ));
        drop(r);
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn a_message_exactly_at_the_limit_is_accepted() {
        let (mut r, mut server) = reader(100);
        let mut wire = frame(false, 0x2, &[1u8; 60]);
        wire.extend(frame(true, 0x0, &[2u8; 40]));
        server.write_all(&wire).await.unwrap();
        assert_eq!(next(&mut r).await.unwrap().1.len(), 100);
    }

    #[tokio::test]
    async fn protocol_violations_are_errors() {
        let (mut r, mut server) = reader(1024);
        server.write_all(&frame(true, 0x0, b"x")).await.unwrap();
        assert!(matches!(
            next(&mut r).await,
            Err(WebSocketError::InvalidContinuationFrame)
        ));

        let (mut r, mut server) = reader(1024);
        let mut wire = frame(false, 0x2, b"a");
        wire.extend(frame(true, 0x2, b"b"));
        server.write_all(&wire).await.unwrap();
        assert!(matches!(
            next(&mut r).await,
            Err(WebSocketError::InvalidFragment)
        ));

        // Invalid UTF-8 split across fragments of a text message.
        let (mut r, mut server) = reader(1024);
        let mut wire = frame(false, 0x1, &[0xC3]);
        wire.extend(frame(true, 0x0, &[0x28]));
        server.write_all(&wire).await.unwrap();
        assert!(matches!(
            next(&mut r).await,
            Err(WebSocketError::InvalidUTF8)
        ));
    }
}
