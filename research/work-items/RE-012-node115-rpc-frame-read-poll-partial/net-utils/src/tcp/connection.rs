//! The consensus listener's per-connection frame loop in node #115: poll
//! body 0x2af8be0..0x2af9c09 and drop glue 0x2aa96b0..0x2aa9a02.
//!
//! The state table at 0x604364 has one suspension point, the frame read.
//! Before every frame, the first one included, 0x2af93bb..0x2af9477 formats a
//! new description and arms a fresh reader on the same stream with the
//! 11,000,000-byte limit. A failed read is dropped without a report at
//! 0x2af96d1. A failed read and a frame the consumer rejects both leave
//! the loop through the same teardown. That path first decrements the
//! shared per-peer count under its lock, then calls the stream destructor at
//! 0x2af97e0, which requests close(2). Dropping the suspended future instead
//! closes the stream without touching the count.

use std::fmt::Arguments;
use std::net::IpAddr;

use tokio::io::AsyncRead;

use super::{DEFAULT_MAX_FRAME_BYTES, asynchronous::Stream};

/// The consumer's decision for one complete frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// Read another frame from the same stream. The native loop continues
    /// after queueing a message (0x2af93b6) and after a frame the limiter
    /// rejects, which it discards without queueing (0x2af9085).
    Continue,
    /// Leave the loop and tear the connection down. The native decoder,
    /// address and two later identity checks (codes 0x21, 0x22, 0x25 and
    /// 0x26) do this.
    Close,
}

/// Serve one accepted consensus connection until a frame read fails or the
/// consumer closes it. The future returns `()`: no error reaches the task.
///
/// The description is `{ip}:{port}` with separate `IpAddr` and `u16`
/// arguments, so an IPv6 address is not bracketed. `alert` receives the
/// frame reader's over-limit message. The consumer runs synchronously in the
/// same poll as the completed read. `release` runs once after the loop and
/// before the stream is dropped. If this future is dropped while a read is
/// pending, the stream is closed and `release` is not called (0x2aa96c6).
pub async fn serve<S: AsyncRead + Unpin>(
    mut stream: Stream<S>,
    ip: IpAddr,
    port: u16,
    time_header: bool,
    mut alert: impl FnMut(Arguments<'_>),
    mut frame: impl FnMut(Vec<u8>) -> Next,
    release: impl FnOnce(IpAddr, u16),
) {
    loop {
        // Template 0x43e0ca, arguments formatted by 0x1687690 and 0x16882a0.
        let desc = format!("consensus connection bytes {ip}:{port}");
        let read = super::asynchronous::TcpRead(&mut stream, time_header).read_bytes(DEFAULT_MAX_FRAME_BYTES, &desc)
            .await;
        // 0x2af8cb0 frees the description before inspecting the result.
        drop(desc);
        match read {
            Ok(bytes) => {
                if frame(bytes) == Next::Close {
                    break;
                }
            }
            Err(error) => {
                drop(error);
                break;
            }
        }
    }
    release(ip, port);
    drop(stream);
}
