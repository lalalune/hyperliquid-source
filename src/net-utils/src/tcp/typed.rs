//! Node #115 typed reads. The listener greeting and the RPC client make
//! different choices for both the header timer and the decoding context.

use super::asynchronous::{Stream, ignore_alert};
use crate::gossip::TcpGreeting;
use anyhow::{Result, anyhow};
use bincode_fork::{Decode, DecodeError, decode_from_slice, standard};
use std::time::Instant;
use tokio::io::AsyncRead;

// The direct path at 0x27000d1 installs a new limit and a zero charge.
// The alternate path at 0x2700051 sets up a Tokio blocking region first.
fn decode<D: Decode>(
    bytes: &[u8],
    limit: u64,
    blocking: bool,
    _description: &str,
) -> Result<D, DecodeError> {
    let start = Instant::now();
    let read = || decode_from_slice(bytes, standard().with_limit_bytes(limit)).map(|(v, _)| v);
    let value = if blocking {
        tokio::task::block_in_place(read)
    } else {
        read()
    };
    let _elapsed = start.elapsed();
    // 0x27002ad and 0x5860ea8 test the original mode again after
    // decoding. Both paths discard the value of the shared LazyLock.
    if blocking {
        let _ = node115_base::build_mode::cached_arguments();
    }
    value
}

impl<S: AsyncRead + Unpin> Stream<S> {
    /// The two incoming gossip pollers at 0x2acd482 and 0x2ad14e2 use
    /// a timed header and decode directly with a 1,000-byte limit.
    pub fn read_greeting<'a>(
        &'a mut self,
        description: &'a str,
    ) -> impl Future<Output = Result<TcpGreeting>> + 'a {
        self.read_bincode(true, description, 1_000, false)
    }

    /// Return the typed value. The two callers use the word at +8
    /// only on the error path (0x2acd53c and 0x2ad154b).
    /// Trailing bytes in that frame are accepted. When using Tokio, the
    /// blocking mode requires a multi-threaded runtime.
    pub fn read_bincode<'a, D: Decode + 'a>(
        &'a mut self,
        time_header: bool,
        description: &'a str,
        limit: u64,
        blocking: bool,
    ) -> impl Future<Output = Result<D>> + 'a {
        TcpRead(self, time_header).read_bincode(limit, blocking, description)
    }
}

// Q+0x268 and Q+0x270 form the two inputs shared with the frame
// reader. The decode mode at Q+0x27a is independent.
struct TcpRead<'a, S>(&'a mut Stream<S>, bool);

impl<S: AsyncRead + Unpin> TcpRead<'_, S> {
    async fn read_bincode<D: Decode>(
        self,
        limit: u64,
        blocking: bool,
        description: &str,
    ) -> Result<D> {
        let bytes = self
            .0
            .read_bytes(self.1, description, limit, ignore_alert)
            .await?;
        decode(&bytes, limit, blocking, description)
            .map_err(|error| anyhow!("TcpRead::bincode err: {error}"))
    }
}

#[cfg(feature = "tcp-client")]
impl super::client::Client {
    /// Decode one RPC reply after the frame timer finishes. The observed
    /// client requests a blocking region and needs Tokio's multithread runtime.
    pub async fn read_bincode_response<D: Decode>(
        &mut self,
        limit: u64,
        seconds: f64,
    ) -> Result<D> {
        self.read_response_with(limit, seconds, |bytes, limit, blocking, desc| {
            decode(bytes, limit, blocking, desc)
                .map_err(|error| anyhow!("TcpClient::read_bincode_response decode err: {error}"))
        })
        .await
    }
}
