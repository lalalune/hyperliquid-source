//! Typed writes on the two #115 ABCI greeting paths.

use super::asynchronous::{ChunkTimeout, Stream};
use crate::stream_protocols::AbciStreamGreeting;
use anyhow::Result;
use bincode_fork::{Encode, enc::encode_to_vec_sized, standard};
use std::{sync::Arc, time::Instant};
use tokio::io::AsyncWrite;

// Node #115 `base/src/u.rs:531:9` (`0x4e49fc0` out-of-line on the rejection
// path `0x58619e0`, inlined on `0x2700cc0` and `0x2700010`).
pub(crate) fn maybe_block_in_place<R>(f: impl FnOnce() -> R, blocking: bool) -> R {
    if blocking {
        tokio::task::block_in_place(f)
    } else {
        f()
    }
}

// At 0x58619e0 the closure captures the address of the reference slot.
// Keep this boundary local to the writer so typed reads can inline it.
#[inline(never)]
fn encode_in_place<E: Encode>(
    value: &&E,
    blocking: bool,
) -> Result<Vec<u8>, bincode_fork::EncodeError> {
    maybe_block_in_place(|| encode_to_vec_sized(value, standard()), blocking)
}

fn encode<E: Encode>(value: &E, blocking: bool, _description: &str) -> Vec<u8> {
    let start = Instant::now();
    let result = encode_in_place(&value, blocking);
    let _elapsed = start.elapsed();
    if blocking {
        let _ = node115_base::build_mode::cached_arguments();
    }
    // 0x2700de7 and 0x5861a56 both install an empty Vec on EncodeError without
    // copying the error out of the local Result slot.
    match result {
        Ok(bytes) => bytes,
        Err(error) => {
            // The direct rejection path indexes an eight-entry cleanup table.
            if !blocking {
                debug_assert!(error.tag() < 8);
            }
            Vec::new()
        }
    }
}

impl<S: AsyncWrite + Unpin> Stream<S> {
    /// The accepted stream at 0x2ad2c65 uses the saved state request
    /// bit to choose whether to enter a blocking region for encoding.
    pub fn write_abci_greeting<'a>(
        &'a mut self,
        greeting: &'a Arc<AbciStreamGreeting>,
        send_abci: bool,
    ) -> impl Future<Output = Result<()>> + 'a {
        self.write_bincode(greeting, send_abci, "send abci greeting")
    }

    /// The rejection task at 0x5a6460b borrows the inline greeting.
    pub fn write_rejection_greeting<'a>(
        &'a mut self,
        greeting: &'a AbciStreamGreeting,
    ) -> impl Future<Output = Result<()>> + 'a {
        self.write_bincode(greeting, false, "connection_limit_checks error")
    }

    /// Send a two-pass encoding. An encoding error sends a zero-length
    /// frame. The result reports the outcome of the frame write. Inside
    /// Tokio, blocking mode requires the multithread runtime.
    pub async fn write_bincode<E: Encode>(
        &mut self,
        value: &E,
        blocking: bool,
        description: &str,
    ) -> Result<()> {
        let bytes = encode(value, blocking, description);
        // The tag is clear at 0x2b7a18b. At 0x2b7b291 this selects
        // the default per-chunk delay even for a state response.
        self.write_timed(&bytes, ChunkTimeout::DEFAULT).await
    }
}
