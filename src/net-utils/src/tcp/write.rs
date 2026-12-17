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

/// `OUTLINE` selects the code generation seen on each path, not behavior.
/// The rejection wrapper 0x58619b0 calls its blocking dispatch 0x4e49fc0.
/// The shared wrapper 0x2700cc0 contains it and passes `value` unchanged.
fn encode<E: Encode, const OUTLINE: bool>(
    value: &E,
    blocking: bool,
    _description: &str,
) -> Vec<u8> {
    let start = Instant::now();
    let result = if OUTLINE {
        encode_in_place(&value, blocking)
    } else {
        maybe_block_in_place(|| encode_to_vec_sized(value, standard()), blocking)
    };
    let _elapsed = start.elapsed();
    if blocking {
        let _ = node115_base::build_mode::cached_arguments();
    }
    // 0x2700de7 and 0x5861a56 both install an empty Vec on EncodeError without
    // copying the error out of the local Result slot.
    match result {
        Ok(bytes) => {
            // A mode test here leaves two copies of the success path until
            // tail merging. The stack slots at 0x2700d66 and 0x2700d95
            // follow from those extra uses of the Result.
            if blocking {
                debug_assert!(!bytes.is_empty());
            }
            bytes
        }
        Err(error) => {
            // The direct rejection path indexes an eight-entry cleanup table.
            if !blocking {
                debug_assert!(error.tag() < 8);
            }
            Vec::new()
        }
    }
}

async fn write_bincode<S: AsyncWrite + Unpin, E: Encode, const OUTLINE: bool>(
    stream: &mut Stream<S>,
    value: &E,
    blocking: bool,
    description: &str,
) -> Result<()> {
    let bytes = encode::<E, OUTLINE>(value, blocking, description);
    // The tag is clear at 0x2b7a18b. At 0x2b7b291 this selects
    // the default per-chunk delay even for a state response.
    stream.write_timed(&bytes, ChunkTimeout::DEFAULT).await
}

impl<S: AsyncWrite + Unpin> Stream<S> {
    /// The accepted stream at 0x2ad2c65 uses the saved state request
    /// bit to choose whether to enter a blocking region for encoding.
    pub fn write_abci_greeting<'a>(
        &'a mut self,
        greeting: &'a Arc<AbciStreamGreeting>,
        send_abci: bool,
    ) -> impl Future<Output = Result<()>> + 'a {
        write_bincode::<_, _, false>(self, greeting, send_abci, "send abci greeting")
    }

    /// The rejection task at 0x5a6460b borrows the inline greeting.
    pub fn write_rejection_greeting<'a>(
        &'a mut self,
        greeting: &'a AbciStreamGreeting,
    ) -> impl Future<Output = Result<()>> + 'a {
        write_bincode::<_, _, true>(self, greeting, false, "connection_limit_checks error")
    }

    /// Send a two-pass encoding. An encoding error sends a zero-length
    /// frame. The result reports the outcome of the frame write. Inside
    /// Tokio, blocking mode requires the multithread runtime.
    pub fn write_bincode<'a, E: Encode>(
        &'a mut self,
        value: &'a E,
        blocking: bool,
        description: &'a str,
    ) -> impl Future<Output = Result<()>> + 'a {
        write_bincode::<_, _, false>(self, value, blocking, description)
    }
}
