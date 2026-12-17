//! Compile only. The ABCI stream greeting decode wrapper at #115 0x26fe940.
#![forbid(unsafe_code)]
use bincode_fork::DecodeError;
use std::time::Instant;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../RE-012-node115-transport-greeting-decode/src/scalar.rs"]
mod scalar;

use scalar::{Configuration, SliceReader};
pub type DecoderImpl<R> = scalar::DecoderImpl<R, Configuration>;

mod abci;
mod bridge;

use abci::AbciStream;

pub trait Message: Sized {
    fn decode(decoder: &mut DecoderImpl<SliceReader<'_>>) -> Result<Self, DecodeError>;
}

/// The panics at 0x26feb1d, 0x26ff150 and 0x26ff16b report
/// z_forks/bincode-fork/src/lib.rs:171:22 for an overflowing subtraction.
fn decode_from_slice<D: Message>(
    src: &[u8],
    config: Configuration,
) -> Result<(D, usize), DecodeError> {
    let mut decoder = DecoderImpl {
        reader: SliceReader { slice: src },
        config,
        bytes_read: 0,
    };
    let value = D::decode(&mut decoder)?;
    let bytes_read = src.len() - decoder.reader.slice.len();
    Ok((value, bytes_read))
}

/// Each path stores the count as an Option next to the result.
fn with_bytes_read<D>(
    result: Result<(D, usize), DecodeError>,
) -> (Result<D, DecodeError>, Option<usize>) {
    match result {
        Ok((value, n)) => (Ok(value), Some(n)),
        Err(error) => (Err(error), None),
    }
}

/// base/src/u.rs:531:9. The extra closure keeps the call without a runtime
/// handoff at 0x26feb56 apart from the direct path at 0x26fea2f.
#[allow(clippy::redundant_closure)]
fn maybe_block_in_place<R>(f: impl FnOnce() -> R, blocking: bool) -> R {
    if blocking {
        tokio::task::block_in_place(|| f())
    } else {
        f()
    }
}

#[inline(never)]
fn limited_decode<D: Message>(
    bytes: &[u8],
    limit: usize,
    blocking: bool,
    _description: &str,
) -> Result<D, DecodeError> {
    let start = Instant::now();
    let config = Configuration { limit: Some(limit) };
    let (value, _bytes_read) = maybe_block_in_place(
        || with_bytes_read(decode_from_slice::<D>(bytes, config)),
        blocking,
    );
    let _elapsed = start.elapsed();
    if blocking {
        let _ = node115_base::build_mode::cached_arguments();
    }
    value
}

fn main() {
    std::hint::black_box(limited_decode::<AbciStream> as *const ());
}

#[cfg(test)]
mod tests;
