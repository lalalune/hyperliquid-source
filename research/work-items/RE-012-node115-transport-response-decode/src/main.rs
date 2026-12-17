//! Compile only. Limited decode wrappers of #115 0x2700010 and 0x26ff210.
#![forbid(unsafe_code)]
use bincode_fork::{AllowedEnumVariants, DecodeError};
use net_utils::gossip::{BroadcastGroup, TcpGreeting, TcpId};
use std::time::Instant;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../RE-012-node115-transport-greeting-decode/src/scalar.rs"]
mod scalar;

use scalar::{Configuration, Decode, Reader, SliceReader};
pub type DecoderImpl<R> = scalar::DecoderImpl<R, Configuration>;

impl Decode for bool {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        match u8::decode(decoder)? {
            0 => Ok(false),
            1 => Ok(true),
            byte => Err(DecodeError::InvalidBooleanValue(byte)),
        }
    }
}

#[path = "../../../../src/net-utils/src/gossip/greeting/decode.rs"]
mod decode;
mod response;

/// Each wrapper calls one message decoder from all three of its paths.
pub trait Message: Sized {
    fn decode(decoder: &mut DecoderImpl<SliceReader<'_>>) -> Result<Self, DecodeError>;
}

impl Message for TcpGreeting {
    #[inline(never)]
    fn decode(decoder: &mut DecoderImpl<SliceReader<'_>>) -> Result<Self, DecodeError> {
        <Self as Decode>::decode(decoder)
    }
}

/// 0x2700562 and 0x270057b report z_forks/bincode-fork/src/lib.rs:171:22
/// through the subtraction overflow panic.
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

/// The blocking paths write Some(count) at 0x27001bc and None at 0x2700207.
fn with_bytes_read<D>(
    result: Result<(D, usize), DecodeError>,
) -> (Result<D, DecodeError>, Option<usize>) {
    match result {
        Ok((value, n)) => (Ok(value), Some(n)),
        Err(error) => (Err(error), None),
    }
}

/// base/src/u.rs:531:9. The extra closure keeps the call without a runtime
/// handoff at 0x2700195 apart from the direct call at 0x27000fc.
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
    std::hint::black_box(limited_decode::<response::GossipResponse> as *const ());
    std::hint::black_box(limited_decode::<TcpGreeting> as *const ());
}

#[cfg(test)]
mod tests;
