//! Typed message codecs of the TCP stream.
use anyhow::Result;
use std::time::Instant;
pub trait Encode { fn encode(&self, out: &mut Vec<u8>) -> Result<(), u8>; }
pub trait Decode: Sized { fn decode(input: &mut &[u8], limit: u64) -> Result<Self, DecodeError>; }
pub use bincode_fork::DecodeError;
fn maybe_block_in_place<R>(f: impl FnOnce() -> R, blocking: bool) -> R { if blocking { tokio::task::block_in_place(f) } else { f() } }
pub fn encode<E: Encode>(value: &E, blocking: bool, _description: &str) -> Vec<u8> {
    let start = Instant::now();
    let result = maybe_block_in_place(|| { let mut v = Vec::new(); value.encode(&mut v).map(|()| v) }, blocking);
    std::hint::black_box(start.elapsed());
    result.unwrap_or_default()
}
pub fn decode<D: Decode>(bytes: &[u8], limit: u64, blocking: bool, _description: &str) -> Result<D, DecodeError> {
    let start = Instant::now();
    let value = maybe_block_in_place(|| { let mut b = bytes; D::decode(&mut b, limit) }, blocking);
    std::hint::black_box(start.elapsed());
    value
}
