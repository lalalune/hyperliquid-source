//! MIT. node #115 0x4e4bc20: deterministic SipHash-1-3 (std DefaultHasher::new(), zero keys) of two u64 values, as used by
//! the block_events recorders (callers 0x545eaf0 and 0x545fa30, reached from Recorders::record and record_spot).
use std::hash::{DefaultHasher, Hash, Hasher};
use std::hint::black_box;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
pub fn hash_pair(a: u64, b: u64) -> u64 {
    let mut h = DefaultHasher::new();
    a.hash(&mut h);
    b.hash(&mut h);
    h.finish()
}
/// Build device: a user of Hasher::write with a run-time length keeps the length a real, unbounded argument.
#[inline(never)]
pub fn hash_bytes(a: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    h.write(a);
    h.finish()
}
fn main() {
    black_box(black_box(hash_bytes as fn(&[u8]) -> u64)(black_box(&b"abc"[..])));
    let f = black_box(hash_pair as fn(u64, u64) -> u64);
    black_box(f(black_box(1), black_box(2)));
}
