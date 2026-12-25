//! Another user of the growth helper with another size and another alignment, so that both stay arguments.
#[inline(never)]
pub fn push_bytes(v: &mut Vec<u8>, w: &mut Vec<[u32; 3]>, n: usize) { v.reserve(n); w.reserve(n) }
