// Upstream crate of the finish_grow probe; compiled as a bitcode rlib by build-finish-grow.sh, never run.
// One element layout (64 bytes, align 8) grows in this crate, so RawVecInner::finish_grow is specialised to it.
// reserve64 is a second, non-cold user of grow_amortized: with push64 alone, grow_amortized is inferred cold and
// stays out of line, and grow_one (0x144dcf0 in the node) is 38 bytes instead of 88.
#[inline(never)]
pub fn push64(v: &mut Vec<[u64; 8]>, x: [u64; 8]) { v.push(x); }
#[inline(never)]
pub fn reserve64(v: &mut Vec<[u64; 8]>, n: usize) { v.reserve(n); }
