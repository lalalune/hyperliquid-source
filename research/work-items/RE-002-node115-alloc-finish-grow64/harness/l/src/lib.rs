// SPDX-License-Identifier: MIT
// Only push64 is reached from main. res64 is a second user of RawVecInner::grow_amortized (it makes LLVM
// inline grow_amortized into grow_one) and push3 gives finish_grow a second element layout before the link.
// Both are dead after ThinLTO; see README.md.
#[inline(never)]
pub fn push64(v: &mut Vec<[u64; 8]>, x: u64) { v.push([x; 8]); }
#[inline(never)]
pub fn res64(v: &mut Vec<[u64; 8]>, n: usize) { v.reserve(n); }
#[inline(never)]
pub fn push3(v: &mut Vec<[u8; 3]>, x: u8) { v.push([x; 3]); }
