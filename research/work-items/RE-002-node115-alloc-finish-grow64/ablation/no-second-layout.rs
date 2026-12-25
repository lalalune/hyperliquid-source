// SPDX-License-Identifier: MIT
#[inline(never)]
pub fn push64(v: &mut Vec<[u64; 8]>, x: u64) { v.push([x; 8]); }
#[inline(never)]
pub fn res64(v: &mut Vec<[u64; 8]>, n: usize) { v.reserve(n); }
