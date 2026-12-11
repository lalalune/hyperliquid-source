#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::hint::black_box;

fn locate<'rows, K: Ord, V>(rows: &'rows VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
    // Taking the method's address makes rustc emit the actual alloc method as a
    // distinct function. The comparison uses that function, excluding this caller.
    let method: fn(&'rows VecDeque<(K, V)>, _) -> _ = VecDeque::binary_search_by;
    black_box(method)(rows, move |(candidate, _): &(K, V)| candidate.cmp(key))
}

pub fn scalar16(rows: &VecDeque<(u64, u64)>, key: &u64) -> Result<usize, usize> {
    locate(rows, key)
}

pub fn scalar32(rows: &VecDeque<(u64, [u64; 3])>, key: &u64) -> Result<usize, usize> {
    locate(rows, key)
}

pub fn bytes20(rows: &VecDeque<([u8; 20], [u8; 12])>, key: &[u8; 20]) -> Result<usize, usize> {
    locate(rows, key)
}

// Ordinary inlined wrappers provide a separate compilation-shape control.
pub fn inline16(rows: &VecDeque<(u64, u64)>, key: &u64) -> Result<usize, usize> {
    rows.binary_search_by(|(candidate, _)| candidate.cmp(key))
}

pub fn inline32(rows: &VecDeque<(u64, [u64; 3])>, key: &u64) -> Result<usize, usize> {
    rows.binary_search_by(|(candidate, _)| candidate.cmp(key))
}
