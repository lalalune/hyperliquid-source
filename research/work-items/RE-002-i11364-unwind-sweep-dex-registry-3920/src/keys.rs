// SPDX-License-Identifier: MIT
//! The key is followed by 176 bytes. The filtered collector tests the word at row +0x50.
use crate::l1map::L1Map;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

pub struct Value176(pub [u64; 22]);

#[inline(never)]
pub fn keys(m: &L1Map<u64, Value176>) -> Vec<Option<u64>> {
    m.iter().map(|(k, _)| Some(*k)).collect()
}

#[inline(never)]
pub fn filtered_keys(m: &L1Map<u64, Value176>) -> Vec<u64> {
    m.iter()
        .filter(|(_, v)| v.0[9] != 0)
        .map(|(k, _)| *k)
        .collect()
}

// Retaining the unfiltered collector keeps the Option collector off the end
// of the unwind section. We do not count a window for this function.
#[inline(never)]
pub fn all_keys(m: &L1Map<u64, Value176>) -> Vec<u64> {
    m.iter().map(|(k, _)| *k).collect()
}

pub fn exercise(b: &[u8]) {
    let mut r = VecDeque::new();
    r.push_back((b.len() as u64, Value176([1; 22])));
    let m = if b.len() > 2 {
        L1Map::Ring(r)
    } else {
        L1Map::Tree(BTreeMap::new())
    };
    black_box(keys(&m));
    black_box(all_keys(&m));
    black_box(filtered_keys(&m));
    if let L1Map::Tree(t) = &m {
        black_box(t.iter().map(|(k, v)| k ^ v.0[1]).sum::<u64>());
        black_box(t.iter().filter(|(k, _)| **k > 3).count());
        black_box(t.iter().find(|(_, v)| v.0[2] == 9).map(|(k, _)| *k));
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
