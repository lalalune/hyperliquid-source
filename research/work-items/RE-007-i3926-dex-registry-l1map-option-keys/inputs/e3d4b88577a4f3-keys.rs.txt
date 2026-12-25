// SPDX-License-Identifier: MIT
//! Keys of an L1Map<u64, _> with 176-byte values, collected as Some(key) into a
//! Vec<Option<u64>> (node 0x22b2750 and its copy 0x5acab10, called from dex-registry code).
//! The extra BTreeMap iterations in exercise() are build devices.
use super::*;
use super::l1map::L1Map;
use std::collections::{BTreeMap, VecDeque};

/// Stand-in for the 176-byte map value: only its size and alignment reach this
/// code, the real type has not been recovered.
pub struct Value176(pub [u64; 22]);

#[inline(never)]
pub fn keys(m: &L1Map<u64, Value176>) -> Vec<Option<u64>> {
    m.iter().map(|(k, _)| Some(*k)).collect()
}

pub fn exercise(b: &[u8]) {
    let mut r = VecDeque::new();
    r.push_back((b.len() as u64, Value176([1; 22])));
    let m = if b.len() > 2 { L1Map::Ring(r) } else { L1Map::Tree(BTreeMap::new()) };
    black_box(keys(&m));
    if let L1Map::Tree(t) = &m {
        black_box(t.iter().map(|(k, v)| k ^ v.0[1]).sum::<u64>());
        black_box(t.iter().filter(|(k, _)| **k > 3).count());
        black_box(t.iter().find(|(_, v)| v.0[2] == 9).map(|(k, _)| *k));
    }
}
