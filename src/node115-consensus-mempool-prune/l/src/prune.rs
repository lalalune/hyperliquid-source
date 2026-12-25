// SPDX-License-Identifier: MIT
//! Consensus mempool check (node 0x28abdd0, called from 0x2e098e0 near node/src/consensus/mempool.rs):
//! when the map holds more than 1100 rows, collect the first ten keys into a Vec<u64> that is then dropped.
//! The extra BTreeMap iterations in exercise() are build devices (copied from the dex-registry crates).
use super::*;
use super::l1map::L1Map;
use std::collections::{BTreeMap, VecDeque};

/// Stand-in for the 88-byte row value: only its size and alignment reach this code.
pub struct Value88(pub [u64; 11]);

/// Stand-in owner: the map sits 24 bytes into the structure the node passes.
#[repr(C)]
pub struct Pool {
    pub head: [u64; 3],
    pub map: L1Map<u64, Value88>,
}

#[inline(never)]
pub fn prune(p: &Pool) {
    let len = match &p.map {
        L1Map::Ring(rows) => rows.len(),
        L1Map::Tree(rows) => rows.len(),
    };
    if len.checked_mul(2).is_none_or(|d| d > 2200) {
        let _first: Vec<u64> = p.map.iter().map(|(k, _)| *k).take(10).collect();
    }
}

pub fn exercise(b: &[u8]) {
    let mut r = VecDeque::new();
    r.push_back((b.len() as u64, Value88([1; 11])));
    let map = if b.len() > 2 { L1Map::Ring(r) } else { L1Map::Tree(BTreeMap::new()) };
    let p = Pool { head: [0; 3], map };
    prune(black_box(&p));
    if let L1Map::Tree(t) = &p.map {
        black_box(t.iter().map(|(k, v)| k ^ v.0[1]).sum::<u64>());
        black_box(t.iter().filter(|(k, _)| **k > 3).count());
        black_box(t.iter().find(|(_, v)| v.0[2] == 9).map(|(k, _)| *k));
    }
}
