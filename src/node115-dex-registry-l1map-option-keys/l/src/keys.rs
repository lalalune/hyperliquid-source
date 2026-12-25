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

/// Direct helper routes for selector 6. Fields follow the three key-related
/// argument registers (rcx/r8/r9 for mode 3, rdx/rcx/r8 for mode 4).
#[derive(Debug, PartialEq, Eq)]
pub enum KeyCall {
    Mode3(u64, u64, u64),
    Mode4(u64, u64, u64),
}

/// Project the calls after collecting the registry map at +0x6c8.
/// This selector guarantees tag one. Other selectors can use tag zero
/// to index the separate 0x510-stride array.
pub fn key_calls(m: &L1Map<u64, Value176>, mode: u8) -> impl Iterator<Item = KeyCall> {
    let snapshot = keys(m);
    let rows = if mode < 2 { Vec::new() } else { snapshot };
    rows.into_iter().flatten().filter_map(move |key| match mode {
        3 => Some(KeyCall::Mode3(key, 0, key)),
        4 => Some(KeyCall::Mode4(key, 0, key)),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(key: u64) -> (u64, Value176) {
        (key, Value176([17; 22]))
    }

    #[test]
    fn wrapped_ring_keeps_zero_and_duplicates_across_the_split() {
        let mut ring = VecDeque::with_capacity(5);
        ring.extend((0..ring.capacity() as u64).map(row));
        while ring.len() > 1 {
            ring.pop_front();
        }
        let first = ring.capacity() as u64 - 1;
        ring.extend([0, u64::MAX, 0, 1].map(row));
        assert_eq!(ring.as_slices().1.len(), 4);
        let map = L1Map::Ring(ring);
        let expected = [first, 0, u64::MAX, 0, 1];
        assert_eq!(keys(&map), expected.map(Some));
        for mode in 0..=u8::MAX {
            let calls: Vec<_> = key_calls(&map, mode).collect();
            match mode {
                3 => assert_eq!(calls, expected.map(|k| KeyCall::Mode3(k, 0, k))),
                4 => assert_eq!(calls, expected.map(|k| KeyCall::Mode4(k, 0, k))),
                _ => assert!(calls.is_empty()),
            }
        }
    }

    #[test]
    fn tree_snapshot_survives_map_drop_and_preserves_unsigned_order() {
        let calls = {
            let map = L1Map::Tree((0..64).rev().chain([u64::MAX]).map(row).collect());
            key_calls(&map, 4)
        };
        assert!(calls.eq((0..64).chain([u64::MAX]).map(|k| KeyCall::Mode4(k, 0, k))));
        for empty in [L1Map::Tree(BTreeMap::new()), L1Map::Ring(VecDeque::new())] {
            assert_eq!(key_calls(&empty, 3).next(), None);
        }
    }
}
