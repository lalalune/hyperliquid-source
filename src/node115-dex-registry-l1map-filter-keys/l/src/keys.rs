// SPDX-License-Identifier: MIT
//! Keys of an L1Map<u64, _> with 176-byte values whose word at value +0x48 is not zero,
//! collected into a Vec<u64> (node 0x22b2120 and its copy 0x5aca0f0, unmatched).
//! keys() and the extra BTreeMap iterations in exercise() are build devices.
use super::*;
use super::l1map::L1Map;
use std::collections::{BTreeMap, VecDeque};

/// Stand-in for the 176-byte map value: only its size and alignment reach this
/// code, the real type has not been recovered.
pub struct Value176(pub [u64; 22]);

#[inline(never)]
pub fn keys(m: &L1Map<u64, Value176>) -> Vec<u64> {
    m.iter().map(|(k, _)| *k).collect()
}

#[inline(never)]
pub fn filtered_keys(m: &L1Map<u64, Value176>) -> Vec<u64> {
    m.iter().filter(|(_, v)| v.0[9] != 0).map(|(k, _)| *k).collect()
}

pub fn exercise(b: &[u8]) {
    black_box(filtered_keys(&L1Map::Tree(BTreeMap::new())));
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

/// Initial snapshot for the lookup-gated callers at 0x2a88af0, 0x5588d90
/// and 0x5588f30. Ring keys must be ordered as in the registry. Membership
/// ignores the filter word, so even a rejected key can trigger expansion.
#[cfg(test)]
pub fn initial_keys(m: &L1Map<u64, Value176>, key: u64, expand_on_hit: bool) -> Vec<u64> {
    let expand = expand_on_hit
        && match m {
            L1Map::Ring(rows) => rows.binary_search_by_key(&key, |row| row.0).is_ok(),
            L1Map::Tree(rows) => rows.contains_key(&key),
        };
    if expand {
        filtered_keys(m)
    } else {
        vec![key]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(key: u64, word: u64) -> (u64, Value176) {
        let mut value = Value176([u64::MAX; 22]);
        value.0[9] = word;
        (key, value)
    }

    #[test]
    fn membership_precedes_filter() {
        let map = L1Map::Tree(BTreeMap::from([row(0, 0), row(8, 1)]));
        assert_eq!(initial_keys(&map, 0, false), [0]);
        assert_eq!(initial_keys(&map, u64::MAX, true), [u64::MAX]);
        assert_eq!(initial_keys(&map, 0, true), [8]);
    }

    #[test]
    fn every_ring_split_preserves_first_hit_and_tail() {
        for head in 0..8 {
            for mask in 0u16..256 {
                let mut ring = VecDeque::with_capacity(8);
                for _ in 0..head {
                    ring.push_back(row(0, 0));
                    ring.pop_front();
                }
                let mut expected = Vec::new();
                for (i, key) in [0, 2, 4, 6, 8, 10, 12, u64::MAX].into_iter().enumerate() {
                    let keep = mask & (1 << i) != 0;
                    if keep {
                        expected.push(key);
                    }
                    ring.push_back(row(key, if keep { 1 << 63 } else { 0 }));
                }
                assert_eq!(ring.as_slices().1.len(), head);
                let map = L1Map::Ring(ring);
                for key in [0, 6, u64::MAX] {
                    assert_eq!(initial_keys(&map, key, true), expected);
                }
                assert_eq!(initial_keys(&map, 7, true), [7]);
                assert_eq!(initial_keys(&map, 6, false), [6]);
            }
        }
    }

    #[test]
    fn empty_and_multilevel_tree() {
        assert_eq!(initial_keys(&L1Map::Ring(VecDeque::new()), 9, true), [9]);
        assert_eq!(initial_keys(&L1Map::Tree(BTreeMap::new()), 0, true), [0]);
        let mut tree = BTreeMap::new();
        for k in (0..96).rev() {
            let (key, value) = row(k, u64::from(k % 16 == 15));
            tree.insert(key, value);
        }
        assert_eq!(initial_keys(&L1Map::Tree(tree), 48, true), [15, 31, 47, 63, 79, 95]);
    }
}
