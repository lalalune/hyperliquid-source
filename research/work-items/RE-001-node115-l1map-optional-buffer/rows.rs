//! MIT. The bulk constructor is from RE-001-node115-alt-l1map-bulk.
//! Key and value types model layouts only.
#![allow(dead_code)]
#[path = "../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
use l1_map::{L1Map, SMALL_CAPACITY_THRESHOLD};
use std::collections::VecDeque;
const fn small_limit<K, V>() -> usize {
    if size_of::<(K, V)>() >= 272 {
        0
    } else {
        SMALL_CAPACITY_THRESHOLD
    }
}

/// Sort the rows, refuse duplicate keys, and pick the ring or the tree by length.
#[inline(never)]
pub fn from_unique_rows<K: Ord, V>(mut rows: Vec<(K, V)>) -> Option<L1Map<K, V>> {
    if has_duplicate_keys(&mut rows) {
        return None;
    }
    Some(from_sorted_rows(rows))
}

#[inline]
fn has_duplicate_keys<K: Ord, V>(rows: &mut Vec<(K, V)>) -> bool {
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows.array_windows().any(|[a, b]| a.0 == b.0)
}

#[inline]
fn from_sorted_rows<K: Ord, V>(rows: Vec<(K, V)>) -> L1Map<K, V> {
    if rows.len() > small_limit::<K, V>() {
        L1Map::Large(rows.into_iter().collect())
    } else {
        let mut ring: VecDeque<_> = rows.into();
        ring.shrink_to_fit();
        L1Map::Small(ring)
    }
}


// Only the optional capacity, pointer and element stride are constrained.
#[cfg(not(wrong_stride))]
type Element = [u64; 3];
#[cfg(wrong_stride)]
type Element = [u64; 2];
type Value = (Option<Vec<Element>>, u64);

#[inline(never)]
pub fn keep() {
    std::hint::black_box(from_unique_rows::<u64, Value> as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(k: u64) -> (u64, Value) {
        let buffer = match k % 3 {
            0 => None,
            1 => Some(Vec::new()),
            _ => Some(vec![[k; 3]]),
        };
        (k, (buffer, k))
    }

    #[test]
    fn layout_and_keys() {
        let r = row(2);
        assert_eq!(size_of::<Element>(), 24);
        assert_eq!(size_of_val(&r), 40);
        assert_eq!(&r.1.0 as *const _ as usize - &r as *const _ as usize, 8);
        let Some(L1Map::Small(q)) = from_unique_rows(vec![row(u64::MAX), row(0), row(1 << 63)]) else {
            panic!();
        };
        assert!(q.iter().map(|r| r.0).eq([0, 1 << 63, u64::MAX]));
    }

    #[test]
    fn capacities_and_cutoffs() {
        for n in [0, 1, 2, 20, 21, 64, 65] {
            let rows = (0..n).rev().map(row).collect();
            match from_unique_rows(rows).unwrap() {
                L1Map::Small(q) => {
                    assert!(n <= 64);
                    assert!(q.into_iter().eq((0..n).map(row)));
                }
                L1Map::Large(m) => {
                    assert!(n > 64);
                    assert!(m.into_iter().eq((0..n).map(row)));
                }
            }
            for k in 0..n.min(3) {
                let mut dup = row(k);
                dup.1.1 = u64::MAX;
                let rows = (0..n).map(row).chain([dup]).collect();
                assert!(from_unique_rows(rows).is_none());
            }
        }
    }
}
