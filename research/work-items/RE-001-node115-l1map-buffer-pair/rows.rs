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


// Layout from rsc5_dequemap_d V200. Only the two buffers affect destruction.
#[cfg(not(wrong_stride))]
type Element = [u8; 32];
#[cfg(wrong_stride)]
type Element = [u8; 16];
type Value = (Option<u64>, ([u64; 4], Vec<u64>), ([u64; 2], Option<Vec<Element>>), [u64; 11]);
#[inline(never)]
pub fn keep() {
    use std::hint::black_box;
    black_box(from_unique_rows::<u64, Value> as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(key: u64) -> (u64, Value) {
        let extra = (key % 2 == 1).then(|| vec![[0; 32]]);
        (key, (None, ([0; 4], vec![key]), ([0; 2], extra), [0; 11]))
    }

    #[test]
    fn buffers_and_boundaries() {
        let r = row(1);
        let base = &r as *const _ as usize;
        assert_eq!(size_of_val(&r), 208);
        assert_eq!(&r.1.1.1 as *const _ as usize - base, 56);
        assert_eq!(&r.1.2.1 as *const _ as usize - base, 96);
        for n in [0, 1, 2, 20, 21, 64, 65] {
            let rows = (0..n).rev().map(row).collect();
            match from_unique_rows(rows).unwrap() {
                L1Map::Small(q) => {
                    assert!(n <= 64);
                    assert!(q.iter().map(|r| r.0).eq(0..n));
                }
                L1Map::Large(m) => {
                    assert!(n > 64);
                    assert!(m.keys().copied().eq(0..n));
                }
            }
        }
        assert!(from_unique_rows(vec![row(u64::MAX), row(0), row(u64::MAX)]).is_none());
        let Some(L1Map::Small(q)) = from_unique_rows(vec![row(u64::MAX), row(0)]) else {
            panic!();
        };
        assert_eq!(q[0].0, 0);
        assert_eq!(q[1].0, u64::MAX);
    }
}
