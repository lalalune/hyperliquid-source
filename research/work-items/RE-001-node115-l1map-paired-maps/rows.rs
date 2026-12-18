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


// Storage witnesses based on rsc4_l1glue_rv2. The two inner row sizes
// affect deallocation, while the trailing words only constrain the stride.
#[cfg(not(wrong_stride))]
type Wide = [u64; 4];
#[cfg(wrong_stride)]
type Wide = [u64; 3];
type Value = (L1Map<u32, u64>, L1Map<u32, Wide>, [u64; 12]);

#[inline(never)]
pub fn keep() {
    use std::{hint::black_box, ptr::drop_in_place, collections::btree_map::IntoIter};
    black_box(from_unique_rows::<u64, Value> as *const ());
    black_box(drop_in_place::<(u64, Value)> as *const ());
    black_box(drop_in_place::<IntoIter<u32, u64>> as *const ());
    black_box(drop_in_place::<IntoIter<u32, Wide>> as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(key: u64) -> (u64, Value) {
        let left = if key & 1 == 0 {
            L1Map::Small([(1, key)].into())
        } else {
            L1Map::Large([(1, key)].into())
        };
        let right = if key & 2 == 0 {
            L1Map::Small([(2, [key; 4])].into())
        } else {
            L1Map::Large([(2, [key; 4])].into())
        };
        (key, (left, right, [key; 12]))
    }

    #[test]
    fn two_niches() {
        let r = row(2);
        let base = &r as *const _ as usize;
        assert_eq!(size_of_val(&r), 168);
        assert_eq!(size_of::<(u32, u64)>(), 16);
        assert_eq!(size_of::<(u32, Wide)>(), 40);
        assert_eq!(&r.1.0 as *const _ as usize - base, 8);
        assert_eq!(&r.1.1 as *const _ as usize - base, 40);
    }

    #[test]
    fn keys_and_cleanup() {
        for n in [0, 1, 2, 20, 21, 64, 65] {
            match from_unique_rows((0..n).rev().map(row).collect()).unwrap() {
                L1Map::Small(q) => {
                    assert!(n <= 64);
                    assert!(q.iter().map(|r| r.0).eq(0..n));
                }
                L1Map::Large(m) => {
                    assert!(n > 64);
                    assert!(m.keys().copied().eq(0..n));
                }
            }
            for k in 0..n.min(4) {
                let rows = (0..n).map(row).chain([row(k)]).collect();
                assert!(from_unique_rows(rows).is_none());
            }
        }
        let Some(L1Map::Small(q)) = from_unique_rows(vec![row(u64::MAX), row(0)]) else {
            panic!();
        };
        assert_eq!(q[0].0, 0);
        assert_eq!(q[1].0, u64::MAX);
    }
}
