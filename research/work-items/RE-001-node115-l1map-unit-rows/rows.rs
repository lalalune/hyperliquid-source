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


#[cfg(not(distinct))]
type Key = ();
#[cfg(distinct)]
type Key = u8;
type Address = [u8; 20];
struct Pair(L1Map<Address, ()>, L1Map<Address, ()>);
struct Value(L1Map<(), Pair>, u64);

#[inline(never)]
pub fn keep() {
    std::hint::black_box(from_unique_rows::<Key, Value> as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(i: u64) -> (Key, Value) {
        let a = L1Map::Small([([i as u8; 20], ())].into());
        let b = L1Map::Large([([0; 20], ())].into());
        let pair = ((), Pair(a, b));
        let map = if i % 2 == 0 {
            L1Map::Small([pair].into())
        } else {
            L1Map::Large([pair].into())
        };
        ((), Value(map, i))
    }

    #[test]
    fn map_offsets() {
        let r = row(0);
        assert_eq!(size_of_val(&r), 40);
        assert_eq!(size_of::<((), Pair)>(), 64);
        assert_eq!(size_of::<(Address, ())>(), 20);
        assert_eq!(&r.1.0 as *const _ as usize, &r as *const _ as usize);
        assert_eq!(std::mem::offset_of!(Pair, 1), 32);
    }

    #[test]
    fn ring_only() {
        let empty = Vec::with_capacity(8);
        assert!(matches!(from_unique_rows(empty),
                         Some(L1Map::<Key, Value>::Small(q)) if q.is_empty()));
        for i in [0, 1, u64::MAX] {
            let mut v = Vec::with_capacity(8);
            v.push(row(i));
            let Some(L1Map::Small(q)) = from_unique_rows(v) else { panic!() };
            assert_eq!(q.capacity(), 1);
            assert_eq!(q[0].1.1, i);
        }
    }

    #[test]
    fn repeated_unit_keys() {
        for n in [2, 3, 20, 21, 64, 65, 257] {
            assert!(from_unique_rows((0..n).map(row).collect()).is_none());
        }
        let distinct = vec![(0u8, row(0).1), (1u8, row(1).1)];
        assert!(matches!(from_unique_rows(distinct), Some(L1Map::Small(q)) if q.len() == 2));
    }
}
