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


// Fields are layout witnesses, including the inner V200 from rsc5_dequemap_d.
use std::collections::BTreeSet;
type V200 = (Option<u64>, ([u64; 4], Vec<u64>), ([u64; 2], Option<Vec<[u8; 32]>>), [u64; 11]);
type Inner = L1Map<u64, Result<(V200, [u64; 2]), V200>>;
#[cfg(not(nested_pair))]
pub struct Value(BTreeSet<u64>, VecDeque<u64>, Inner);
#[cfg(nested_pair)]
pub struct Value(BTreeSet<u64>, (VecDeque<u64>, Inner));
type Key = [u8; 20];
type Row = (Key, Value);

#[inline(never)]
pub fn keep() {
    use std::hint::black_box;
    black_box(from_unique_rows::<Key, Value> as *const ());
    black_box(std::ptr::drop_in_place::<Row> as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(last: u8) -> Row {
        let mut key = [0; 20];
        key[19] = last;
        let v = (Some(1), ([0; 4], vec![1]), ([0; 2], Some(vec![[1; 32]])), [0; 11]);
        let inner = if last % 2 == 0 {
            L1Map::Small(VecDeque::from([(7, Ok((v, [3; 2])))]))
        } else {
            L1Map::Large(std::collections::BTreeMap::from([(8, Err(v))]))
        };
        (key, Value(BTreeSet::from([1]), VecDeque::from([2]), inner))
    }

    #[test]
    fn offsets_and_strides() {
        let r = row(1);
        assert_eq!(size_of::<Row>(), 112);
        assert_eq!(size_of::<(u64, Result<(V200, [u64; 2]), V200>)>(), 224);
        let base = &r as *const _ as usize;
        assert_eq!(&r.0 as *const _ as usize - base, 0);
        assert_eq!(&r.1.0 as *const _ as usize - base, 88);
        assert_eq!(&r.1.1 as *const _ as usize - base, 24);
        assert_eq!(&r.1.2 as *const _ as usize - base, 56);
    }

    #[test]
    fn duplicate_and_order_boundaries() {
        for n in [0, 1, 2, 20, 21, 64, 65] {
            let input = (0..n).rev().map(row).collect();
            match from_unique_rows(input).unwrap() {
                L1Map::Small(q) => {
                    assert!(n <= 64);
                    assert!(q.iter().map(|r| r.0[19]).eq(0..n));
                }
                L1Map::Large(m) => {
                    assert!(n > 64);
                    assert!(m.keys().map(|k| k[19]).eq(0..n));
                }
            }
            if n > 0 {
                let dup = (0..n).chain([0]).map(row).collect();
                assert!(from_unique_rows(dup).is_none());
            }
        }
        for i in 0..20 {
            let mut high = row(0);
            high.0[i] = 255;
            let Some(L1Map::Small(q)) = from_unique_rows(vec![high, row(0)]) else {
                panic!();
            };
            assert_eq!(q[0].0, [0; 20]);
            assert_eq!(q[1].0[i], 255);
        }
    }
}
