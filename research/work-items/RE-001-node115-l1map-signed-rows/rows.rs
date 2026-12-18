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

// Only the drop layout and the signed key are constrained here.
type Inner = L1Map<u64, [u64; 2]>;
#[cfg(not(wrong_stride))]
type Element = [u8; 32];
#[cfg(wrong_stride)]
type Element = [u8; 20];
type Value = (Inner, VecDeque<Element>, Option<[u64; 5]>, [u64; 2]);
type Row = (i64, Value);

#[inline(never)]
pub fn keep() {
    use std::{hint::black_box, ptr::drop_in_place};
    black_box(from_unique_rows::<i64, Value> as *const ());
    black_box(drop_in_place::<Row> as *const ());
    #[cfg(not(no_iter))]
    black_box(drop_in_place::<std::collections::btree_map::IntoIter<u64, [u64; 2]>> as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;

    fn row(i: i64) -> Row {
        let pair = (i as u64, [i as u64; 2]);
        let inner = if i % 2 == 0 {
            Inner::Small(VecDeque::from([pair]))
        } else {
            Inner::Large([pair].into())
        };
        (
            i,
            (
                inner,
                VecDeque::from([[i as u8; size_of::<Element>()]]),
                None,
                [0; 2],
            ),
        )
    }

    #[test]
    fn signed_layout() {
        assert_eq!(size_of::<Row>(), 136);
        assert_eq!(offset_of!(Row, 0), 0);
        assert_eq!(offset_of!(Row, 1.0), 88);
        assert_eq!(offset_of!(Row, 1.1), 56);
        assert_eq!(size_of::<(u64, [u64; 2])>(), 24);
    }

    #[test]
    fn signed_extremes_sort_and_storage_boundaries() {
        for n in [0, 1, 2, 20, 21, 64, 65] {
            let keys: Vec<_> = [i64::MIN, i64::MAX]
                .into_iter()
                .chain(-32..32)
                .take(n)
                .collect();
            let mut expected = keys.clone();
            expected.sort_unstable();
            let mut rows = Vec::with_capacity(n + 5);
            rows.extend(keys.into_iter().rev().map(row));
            let actual: Vec<_> = match from_unique_rows(rows).unwrap() {
                L1Map::Small(d) => {
                    assert!(n <= 64);
                    d.into_iter().map(|(k, _)| k).collect()
                }
                L1Map::Large(t) => {
                    assert!(n > 64);
                    t.into_keys().collect()
                }
            };
            assert_eq!(actual, expected);
        }
        for n in [0, 19, 63, 64] {
            let rows = std::iter::once(-1)
                .chain(0..n)
                .chain([-1])
                .map(row)
                .collect();
            assert!(from_unique_rows(rows).is_none());
        }
    }
}
