//! MIT. The bulk constructor is from RE-001-node115-alt-l1map-bulk.
//! Key and value types model layouts only.
#![allow(dead_code)]
#[path = "../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
use l1_map::{L1Map, SMALL_CAPACITY_THRESHOLD};
use std::{cmp::Ordering, collections::VecDeque};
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

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    X,
    Y,
    Z,
}

#[derive(Copy, Clone, Eq)]
#[repr(C)]
pub struct Key64(u64, u64, u64, [u8; 32], Level);
impl PartialEq for Key64 {
    fn eq(&self, rhs: &Self) -> bool {
        self.0 == rhs.0 && self.1 == rhs.1 && self.2 == rhs.2 && self.4 == rhs.4 && self.3 == rhs.3
    }
}
impl Ord for Key64 {
    fn cmp(&self, rhs: &Self) -> Ordering {
        (self.0, self.1, self.4, self.2, &self.3).cmp(&(rhs.0, rhs.1, rhs.4, rhs.2, &rhs.3))
    }
}
impl PartialOrd for Key64 {
    fn partial_cmp(&self, rhs: &Self) -> Option<Ordering> {
        Some(self.cmp(rhs))
    }
}

// The three inner strides are 96, 32, and 20 bytes.
type Pair = (L1Map<u64, [u64; 3]>, L1Map<u32, [u32; 4]>);
type Inner = L1Map<[u64; 4], Pair>;
#[repr(C)]
pub struct Record([u64; 5], Inner);
#[inline(never)]
pub fn keep() {
    std::hint::black_box(from_unique_rows::<Key64, Record> as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    type Row = (Key64, Record);

    fn row(i: u64) -> Row {
        let a = L1Map::Small(VecDeque::from([(i, [i; 3])]));
        let b = L1Map::Large([(i as u32, [1; 4])].into());
        let inner = if i % 2 == 0 {
            L1Map::Small(VecDeque::from([([i; 4], (a, b))]))
        } else {
            L1Map::Large([([i; 4], (a, b))].into())
        };
        (Key64(i, 0, 0, [0; 32], Level::X), Record([i; 5], inner))
    }

    #[test]
    fn nested_strides() {
        assert_eq!(size_of::<Row>(), 136);
        assert_eq!(offset_of!(Row, 1.1), 104);
        assert_eq!(offset_of!(Row, 0.4), 56);
        assert_eq!(offset_of!(Row, 0.3), 24);
        assert_eq!(size_of::<([u64; 4], Pair)>(), 96);
        assert_eq!(size_of::<(u64, [u64; 3])>(), 32);
        assert_eq!(size_of::<(u32, [u32; 4])>(), 20);
    }

    #[test]
    fn threshold_and_repeated_key() {
        for n in [0, 1, 2, 20, 21, 64, 65] {
            let rows = (0..n).rev().map(row).collect();
            let map = from_unique_rows(rows).unwrap();
            assert_eq!(map.len(), n as usize);
            assert_eq!(matches!(map, L1Map::Small(_)), n <= 64);
            for i in 0..n {
                assert_eq!(map.get(&row(i).0).unwrap().0, [i; 5]);
            }
        }
        assert!(from_unique_rows(vec![row(3), row(2), row(3)]).is_none());
    }

    #[test]
    fn ordering() {
        let mut a = row(1).0;
        let mut b = a;
        b.3[31] = 1;
        assert!(a < b);
        a.2 = 1;
        assert!(a > b);
        b.4 = Level::Y;
        assert!(a < b);
        a.1 = 1;
        assert!(a > b);
        b.0 = 2;
        assert!(a < b);
    }
}
