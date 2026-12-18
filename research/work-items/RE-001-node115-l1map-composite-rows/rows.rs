//! MIT. The bulk constructor is from RE-001-node115-alt-l1map-bulk.
//! Wide uses the four-limb order of RE-002-node115-hashbrown-map-order-raw.
//! Key and value types model layouts only.
#![allow(dead_code)]
#[path = "../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
use l1_map::{L1Map, SMALL_CAPACITY_THRESHOLD};
use std::{arch::x86_64::_subborrow_u64, cmp::Ordering, collections::VecDeque};
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct Wide(pub [u64; 4]);
impl PartialOrd for Wide {
    fn partial_cmp(&self, rhs: &Self) -> Option<Ordering> {
        Some(self.cmp(rhs))
    }
}
impl Ord for Wide {
    #[inline(always)]
    fn cmp(&self, rhs: &Self) -> Ordering {
        let (mut sum, mut diff, mut borrow) = (0, 0, 0);
        for j in 0..4 {
            borrow = _subborrow_u64(borrow, self.0[j], rhs.0[j], &mut diff);
            sum |= diff;
        }
        if sum == 0 {
            Ordering::Equal
        } else if borrow != 0 {
            Ordering::Less
        } else {
            Ordering::Greater
        }
    }
}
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

#[cfg(raw_bytes)]
type Flag = u8;
#[cfg(not(raw_bytes))]
type Flag = bool;
#[cfg(raw_bytes)]
type Detail = u8;
#[cfg(not(raw_bytes))]
type Detail = Level;

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Choice {
    A(Flag),
    B(u64, Detail),
}
#[derive(Copy, Clone, Eq, PartialOrd, Ord)]
pub struct Ranked(std::cmp::Reverse<u32>, u64);
impl PartialEq for Ranked {
    fn eq(&self, r: &Self) -> bool {
        self.0 == r.0 && self.1 == r.1
    }
}
#[derive(Copy, Clone, Eq, PartialOrd, Ord)]
pub struct Account([u8; 20], u64);
impl PartialEq for Account {
    fn eq(&self, r: &Self) -> bool {
        self.0 == r.0 && self.1 == r.1
    }
}
#[derive(Copy, Clone, Eq)]
#[repr(C)]
pub struct Composite(u64, u64, u64, [u8; 32], Level);
impl PartialEq for Composite {
    fn eq(&self, rhs: &Self) -> bool {
        self.0 == rhs.0 && self.1 == rhs.1 && self.2 == rhs.2 && self.4 == rhs.4 && self.3 == rhs.3
    }
}
impl Ord for Composite {
    fn cmp(&self, rhs: &Self) -> Ordering {
        (self.0, self.1, self.4, self.2, &self.3).cmp(&(rhs.0, rhs.1, rhs.4, rhs.2, &rhs.3))
    }
}
impl PartialOrd for Composite {
    fn partial_cmp(&self, rhs: &Self) -> Option<Ordering> {
        Some(self.cmp(rhs))
    }
}

#[inline(never)]
pub fn keep() {
    use std::hint::black_box;
    black_box(from_unique_rows::<Composite, [u64; 5]> as *const ());
    black_box(from_unique_rows::<Wide, Wide> as *const ());
    black_box(from_unique_rows::<Choice, [u64; 4]> as *const ());
    black_box(from_unique_rows::<Choice, [u64; 5]> as *const ());
    black_box(from_unique_rows::<Ranked, u64> as *const ());
    black_box(from_unique_rows::<Account, [u64; 2]> as *const ());
}

#[cfg(test)]
mod controls {
    use super::*;
    use std::cmp::Reverse;

    #[test]
    fn ring_tree_and_duplicate_boundaries() {
        for n in [0usize, 1, 2, 20, 21, 64, 65] {
            let mut rows: Vec<_> = (0..n as u64)
                .rev()
                .map(|i| (Ranked(Reverse(7), i), i))
                .collect();
            let result = from_unique_rows(rows.clone()).unwrap();
            match result {
                L1Map::Small(ring) => {
                    assert!(n <= 64);
                    assert!(ring.iter().map(|r| r.1).eq(0..n as u64));
                }
                L1Map::Large(tree) => {
                    assert!(n > 64);
                    assert!(tree.values().copied().eq(0..n as u64));
                }
            }
            if n > 0 {
                rows.push((rows[0].0, u64::MAX));
                assert!(from_unique_rows(rows).is_none());
            }
        }
    }

    #[test]
    fn composite_order_and_equality() {
        assert_eq!(size_of::<(Composite, [u64; 5])>(), 104);
        assert_eq!(std::mem::offset_of!(Composite, 4), 56);
        let a = Composite(1, 2, u64::MAX, [0; 32], Level::X);
        let b = Composite(1, 2, 0, [0; 32], Level::Y);
        let c = Composite(1, 2, 0, [1; 32], Level::Y);
        assert!(a < b && b < c);
        assert!(from_unique_rows(vec![(c, [1; 5]), (a, [0; 5]), (b, [2; 5])]).is_some());
        assert!(from_unique_rows(vec![(a, [1; 5]), (c, [0; 5]), (a, [2; 5])]).is_none());
    }

    #[test]
    fn key_discriminators() {
        assert_eq!(size_of::<(Ranked, u64)>(), 24);
        assert_eq!(size_of::<(Choice, [u64; 4])>(), 48);
        assert_eq!(size_of::<(Choice, [u64; 5])>(), 56);
        assert_eq!(size_of::<(Wide, Wide)>(), 64);
        assert_eq!(size_of::<(Account, [u64; 2])>(), 48);
        assert!(Ranked(Reverse(u32::MAX), u64::MAX) < Ranked(Reverse(0), 0));
        assert!(Wide([u64::MAX, u64::MAX, u64::MAX, 0]) < Wide([0, 0, 0, 1]));
        assert!(Wide([0, 0, 0, 1]) == Wide([0, 0, 0, 1]));
        assert!(Account([0; 20], u64::MAX) < Account([1; 20], 0));
        assert!(Account([0; 20], 1) != Account([0; 20], 2));
        let a = Choice::A(true);
        let b = Choice::B(0, Level::Y);
        for other in [a, Choice::B(1, Level::Y), Choice::B(0, Level::Z)] {
            assert!(from_unique_rows(vec![(b, [0; 4]), (other, [1; 4])]).is_some());
        }
        assert!(from_unique_rows(vec![(a, [0; 5]), (b, [0; 5]), (a, [1; 5])]).is_none());
    }
}
