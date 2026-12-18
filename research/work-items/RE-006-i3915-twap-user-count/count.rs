//! RE-006. TWAP count across both maps on node #115.
#[allow(dead_code)]
mod mymap;
use mymap::L1Map;
// SPDX-License-Identifier: MIT
// Independent native-layout candidate. Collection internals are Rust std.
use std::{cmp::Reverse, collections::BinaryHeap, num::NonZeroI32};
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(pub u32, pub u32);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stamp(pub NonZeroI32, pub Time);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry(pub Stamp, pub [u8; 20], pub u64);
type User = [u8; 20];
#[repr(C)]
pub struct Tracker(
    BinaryHeap<Reverse<Entry>>,
    L1Map<User, L1Map<u64, [u64; 13]>>,
    L1Map<User, L1Map<u64, [u64; 11]>>,
);

#[unsafe(no_mangle)]
pub fn pending(t: &Tracker, u: User) -> usize {
    let a = t.1.get(&u).map(|m| m.len()).unwrap_or_default();
    let b = t.2.get(&u).map(|m| m.len()).unwrap_or_default();
    sum(a, b)
}
#[inline(always)]
fn sum(a: usize, b: usize) -> usize {
    let (x, o) = a.overflowing_add(b);
    if o { a.saturating_add(b) } else { x }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    const A: User = [1; 20];
    const B: User = [2; 20];
    fn map<K: Ord, V, const N: usize>(tree: bool, rows: [(K, V); N]) -> L1Map<K, V> {
        if tree {
            L1Map::Large(BTreeMap::from(rows))
        } else {
            L1Map::Small(VecDeque::from(rows))
        }
    }
    fn fixture(tree: bool) -> Tracker {
        Tracker(
            BinaryHeap::new(),
            map(tree, [(A, map(!tree, [(0, [1; 13]), (u64::MAX, [2; 13])]))]),
            map(
                !tree,
                [
                    (A, map(tree, [(0, [3; 11])])),
                    (B, map(tree, [(0, [4; 11])])),
                ],
            ),
        )
    }
    #[test]
    fn abi() {
        assert_eq!(size_of::<Tracker>(), 88);
        assert_eq!(std::mem::offset_of!(Tracker, 1), 24);
        assert_eq!(std::mem::offset_of!(Tracker, 2), 56);
        assert_eq!(size_of::<(User, L1Map<u64, [u64; 13]>)>(), 56);
    }
    #[test]
    fn overlap_counts_twice() {
        for tree in [true, false] {
            let t = fixture(tree);
            assert_eq!(pending(&t, A), 3);
            assert_eq!(pending(&t, B), 1);
            assert_eq!(pending(&t, [255; 20]), 0);
        }
    }
    #[test]
    fn empty_rows() {
        let mut t = fixture(true);
        t.2 = map(true, [(A, map(false, []))]);
        assert_eq!(pending(&t, A), 2);
        t.1 = map(false, []);
        assert_eq!(pending(&t, A), 0);
    }
    #[test]
    fn heap_not_counted() {
        let mut t = fixture(false);
        t.0.push(Reverse(Entry(Stamp(NonZeroI32::MIN, Time(0, 0)), A, 9)));
        assert_eq!(pending(&t, A), 3);
    }
    #[test]
    fn saturation() {
        assert_eq!(sum(0, 0), 0);
        assert_eq!(sum(usize::MAX - 1, 1), usize::MAX);
        assert_eq!(sum(usize::MAX, 1), usize::MAX);
        assert_eq!(sum(usize::MAX, usize::MAX), usize::MAX);
    }
}
