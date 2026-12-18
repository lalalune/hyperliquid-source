//! RE-006. TWAP cancellations for one user on node #115.
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jem;
    #[global_allocator]
    static ALLOC: Jem = Jem;
    // Same alignment policy as RE-006-node115-orderbook-fde-rebuild.
    fn flags(l: Layout) -> i32 {
        if l.align() <= 16 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        }
    }
    // SAFETY: static archive only. Requires the matching prefixed jemalloc
    // ABI at final link. Tests use the platform allocator instead.
    unsafe impl GlobalAlloc for Jem {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if flags(layout) == 0 {
                unsafe { _rjem_malloc(layout.size()) }
            } else {
                unsafe { _rjem_mallocx(layout.size(), flags(layout)) }
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            unsafe {
                _rjem_sdallocx(p, layout.size(), flags(layout));
            }
        }
    }
}
#[allow(dead_code)]
mod mymap;
#[cfg(test)]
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
    rows::L1Map<User, rows::L1Map<u64, [u64; 13]>>,
    rows::L1Map<User, rows::L1Map<u64, [u64; 11]>>,
);
pub enum Reason {
    Text(String),
    First,
    Sweep,
    Third,
}

pub enum Removed {
    Secondary([u64; 11]),
    Live([u64; 13]),
}
pub struct Report(pub User, pub u64, pub Reason, pub Removed);
pub struct Context(pub [u64; 22]);
pub type Journal = Vec<Report>;
#[cfg(not(test))]
unsafe extern "Rust" {
    fn emit(c: &Context, j: &mut Journal, row: Report);
}
#[cfg(test)]
unsafe fn emit(c: &Context, j: &mut Journal, row: Report) {
    assert_ne!(c.0[0], u64::MAX, "test emission failure");
    j.push(row);
}
#[inline(never)]
fn finish(t: &mut Tracker, u: User, k: u64, r: Reason, c: &Context, j: &mut Journal) {
    let Some(removed) = take(t, u, k) else { return };
    // SAFETY: the final runtime must supply this Rust ABI status/event boundary.
    unsafe { emit(c, j, Report(u, k, r, removed)) }
}
#[unsafe(no_mangle)]
pub fn pending(t: &mut Tracker, u: User, market: Option<u64>, c: &Context, j: &mut Journal) {
    let accept = |x: u64| market.is_none_or(|m| x == m);
    let mut keys = Vec::new();
    if let Some(live) = t.1.0.get(&u) {
        keys.extend(live.iter().filter(|(_, v)| accept(v[0])).map(|(k, _)| *k));
    }
    if let Some(alt) = t.2.0.get(&u) {
        keys.extend(alt.iter().filter(|(_, v)| accept(v[2])).map(|(k, _)| *k));
    }
    for k in keys {
        finish(t, u, k, Reason::Sweep, c, j)
    }
}
mod rows {
    use crate::mymap::L1Map as Rows;
    use std::collections::{btree_map, vec_deque};
    pub struct L1Map<K, V>(pub Rows<K, V>);
    enum Inner<'a, K, V> {
        Small(vec_deque::Iter<'a, (K, V)>),
        Large(btree_map::Iter<'a, K, V>),
    }
    pub struct Iter<'a, K, V>(Inner<'a, K, V>);

    impl<K, V> L1Map<K, V> {
        pub fn iter(&self) -> Iter<'_, K, V> {
            let inner = match &self.0 {
                Rows::Small(d) => Inner::Small(d.iter()),
                Rows::Large(m) => Inner::Large(m.iter()),
            };
            Iter(inner)
        }
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match &mut self.0 {
                Inner::Small(i) => i.next().map(|(k, v)| (k, v)),
                Inner::Large(i) => i.next(),
            }
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            match &self.0 {
                Inner::Small(i) => i.size_hint(),
                Inner::Large(i) => i.size_hint(),
            }
        }
    }

    impl<'a, K, V> std::iter::FusedIterator for Iter<'a, K, V> {}
}
#[inline(never)]
fn take(t: &mut Tracker, u: User, k: u64) -> Option<Removed> {
    let mut alt = None;
    if let mymap::Entry::Occupied(mut account) = t.2.0.entry(u) {
        alt = account.get_mut().0.remove(&k);
        if account.get().0.is_empty() {
            account.remove_entry();
        }
    }
    let removed = if let Some(order) = alt {
        Removed::Secondary(order)
    } else {
        let Some(orders) = t.1.0.get_mut(&u) else {
            return None;
        };
        let Some(order) = orders.0.remove(&k) else {
            return None;
        };
        if orders.0.is_empty() {
            t.1.0.remove(&u);
        }
        Removed::Live(order)
    };
    Some(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rows::L1Map as Index;
    use std::collections::{BTreeMap, VecDeque};

    const A: User = [0; 20];
    const B: User = [255; 20];
    const C: Context = Context([0; 22]);

    fn index<K: Ord, V, const N: usize>(tree: bool, pairs: [(K, V); N]) -> Index<K, V> {
        Index(if tree {
            L1Map::Large(BTreeMap::from(pairs))
        } else {
            L1Map::Small(VecDeque::from(pairs))
        })
    }

    fn both(tree: bool) -> Tracker {
        let stale = Reverse(Entry(Stamp(NonZeroI32::MIN, Time(0, 0)), B, 42));
        Tracker(
            BinaryHeap::from([stale, stale]),
            index(
                tree,
                [(A, index(!tree, [(0, [3; 13]), (u64::MAX, [4; 13])]))],
            ),
            index(
                !tree,
                [
                    (A, index(tree, [(u64::MAX, [1; 11])])),
                    (B, index(tree, [(0, [2; 11])])),
                ],
            ),
        )
    }

    #[test]
    fn layout() {
        assert_eq!(std::mem::offset_of!(Tracker, 1), 0x18);
        assert_eq!(std::mem::offset_of!(Tracker, 2), 0x38);
        assert_eq!(size_of::<(User, Index<u64, [u64; 13]>)>(), 56);
        assert_eq!(size_of::<(User, u64)>(), 32);
        assert_eq!(size_of::<Reason>(), 24);
        assert_eq!(size_of::<Entry>(), 40);
        assert_eq!(size_of::<(u64, [u64; 11])>(), 96);
        assert_eq!(size_of::<(u64, [u64; 13])>(), 112);
    }

    #[test]
    fn selected_market() {
        for tree in [true, false] {
            let mut t = both(tree);
            let mut j = vec![];
            pending(&mut t, A, Some(1), &C, &mut j);
            assert_eq!(j.len(), 1);
            assert_eq!(j[0].1, u64::MAX);
            assert!(matches!(j[0].3, Removed::Secondary(_)));
            assert_eq!(t.1.0.get(&A).unwrap().0.len(), 2);
            pending(&mut t, A, Some(3), &C, &mut j);
            assert_eq!(j.len(), 2);
            assert_eq!(j[1].1, 0);
            assert!(matches!(j[1].3, Removed::Live(_)));
            assert!(t.2.0.get(&B).is_some());
            assert_eq!(t.0.len(), 2);
        }
    }
    #[test]
    fn unfiltered_keeps_duplicate_keys() {
        let mut t = both(true);
        let mut j = vec![];
        pending(&mut t, A, None, &C, &mut j);
        assert_eq!(
            j.iter().map(|r| r.1).collect::<Vec<_>>(),
            [0, u64::MAX, u64::MAX]
        );
        assert!(j.iter().all(|r| r.0 == A && matches!(r.2, Reason::Sweep)));
        assert!(matches!(j[1].3, Removed::Secondary(_)));
        assert!(matches!(j[2].3, Removed::Live(_)));
        assert!(t.1.0.is_empty() && t.2.0.get(&A).is_none());
        assert!(t.2.0.get(&B).is_some());
    }
    #[test]
    fn absent_or_filtered_out() {
        let mut t = both(false);
        let mut j = vec![];
        pending(&mut t, [7; 20], None, &C, &mut j);
        pending(&mut t, A, Some(u64::MAX), &C, &mut j);
        pending(&mut t, B, Some(0), &C, &mut j);
        assert!(j.is_empty());
        pending(&mut t, B, None, &C, &mut j);
        assert_eq!(j.len(), 1);
        assert_eq!(j[0].0, B);
        assert_eq!(t.0.len(), 2);
    }
    #[test]
    fn secondary_precedence_after_selection() {
        let mut t = both(true);
        let mut j = vec![];
        // Deliberately inconsistent indexes: the same ID has different markets.
        pending(&mut t, A, Some(4), &C, &mut j);
        assert_eq!(j.len(), 1);
        assert!(matches!(j[0].3, Removed::Secondary(_)));
        assert!(t.1.0.get(&A).unwrap().0.get(&u64::MAX).is_some());
        pending(&mut t, A, Some(4), &C, &mut j);
        assert!(matches!(j[1].3, Removed::Live(_)));
    }
}
