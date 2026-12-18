//! RE-006. TWAP market sweep for node #115.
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
    filter::L1Map<User, filter::L1Map<u64, [u64; 11]>>,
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
unsafe fn emit(_: &Context, j: &mut Journal, row: Report) {
    j.push(row);
}
#[inline(never)]
fn finish(t: &mut Tracker, u: User, k: u64, r: Reason, c: &Context, j: &mut Journal) {
    let Some(removed) = take(t, u, k) else { return };
    // SAFETY: the final runtime must supply this Rust ABI status/event boundary.
    unsafe { emit(c, j, Report(u, k, r, removed)) }
}
#[unsafe(no_mangle)]
pub fn pending(t: &mut Tracker, market: u64, c: &Context, j: &mut Journal) {
    let keys: Vec<_> =
        t.2.iter()
            .flat_map(|(u, m)| {
                let user = *u;
                let asset = &market;
                m.iter()
                    .filter(move |(_, v)| v[2] == *asset)
                    .map(move |(k, _)| (user, *k))
            })
            .collect();
    for (u, k) in keys {
        finish(t, u, k, Reason::Sweep, c, j);
    }
    let mut keep = Vec::new();
    while let Some(Reverse(entry @ Entry(_, u, k))) = t.0.pop() {
        if check::lookup(t, &u, &k) == Some(market) {
            finish(t, entry.1, entry.2, Reason::Sweep, c, j);
        } else {
            keep.push(Reverse(entry));
        }
    }
    for row in keep {
        t.0.push(row)
    }
}

mod filter {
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
mod check {
    use super::*;
    #[inline]
    pub fn lookup(t: &Tracker, u: &User, k: &u64) -> Option<u64> {
        (t.1.get(&u).and_then(|m| m.get(&k))).map(|o| o[0])
    }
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
        let Some(orders) = t.1.get_mut(&u) else {
            return None;
        };
        let Some(order) = orders.remove(&k) else {
            return None;
        };
        if orders.is_empty() {
            t.1.remove(&u);
        }
        Removed::Live(order)
    };
    Some(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use filter::L1Map as Wrapped;
    use std::collections::{BTreeMap, VecDeque};
    const U: User = [5; 20];
    const C: Context = Context([0; 22]);
    fn map<K: Ord, V, const N: usize>(tree: bool, rows: [(K, V); N]) -> L1Map<K, V> {
        if tree {
            L1Map::Large(BTreeMap::from(rows))
        } else {
            L1Map::Small(VecDeque::from(rows))
        }
    }
    fn scheduled(k: u64, day: i32) -> Reverse<Entry> {
        Reverse(Entry(
            Stamp(NonZeroI32::new(day).unwrap(), Time(1, 2)),
            U,
            k,
        ))
    }
    fn tracker(tree: bool) -> Tracker {
        let mut alt = [0; 11];
        alt[2] = u64::MAX;
        let mut live = [0; 13];
        live[0] = u64::MAX;
        Tracker(
            BinaryHeap::new(),
            map(tree, [(U, map(tree, [(0, live), (2, [0; 13])]))]),
            Wrapped(map(
                tree,
                [(U, Wrapped(map(tree, [(0, alt), (1, [0; 11])])))],
            )),
        )
    }
    #[test]
    fn abi() {
        assert_eq!(size_of::<Entry>(), 40);
        assert_eq!(size_of::<Option<Reverse<Entry>>>(), 40);
        assert_eq!(std::mem::offset_of!(Entry, 0), 8);
        assert_eq!(std::mem::offset_of!(Entry, 1), 20);
        assert_eq!(std::mem::offset_of!(Entry, 2), 0);
        assert_eq!(std::mem::offset_of!(Tracker, 1), 24);
        assert_eq!(std::mem::offset_of!(Tracker, 2), 56);
        assert_eq!(size_of::<(User, u64)>(), 32);
        assert_eq!(size_of::<Reason>(), 24);
    }
    #[test]
    fn both_indexes() {
        for tree in [false, true] {
            let mut t = tracker(tree);
            t.0.push(scheduled(0, 1));
            let mut j = vec![];
            pending(&mut t, u64::MAX, &C, &mut j);
            assert!(matches!(
                j.as_slice(),
                [
                    Report(U, 0, Reason::Sweep, Removed::Secondary(_)),
                    Report(U, 0, Reason::Sweep, Removed::Live(_))
                ]
            ));
            assert!(t.0.is_empty());
            assert_eq!(t.1.get(&U).unwrap().len(), 1);
            assert_eq!(t.2.0.get(&U).unwrap().0.len(), 1);
        }
    }
    #[test]
    fn stale_and_duplicate() {
        let mut t = tracker(false);
        for v in [
            scheduled(0, 2),
            scheduled(0, -1),
            scheduled(2, 1),
            scheduled(u64::MAX, 3),
        ] {
            t.0.push(v);
        }
        let mut j = vec![];
        pending(&mut t, u64::MAX, &C, &mut j);
        assert_eq!(j.len(), 2);
        assert_eq!(t.0.pop(), Some(scheduled(2, 1)));
        assert_eq!(t.0.pop(), Some(scheduled(0, 2)));
        assert_eq!(t.0.pop(), Some(scheduled(u64::MAX, 3)));
        assert!(t.0.is_empty());
    }
    #[test]
    fn no_heap_no_live_finish() {
        let mut t = tracker(true);
        let mut j = vec![];
        pending(&mut t, 0, &C, &mut j);
        assert!(matches!(
            j.as_slice(),
            [Report(U, 1, Reason::Sweep, Removed::Secondary(_))]
        ));
        assert_eq!(t.1.get(&U).unwrap().len(), 2);
        pending(&mut t, 0, &C, &mut j);
        assert_eq!(j.len(), 1);
    }
    #[test]
    fn snapshot_across_pruning() {
        for tree in [true, false] {
            let mut t = tracker(tree);
            t.1 = L1Map::default();
            t.2 = Wrapped(map(
                tree,
                [
                    ([1; 20], Wrapped(map(tree, [(4, [0; 11]), (5, [0; 11])]))),
                    (U, Wrapped(map(tree, [(6, [0; 11])]))),
                ],
            ));
            t.0.push(scheduled(5, -2));
            let mut j = vec![];
            pending(&mut t, 0, &C, &mut j);
            assert_eq!(j.iter().map(|r| r.1).collect::<Vec<_>>(), [4, 5, 6]);
            assert!(t.2.0.is_empty());
            assert_eq!(t.0.pop(), Some(scheduled(5, -2)));
        }
    }
}
