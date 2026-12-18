//! RE-006. TWAP scheduled key drain on node #115.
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
    L1Map<User, L1Map<u64, [u64; 11]>>,
);

#[repr(u64)]
pub enum ResultRow {
    First([u64; 13]),
    Second([u64; 13]),
}
#[repr(C)]
pub struct Dispatch<'a>(
    &'a mut Tracker,
    &'a Stamp,
    &'a bool,
    &'a mut Context,
    &'a mut Context,
    &'a mut Context,
);
#[repr(transparent)]
pub struct Context(u64);
#[cfg(not(test))]
unsafe extern "Rust" {
    fn slice(ctx: &mut &mut Dispatch<'_>, pair: (User, u64)) -> Option<ResultRow>;
}
#[inline(never)]
// SAFETY: the eventual link must supply the projected Rust slice interface.
fn advance(ctx: &mut &mut Dispatch<'_>, pair: (User, u64)) -> Option<ResultRow> {
    unsafe { slice(ctx, pair) }
}
#[unsafe(no_mangle)]
pub fn pending(
    t: &mut Tracker,
    now: &Stamp,
    flag: bool,
    a: &mut Context,
    b: &mut Context,
    c: &mut Context,
) -> Vec<ResultRow> {
    let mut keys = Vec::new();
    while let Some(Reverse(Entry(when, u, id))) = t.0.peek().copied() {
        let Some(orders) = t.1.get(&u) else {
            t.0.pop();
            continue;
        };
        if !contains(orders, &id) {
            t.0.pop();
            continue;
        }
        if when <= *now {
            t.0.pop();
            keys.push((u, id));
        } else {
            break;
        }
    }
    let mut ctx = Dispatch(t, now, &flag, a, b, c);
    keys.into_iter()
        .filter_map(move |pair| advance(&mut &mut ctx, pair))
        .collect()
}
fn contains(m: &L1Map<u64, [u64; 13]>, k: &u64) -> bool {
    match m {
        L1Map::Small(d) => d.binary_search_by(|(id, _)| id.cmp(k)).is_ok(),
        L1Map::Large(t) => t.contains_key(k),
    }
}
#[cfg(test)]
unsafe fn slice(ctx: &mut &mut Dispatch<'_>, (u, id): (User, u64)) -> Option<ResultRow> {
    ctx.3.0 += 1;
    ctx.4.0 = ctx.0.0.len() as u64;
    ctx.5.0 = id;
    if *ctx.2 && id == 0 {
        return None;
    }
    let mut words = [0; 13];
    words[0] = id;
    words[1] = u[0] as u64;
    words[2] = ctx.1.1.0 as u64;
    Some(ResultRow::First(words))
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    const A: User = [1; 20];
    const B: User = [2; 20];
    fn at(day: i32, s: u32, n: u32) -> Stamp {
        Stamp(NonZeroI32::new(day).unwrap(), Time(s, n))
    }
    fn map<K: Ord, V, const N: usize>(tree: bool, pairs: [(K, V); N]) -> L1Map<K, V> {
        if tree {
            L1Map::Large(BTreeMap::from(pairs))
        } else {
            L1Map::Small(VecDeque::from(pairs))
        }
    }
    fn setup(tree: bool, rows: &[(Stamp, User, u64)]) -> Tracker {
        let heap = rows
            .iter()
            .map(|&(s, u, id)| Reverse(Entry(s, u, id)))
            .collect();
        Tracker(
            heap,
            map(tree, [(A, map(tree, [(0, [0; 13]), (u64::MAX, [0; 13])]))]),
            map(tree, [(B, map(tree, [(0, [0; 11])]))]),
        )
    }
    fn run(t: &mut Tracker, now: Stamp, skip: bool) -> (Vec<u64>, u64, u64, u64) {
        let (mut a, mut b, mut c) = (Context(0), Context(u64::MAX), Context(17));
        let out = pending(t, &now, skip, &mut a, &mut b, &mut c);
        let ids = out
            .into_iter()
            .map(|r| {
                let ResultRow::First(w) = r else { panic!() };
                assert_eq!((w[1], w[2]), (1, now.1.0 as u64));
                w[0]
            })
            .collect();
        (ids, a.0, b.0, c.0)
    }
    #[test]
    fn layout() {
        assert_eq!(size_of::<Dispatch>(), 48);
        assert_eq!(size_of::<Option<ResultRow>>(), 112);
        assert_eq!(size_of::<ResultRow>(), 112);
        assert_eq!(size_of::<(User, u64)>(), 32);
        assert_eq!(size_of::<Entry>(), 40);
        assert_eq!(std::mem::offset_of!(Entry, 2), 0);
        assert_eq!(std::mem::offset_of!(Entry, 0), 8);
        assert_eq!(std::mem::offset_of!(Entry, 1), 20);
        assert_eq!(std::mem::offset_of!(Tracker, 1), 24);
    }
    #[test]
    fn stale_before_clock() {
        for tree in [false, true] {
            let now = at(1, 0, 0);
            let mut t = setup(
                tree,
                &[
                    (at(2, 0, 0), B, 0),
                    (at(3, 0, 0), A, 1),
                    (at(4, 0, 0), A, 0),
                    (at(5, 0, 0), B, 0),
                ],
            );
            assert_eq!(run(&mut t, now, false), (vec![], 0, u64::MAX, 17));
            assert_eq!(t.0.len(), 2);
            assert_eq!(t.0.peek().unwrap().0.0, at(4, 0, 0));
            assert_eq!(run(&mut t, at(4, 0, 0), false), (vec![0], 1, 0, 0));
        }
    }
    #[test]
    fn inclusive_lexicographic() {
        let now = at(1, 0x80000000, 7);
        for tree in [false, true] {
            let mut t = setup(
                tree,
                &[
                    (at(-1, u32::MAX, 0), A, 0),
                    (at(1, 0x7fffffff, 9), A, 0),
                    (now, A, u64::MAX),
                    (at(1, 0x80000000, 8), A, 0),
                ],
            );
            assert_eq!(
                run(&mut t, now, false),
                (vec![0, 0, u64::MAX], 3, 1, u64::MAX)
            );
            assert_eq!(t.0.len(), 1);
        }
    }
    #[test]
    fn duplicates_and_filter() {
        let now = at(1, 0, 0);
        let mut t = setup(true, &[(now, A, 0), (now, A, u64::MAX), (now, A, u64::MAX)]);
        assert_eq!(
            run(&mut t, now, true),
            (vec![u64::MAX, u64::MAX], 3, 0, u64::MAX)
        );
        assert_eq!(run(&mut t, now, false), (vec![], 0, u64::MAX, 17));
    }
    #[test]
    fn grow_and_batch_before_callbacks() {
        let now = at(1, 1, 0);
        let mut t = setup(false, &[(now, A, 0); 33]);
        assert_eq!(run(&mut t, now, false), (vec![0; 33], 33, 0, 0));
        assert_eq!(t.1.get(&A).unwrap().len(), 2);
    }
}
