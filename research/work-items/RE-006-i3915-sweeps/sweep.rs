//! RE-006 #3915. Cancel users from a snapshot while mutating the live map.
//! Adapted from RE-006-i3915-user-snapshot-sweeps under the repository MIT license.
//! Both unlink interfaces are seen one call downstream of the sweep.
#![allow(dead_code)]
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
// replay.py stages the pinned src/node115-base/src/l1_map.rs beside this file.
mod l1_map;
use l1_map::L1Map;
type User = [u8; 20];
use std::collections::{BTreeMap, BTreeSet, VecDeque};
// Layout and ownership projection only. The 224-byte secondary rows are
// cloned and dropped by this model, not interpreted as transactions.
type V200 = (
    Option<u64>,
    ([u64; 4], Vec<u64>),
    ([u64; 2], Option<Vec<[u8; 32]>>),
    [u64; 11],
);
type Inner = L1Map<u64, Result<(V200, [u64; 2]), V200>>;
#[derive(Clone)]
pub struct Value(BTreeSet<u64>, VecDeque<u64>, Inner);
#[repr(C)]
pub struct Book {
    prefix: [u64; 16],
    slots: [u64; 13],
    users: Users,
    tail: [u64; 3],
}
type Users = filter::L1Map<User, Value>;
type Journal = Vec<u64>;
// Model only the called interfaces. The selector and unlink are separate work.
#[cfg(not(test))]
unsafe extern "Rust" {
    fn ids(state: &Value, slots: &[u64; 13], all: bool) -> BTreeMap<u64, ()>;
    #[cfg(not(copied))]
    fn unlink(book: &mut Book, oid: u64, user: &User, ex: &u64, j: &mut Journal, r: u8);
    #[cfg(copied)]
    fn unlink(book: &mut Book, oid: u64, user: User, ex: &u64, j: &mut Journal, r: u8);
}
#[inline(never)]
pub fn cancel(book: &mut Book, u: User, all: bool, ex: &u64, j: &mut Journal, reason: u8) {
    if let Some(v) = book.users.0.get(&u) {
        // SAFETY: the static library requires Rust implementations of both interfaces.
        let selected = unsafe { ids(v, &book.slots, all) };
        for (oid, ()) in selected {
            #[cfg(not(copied))]
            unsafe {
                unlink(book, oid, &u, ex, j, reason)
            }
            #[cfg(copied)]
            unsafe {
                unlink(book, oid, u, ex, j, reason)
            }
        }
        if all {
            book.users.0.remove(&u);
        }
    }
}
#[unsafe(no_mangle)]
pub fn sweep(book: &mut Book, ex: &u64, j: &mut Journal) {
    let snapshot = book.users.clone();
    // Keep this binding. The chained call changes the iterator lifetime
    // markers and therefore the frame allocation on rustc 1.95.0.
    let users = snapshot.iter();
    users.for_each(|(u, _)| cancel(book, *u, true, ex, j, 12));
}

mod filter {
    use crate::l1_map::L1Map as Rows;
    use std::collections::{btree_map, vec_deque};
    #[derive(Clone)]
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
#[cfg(test)]
unsafe fn ids(v: &Value, slots: &[u64; 13], all: bool) -> BTreeMap<u64, ()> {
    assert!(all);
    assert_eq!(slots[0], 77);
    v.0.iter().map(|&id| (id, ())).collect()
}
#[cfg(test)]
unsafe fn unlink(
    b: &mut Book,
    id: u64,
    #[cfg(not(copied))] u: &User,
    #[cfg(copied)] u: User,
    ex: &u64,
    j: &mut Journal,
    r: u8,
) {
    #[cfg(copied)]
    let u = &u;
    assert_eq!((*ex, r), (99, 12));
    assert_eq!(u[19] as u64, id / 10);
    assert!(b.users.0.get(u).is_some());
    j.push(id);
    // A newly introduced key should not be in this pass's snapshot.
    if b.prefix[0] == 1 && j.len() == 1 {
        b.users.0.insert([99; 20], tests::value(99));
    }
    if b.prefix[0] == 3 && j.len() == 1 {
        assert!(b.users.0.remove(&[2; 20]).is_some());
    }
    if b.prefix[0] == 2 && j.len() == 3 {
        panic!("unlink failed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    pub fn value(n: u64) -> Value {
        let v = (
            Some(n),
            ([0; 4], vec![n]),
            ([0; 2], Some(vec![[1; 32]])),
            [0; 11],
        );
        Value(
            BTreeSet::from([n * 10 + 2, n * 10 + 1]),
            VecDeque::from([n]),
            L1Map::Small(VecDeque::from([(n, Err(v))])),
        )
    }
    fn fixture(n: u8, tree: bool) -> Book {
        let mut d = VecDeque::with_capacity(n as usize);
        for _ in 0..d.capacity().saturating_sub(1) {
            d.push_back(([0; 20], value(0)));
        }
        let shift = d.len();
        for _ in 0..shift {
            d.pop_front();
        }
        // Keep the head away from zero for nonempty fixtures.
        for i in 1..=n {
            d.push_back(([i; 20], value(i as u64)))
        }
        if n > 1 {
            assert!(!d.as_slices().1.is_empty())
        }
        let m = if tree {
            L1Map::Large(d.into_iter().collect())
        } else {
            L1Map::Small(d)
        };
        Book {
            prefix: [0; 16],
            slots: [77; 13],
            users: filter::L1Map(m),
            tail: [0; 3],
        }
    }
    #[test]
    fn layout() {
        assert_eq!(size_of::<Book>(), 0x120);
        assert_eq!(std::mem::offset_of!(Book, slots), 0x80);
        assert_eq!(std::mem::offset_of!(Book, users), 0xe8);
        assert_eq!(size_of::<Users>(), 0x20);
        assert_eq!(size_of::<Value>(), 0x58);
        assert_eq!(size_of::<(User, Value)>(), 0x70);
        assert_eq!(size_of::<(u64, Result<(V200, [u64; 2]), V200>)>(), 0xe0);
        assert_eq!(size_of::<filter::Iter<User, Value>>(), 72);
        let r = ([0u8; 20], value(1));
        let base = &r as *const _ as usize;
        assert_eq!(&r.1.0 as *const _ as usize - base, 88);
        assert_eq!(&r.1.1 as *const _ as usize - base, 24);
        assert_eq!(&r.1.2 as *const _ as usize - base, 56);
    }
    #[test]
    fn ordered_sweep() {
        for tree in [false, true] {
            for n in [0, 1, 2, 31, 32, 63, 64, 65] {
                let mut b = fixture(n, tree);
                let mut j = Vec::new();
                sweep(&mut b, &99, &mut j);
                assert!(b.users.0.is_empty());
                let expected: Vec<_> = (1..=u64::from(n))
                    .flat_map(|i| [10 * i + 1, 10 * i + 2])
                    .collect();
                assert_eq!(j, expected);
                sweep(&mut b, &99, &mut j);
                assert_eq!(j, expected);
            }
        }
    }
    #[test]
    fn distinct_suffix_and_removed_before_visit() {
        for tree in [false, true] {
            let mut b = fixture(0, tree);
            for n in [3u8, 2, 1] {
                let mut user = [0; 20];
                user[19] = n;
                let state = value(n.into());
                match &mut b.users.0 {
                    L1Map::Large(m) => assert!(m.insert(user, state).is_none()),
                    L1Map::Small(d) => d.push_front((user, state)),
                }
            }
            let mut journal = Vec::new();
            sweep(&mut b, &99, &mut journal);
            assert_eq!(journal, [11, 12, 21, 22, 31, 32]);
            assert!(b.users.0.is_empty());

            let mut b = fixture(3, tree);
            b.prefix[0] = 3;
            journal.clear();
            sweep(&mut b, &99, &mut journal);
            assert_eq!(journal, [11, 12, 31, 32]);
            assert!(b.users.0.is_empty());
        }
    }
    #[test]
    fn mutation_and_unwind() {
        for tree in [false, true] {
            let mut b = fixture(3, tree);
            b.prefix[0] = 1;
            let mut j = Vec::new();
            sweep(&mut b, &99, &mut j);
            assert_eq!(j, [11, 12, 21, 22, 31, 32]);
            assert_eq!(b.users.0.len(), 1);
            assert!(b.users.0.get(&[99; 20]).is_some());
            let mut b = fixture(3, tree);
            b.prefix[0] = 2;
            j.clear();
            assert!(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sweep(
                    &mut b, &99, &mut j
                )))
                .is_err()
            );
            assert_eq!(j, [11, 12, 21]);
            assert!(b.users.0.get(&[1; 20]).is_none());
            assert!(b.users.0.get(&[2; 20]).is_some());
            assert!(b.users.0.get(&[3; 20]).is_some());
        }
    }
}
