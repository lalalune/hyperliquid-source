//! RE-006. Sweep the current user IDs before any callback can mutate the book.
//! Map/iterator projections adapted from RE-006-node115-orderbook-fde-rebuild.
#[cfg(not(test))]
use std::hint::black_box;

#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    extern "C" {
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
                _rjem_malloc(layout.size())
            } else {
                _rjem_mallocx(layout.size(), flags(layout))
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            _rjem_sdallocx(p, layout.size(), flags(layout));
        }
    }
}
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
type User = [u8; 20];
type Value = [u64; 11];
pub enum Map {
    Small(VecDeque<(User, Value)>),
    Tree(BTreeMap<User, Value>),
}
enum Iter<'a> {
    Tree(btree_map::Iter<'a, User, Value>),
    Small(vec_deque::Iter<'a, (User, Value)>),
}
impl<'a> Iterator for Iter<'a> {
    type Item = &'a User;
    fn next(&mut self) -> Option<&'a User> {
        match self {
            Self::Tree(i) => i.next().map(|(k, _)| k),
            Self::Small(i) => i.next().map(|(k, _)| k),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Tree(i) => i.size_hint(),
            Self::Small(i) => i.size_hint(),
        }
    }
}
#[repr(C)]
pub struct Book {
    prefix: [u64; 29],
    users: Map,
    tail: [u64; 3],
}
impl Book {
    #[inline]
    fn keys(&self) -> Iter<'_> {
        match &self.users {
            Map::Tree(m) => Iter::Tree(m.iter()),
            Map::Small(d) => Iter::Small(d.iter()),
        }
    }
}
type Journal = Vec<u64>;
#[inline(never)]
fn cancel(book: &mut Book, mut user: User, all: bool, ex: &u64, journal: &mut Journal, reason: u8) {
    // The actual per-user cancellation and its descendants are out of scope.
    #[cfg(not(test))]
    {
        black_box((book, &mut user, all, ex, journal, reason));
        if black_box(false) {
            panic!()
        }
    }
    #[cfg(test)]
    {
        assert!(all);
        assert_eq!(reason, 14);
        assert_eq!(*ex, 42);
        journal.push(u64::from(user[0]));
        std::hint::black_box(&mut user);
        // Force mutation during iteration. Subsequent IDs must come from the snapshot.
        book.users = Map::Tree(BTreeMap::new());
    }
}
#[no_mangle]
pub fn sweep(book: &mut Book, ex: &u64, journal: &mut Journal) {
    let keys = book.keys().copied();
    let users: Vec<_> = keys.collect();
    for user in users {
        cancel(book, user, true, ex, journal, 14);
    }
}
#[no_mangle]
pub fn callback() -> fn(&mut Book, User, bool, &u64, &mut Journal, u8) {
    cancel
}
#[cfg(test)]
mod tests {
    use super::*;

    fn run(users: Map, expected: &[u64]) {
        let mut b = Book {
            prefix: [0; 29],
            users,
            tail: [0; 3],
        };
        let mut log = Vec::new();
        sweep(&mut b, &42, &mut log);
        assert_eq!(log, expected);
    }
    #[test]
    fn layout_and_empty() {
        assert_eq!(std::mem::size_of::<Book>(), 0x120);
        assert_eq!(std::mem::offset_of!(Book, users), 0xe8);
        assert_eq!(std::mem::size_of::<(User, Value)>(), 0x70);
        assert_eq!(std::mem::offset_of!((User, Value), 0), 0);
        run(Map::Small(VecDeque::new()), &[]);
        run(Map::Tree(BTreeMap::new()), &[]);
    }
    #[test]
    fn wrap_and_tree_order() {
        let entry = |id| ([id; 20], [0; 11]);
        let mut deque = VecDeque::with_capacity(3);
        deque.extend([entry(255), entry(1), entry(2)]);
        deque.pop_front();
        deque.push_back(entry(3));
        assert!(!deque.as_slices().1.is_empty());
        run(Map::Small(deque), &[1, 2, 3]);
        let tree = (0..23).rev().map(entry).collect();
        run(Map::Tree(tree), &(0..23).collect::<Vec<_>>());
    }
}
