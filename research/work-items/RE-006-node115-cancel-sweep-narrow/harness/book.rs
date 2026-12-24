//! RE-006 (issue 3915, partial). Model of the reason-12 sweep 0x23e8000 / 0x23e8450 over the
//! per-user cancellation 0x23e33b0 (from RE-006-i3915-borrowed-user-cancel, MIT).
//! The sweep clones the user map and cancels every user with flag 1 and reason 12.
//! The Sweep trait impl on the btree map type is a build device: it makes rustc place the
//! sweep in the codegen unit of the alloc btree map generics, as the node build evidently did.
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
use std::collections::{BTreeMap, VecDeque};
type User = [u8; 20];
#[repr(C)]
#[derive(Clone)]
pub struct Value(std::mem::ManuallyDrop<Vec<u64>>, [u64; 8]);
impl Drop for Value {
    #[inline(never)]
    fn drop(&mut self) {
        // This models only the first owned field of the opaque destructor.
        // SAFETY: this is the unique drop of the live vector in field zero.
        std::hint::black_box(&mut *self);
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}
pub mod l1map {
    use super::*;
    #[derive(Clone)]
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Tree(BTreeMap<K, V>),
    }
}
pub use l1map::L1Map;
pub type Map = L1Map<User, Value>;
#[repr(C)]
pub struct Book {
    prefix: [u64; 16],
    slots: [u64; 13],
    users: Map,
    tail: [u64; 3],
}

#[inline(always)]
fn find(d: &VecDeque<(User, Value)>, u: &User) -> Result<usize, usize> {
    d.binary_search_by(|(k, _)| k.cmp(u))
}
#[inline(never)]
fn ids(v: &Value, slots: &[u64; 13], all: bool) -> BTreeMap<u64, ()> {
    // The filter inside the selector is unknown. Tests supply its result.
    #[cfg(not(test))]
    {
        black_box((v, slots, all));
        black_box(BTreeMap::new())
    }
    #[cfg(test)]
    {
        assert_eq!(slots[0], 42);
        assert_eq!(all, slots[1] != 0);
        v.0.iter().map(|&id| (id, ())).collect()
    }
}
#[inline(never)]
fn remove(map: &mut Map, u: &User) -> Option<Value> {
    #[cfg(not(test))]
    {
        black_box((map, u));
        black_box(None)
    }
    #[cfg(test)]
    {
        match map {
            L1Map::Tree(m) => m.remove(u),
            L1Map::Small(d) => find(d, u).ok().and_then(|i| d.remove(i)).map(|(_, v)| v),
        }
    }
}
type Journal = Vec<u64>;
#[inline(never)]
fn unlink(b: &mut Book, oid: u64, user: &User, ex: &u64, j: &mut Journal, r: u8) {
    #[cfg(not(test))]
    {
        black_box((b, oid, user, ex, j, r));
        if black_box(false) {
            panic!()
        }
    }
    #[cfg(test)]
    {
        assert_eq!(b.slots[0], 42);
        assert_eq!(*user, [7; 20]);
        assert_eq!(r, 12);
        assert_eq!(*ex, 99);

        j.push(oid);
    }
}
#[no_mangle]
pub fn cancel(book: &mut Book, user: User, all: bool, ex: &u64, j: &mut Journal, r: u8) {
    let v = match &book.users {
        L1Map::Small(d) => find(d, &user).ok().and_then(|i| d.get(i)).map(|(_, v)| v),
        L1Map::Tree(m) => m.get(&user),
    };
    if let Some(v) = v {
        for (oid, _) in ids(v, &book.slots, all) {
            unlink(book, oid, &user, ex, j, r);
        }
        if all {
            remove(&mut book.users, &user);
        }
    }
}


pub mod iter {
    use super::*;
    use std::collections::{btree_map, vec_deque};
    pub enum Iter<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Tree(btree_map::Iter<'a, K, V>) }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(rows) => rows.next().map(|(k, v)| (k, v)),
                Self::Tree(rows) => rows.next(),
            }
        }
    }
    impl<K, V> L1Map<K, V> {
        #[inline]
        pub fn iter(&self) -> Iter<'_, K, V> {
            match self {
                L1Map::Small(rows) => Iter::Small(rows.iter()),
                L1Map::Tree(rows) => Iter::Tree(rows.iter()),
            }
        }
        pub fn keys(&self) -> impl Iterator<Item = &K> {
            self.iter().map(|(k, _)| k)
        }
    }
}
pub mod sweep {
    use super::*;
    pub trait Sweep { fn sweep(book: &mut Book, ex: &u64, j: &mut Journal); }
    impl Sweep for BTreeMap<User, Value> {
        fn sweep(book: &mut Book, ex: &u64, j: &mut Journal) {
            let users: Map = book.users.clone();
            let users = users;
            let mut keys = users.keys();
            while let Some(u) = keys.next() {
                cancel(book, *u, true, ex, j, 12);
            }
        }
    }
    #[no_mangle]
    pub fn cancel_all(book: &mut Book, ex: &u64, j: &mut Journal) { <BTreeMap<User, Value> as Sweep>::sweep(book, ex, j) }
}
