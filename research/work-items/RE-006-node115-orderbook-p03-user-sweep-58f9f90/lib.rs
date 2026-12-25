pub mod allocator {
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
use std::hint::black_box;
use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::collections::btree_map;
use std::collections::vec_deque;
pub type User = [u8; 20];
pub type Row = (u64, [u64; 27]);
#[derive(Clone)]
pub enum Map2 { Small(VecDeque<Row>), Tree(BTreeMap<u64, [u64; 27]>) }
pub type Value = (Vec<u64>, Map2, BTreeMap<u64, u64>, u64);
const _: () = assert!(std::mem::size_of::<(User, Value)>() == 0x70);
#[derive(Clone)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
#[derive(Clone)]
pub struct Map { pub m: L1Map<User, Value> }
impl Map { #[inline] pub fn keys(&self) -> Iter<'_, User, Value> { self.m.keys() } }
pub enum Iter<'a, K, V> {
    Tree(btree_map::Iter<'a, K, V>),
    Small(vec_deque::Iter<'a, (K, V)>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<(&'a K, &'a V)> {
        match self {
            Self::Tree(i) => i.next(),
            Self::Small(i) => i.next().map(|(k, v)| (k, v)),
        }
    }
}
impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn keys(&self) -> Iter<'_, K, V> {
        match self {
            L1Map::Tree(m) => Iter::Tree(m.iter()),
            L1Map::Small(d) => Iter::Small(d.iter()),
        }
    }
}
#[repr(C)]
pub struct Book {
    pub prefix: [u64; 29],
    pub users: Map,
    pub tail: [u64; 3],
}
pub type Journal = Vec<u64>;
#[inline(never)]
fn cancel(book: &mut Book, mut user: User, all: bool, ex: &u64, journal: &mut Journal, reason: u8) {
    black_box((book, &mut user, all, ex, journal, reason));
    if black_box(false) { panic!() }
}
pub mod s {
    use super::*;
    #[inline]
    fn each(book: &mut Book, users: Map, ex: &u64, journal: &mut Journal) {
        for (user, _) in users.keys() {
            cancel(book, *user, true, ex, journal, 12);
        }
    }
    pub fn sweep(book: &mut Book, ex: &u64, journal: &mut Journal) {
        each(book, book.users.clone(), ex, journal)
    }
}
pub mod u {
    use super::*;
    #[inline(never)]
    pub fn c1(d: &VecDeque<(User, Value)>) -> VecDeque<(User, Value)> { d.clone() }
    #[inline(never)]
    pub fn c2(d: &VecDeque<(User, Value)>, o: &mut VecDeque<(User, Value)>) { *o = d.clone(); }
    #[inline(never)]
    pub fn d1(d: VecDeque<(User, Value)>) { drop(d) }
    #[inline(never)]
    pub fn d2(m: BTreeMap<User, Value>) { drop(m) }
}
