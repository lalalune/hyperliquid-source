//! `Vec::from_iter` monomorphizations of node #115 over a B-tree set (0x5b885c0, 0x3d6d960, 0x234c640) and over an owning
//! ring-or-tree map iterator (0x3db2850). The collection code is rustc 1.95.0 std; element sizes, alignments and niches are
//! observed, the types with them are ours. Kept, never run. MIT.
#![allow(dead_code)]
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{btree_map, btree_set, vec_deque, BTreeMap};
use std::hint::black_box;
use std::num::{NonZeroUsize};
use std::ptr::drop_in_place;

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
}
struct Jemalloc;
#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;
#[inline(always)]
fn flags(align: NonZeroUsize, size: usize) -> i32 {
    if align.get() <= 16 && align.get() <= size {
        0
    } else {
        align.trailing_zeros() as i32
    }
}
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match flags(NonZeroUsize::new_unchecked(l.align()), l.size()) {
            0 => _rjem_malloc(l.size()),
            f => _rjem_mallocx(l.size(), f),
        }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        _rjem_sdallocx(p, l.size(), flags(NonZeroUsize::new_unchecked(l.align()), l.size()))
    }
}

/// Owning iterator of a map that keeps few entries in a ring and many in a tree.
pub enum MapIntoIter<K, V> {
    Tree(btree_map::IntoIter<K, V>),
    Ring(vec_deque::IntoIter<(K, V)>),
}
impl<K, V> Iterator for MapIntoIter<K, V> {
    type Item = (K, V);
    #[inline]
    fn next(&mut self) -> Option<(K, V)> {
        match self {
            MapIntoIter::Ring(i) => i.next(),
            MapIntoIter::Tree(i) => i.next(),
        }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            MapIntoIter::Ring(i) => i.size_hint(),
            MapIntoIter::Tree(i) => i.size_hint(),
        }
    }
}

type Address = [u8; 20];
/// First word of an ordered row: 0 or 1, so 2 is the niche of an absent row.
#[derive(Clone, Copy)]
#[repr(u64)]
pub enum Side {
    A = 0,
    B = 1,
}
/// 48 bytes.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Order {
    side: Side,
    a: u64,
    b: u64,
    owner: Address,
}

#[inline(never)]
pub fn wide_values(it: MapIntoIter<Address, [u64; 4]>) -> Vec<[u64; 4]> {
    it.map(|(_, v)| v).collect()
}
#[inline(never)]
pub fn owners(it: btree_set::IntoIter<Order>) -> Vec<Address> {
    it.map(|o| o.owner).collect()
}
#[inline(never)]
pub fn orders(it: btree_set::IntoIter<Order>) -> Vec<Order> {
    it.collect()
}
#[inline(never)]
pub fn stamped(it: btree_set::IntoIter<Address>, at: &u64) -> Vec<(Address, u64)> {
    it.map(|k| (k, *at)).collect()
}

// Other users of the map code, as in the node: without them the single caller would get it inlined.
macro_rules! users { ($name:ident $k:ty, $v:ty) => {
    fn $name() {
        #[inline(never)]
        unsafe fn iter(p: *mut MapIntoIter<$k, $v>) { drop_in_place(p) }
        #[inline(never)]
        unsafe fn map(p: *mut BTreeMap<$k, $v>) { drop_in_place(p) }
        #[inline(never)]
        unsafe fn tree(p: *mut btree_map::IntoIter<$k, $v>) { drop_in_place(p) }
        #[inline(never)]
        fn next(p: &mut btree_map::IntoIter<$k, $v>) -> bool { p.next().is_some() }
        black_box((iter as *const (), map as *const (), tree as *const (), next as *const ()));
    }
} }
users!(users_order Order, ());
users!(users_set Address, ());
users!(users_wide Address, [u64; 4]);

fn main() {
    users_order();
    users_set();
    users_wide();
    black_box((owners as *const (), orders as *const (), stamped as *const (), wide_values as *const ()));
}
