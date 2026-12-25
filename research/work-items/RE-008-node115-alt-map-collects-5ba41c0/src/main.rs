//! `Vec::from_iter` monomorphizations of node #115: collects over an owning ring-or-tree map iterator (0x5ba41c0, 0x5acb4f0,
//! 0x5ba1dd0) and over a BTreeMap (0x5b9ed90, 0x5b908b0, 0x5ba5650, 0x5b740b0). The collection code is rustc 1.95.0 std; key and
//! value sizes, alignments and niches are observed, the types with them are ours. Kept, never run. MIT.
#![allow(dead_code)]
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{btree_map, vec_deque, BTreeMap};
use std::hint::black_box;
use std::mem::ManuallyDrop;
use std::num::{NonZeroU32, NonZeroUsize};
use std::ptr::drop_in_place;

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
}
extern "C-unwind" {
    fn ext_drop(p: *mut Record);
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
/// 12 bytes; a zero first word is the niche of an absent row.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Tagged {
    tag: NonZeroU32,
    rest: [u32; 2],
}
type Row = [u64; 9];
/// 88 bytes, first field a vector, dropped out of line.
pub struct Record(ManuallyDrop<Vec<u64>>, [u64; 8]);
#[inline(never)]
fn drop_record(p: *mut Record) {
    unsafe { ext_drop(p) }
}
impl Drop for Record {
    #[inline(always)]
    fn drop(&mut self) {
        drop_record(self)
    }
}

#[inline(never)]
pub fn copied_rows(it: MapIntoIter<Address, &Tagged>) -> Vec<(Address, Tagged)> {
    it.map(|(k, v)| (k, *v)).collect()
}
#[inline(never)]
pub fn values(it: MapIntoIter<Address, Row>) -> Vec<Row> {
    it.map(|(_, v)| v).collect()
}
#[inline(never)]
pub fn keys(it: MapIntoIter<Address, u64>) -> Vec<Address> {
    it.map(|(k, _)| k).collect()
}
#[inline(never)]
pub fn vector_entries(map: BTreeMap<u32, Vec<[u64; 2]>>) -> Vec<(u32, Vec<[u64; 2]>)> {
    map.into_iter().collect()
}
#[inline(never)]
pub fn record_entries(map: BTreeMap<Address, Record>) -> Vec<(Address, Record)> {
    map.into_iter().collect()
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
users!(users_tagged Address, &'static Tagged);
users!(users_row Address, Row);
users!(users_word Address, u64);
users!(users_vector u32, Vec<[u64; 2]>);
users!(users_record Address, Record);

fn main() {
    users_tagged();
    users_row();
    users_word();
    users_vector();
    users_record();
    black_box((copied_rows as *const (), values as *const (), keys as *const ()));
    black_box((vector_entries as *const (), record_entries as *const ()));
}
