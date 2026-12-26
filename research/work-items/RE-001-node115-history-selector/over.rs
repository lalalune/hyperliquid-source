#![allow(dead_code)]
mod l1_map;
use l1_map::L1Map;
type Key = [u8; 20];
type Payload = [u32; 3];
type Table = (L1Map<(), (L1Map<Key, Payload>, [u64; 4])>, u64);
type Tree<'a> = std::collections::btree_map::Iter<'a, Key, Table>;
#[inline(never)]
fn tree_next<'a>(t: &mut Tree<'a>) -> Option<(&'a Key, &'a Table)> {
    t.next()
}
pub enum Iter<'a> {
    Small(std::collections::vec_deque::Iter<'a, (Key, Table)>),
    Large(Tree<'a>),
}
impl<'a> Iterator for Iter<'a> {
    type Item = (&'a Key, &'a Table);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(r) => r.next().map(|(k, v)| (k, v)),
            Self::Large(t) => tree_next(t),
        }
    }
}
#[unsafe(no_mangle)]
pub fn collect_rows<'a>(iter: Iter<'a>, key: &Key) -> Vec<(Key, &'a Payload)> {
    iter.filter_map(move |(owner, table)| {
        let selector = key;
        let payload = table.0.get(&())?.0.get(selector)?;
        Some((*owner, payload))
    })
    .collect()
}
use std::alloc::{GlobalAlloc, Layout};
struct Alloc;
#[global_allocator]
static ALLOC: Alloc = Alloc;
unsafe extern "C" {
    fn _rjem_malloc(n: usize) -> *mut u8;
    fn _rjem_sdallocx(p: *mut u8, n: usize, f: i32);
}
unsafe impl GlobalAlloc for Alloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { _rjem_malloc(l.size()) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), 0) }
    }
}
const _: () = {
    assert!(size_of::<Table>() == 40);
    assert!(size_of::<(Key, Table)>() == 64);
    assert!(std::mem::offset_of!((Key, Table), 1) == 24);
    assert!(size_of::<Iter<'static>>() == 72);
};
