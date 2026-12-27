//! Independent layout model (MIT) of two filtered collects of node #115: the rows of a consumed L1Map whose address is in a set.
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
struct Jemalloc;
fn flags(l: Layout) -> i32 { if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 } }
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { let f = flags(l); if f == 0 { unsafe { _rjem_malloc(l.size()) } } else { unsafe { _rjem_mallocx(l.size(), f) } } }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { unsafe { _rjem_sdallocx(p, l.size(), flags(l)) } }
}
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum IntoIter<K, V> { Small(vec_deque::IntoIter<(K, V)>), Large(btree_map::IntoIter<K, V>) }
impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);
    #[inline]
    fn next(&mut self) -> Option<(K, V)> { match self { IntoIter::Small(i) => i.next(), IntoIter::Large(i) => i.next() } }
}
impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;
    fn into_iter(self) -> IntoIter<K, V> { match self { L1Map::Small(m) => IntoIter::Small(m.into_iter()), L1Map::Large(m) => IntoIter::Large(m.into_iter()) } }
}
type Address = [u8; 20];
#[unsafe(no_mangle)]
pub fn kept(m: L1Map<Address, u64>, set: &BTreeSet<Address>) -> Vec<(Address, u64)> { m.into_iter().filter(|(a, _)| set.contains(a)).collect() }
#[unsafe(no_mangle)]
pub fn reserve_words(v: &mut Vec<u64>, n: usize) { v.reserve(n) }
#[unsafe(no_mangle)]
pub fn reserve_triples(v: &mut Vec<[u8; 3]>, n: usize) { v.reserve(n) }
#[unsafe(no_mangle)]
pub fn drain(m: L1Map<Address, u64>) { let mut i = m.into_iter(); while let Some(x) = i.next() { std::hint::black_box(x); } }
#[unsafe(no_mangle)]
pub fn drop_iter(m: IntoIter<Address, u64>) { drop(m) }
