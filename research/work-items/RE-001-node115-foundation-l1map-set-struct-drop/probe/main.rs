#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet, VecDeque};
pub type A20 = [u8; 20];
use std::alloc::{GlobalAlloc, Layout};
extern "C" { fn _rjem_malloc(s: usize) -> *mut u8; fn _rjem_mallocx(s: usize, f: i32) -> *mut u8; fn _rjem_sdallocx(p: *mut u8, s: usize, f: i32); }
struct J;
#[inline] fn fl(l: &Layout) -> i32 { if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 } }
unsafe impl GlobalAlloc for J {
  #[inline] unsafe fn alloc(&self, l: Layout) -> *mut u8 { let f = fl(&l); if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } }
  #[inline] unsafe fn dealloc(&self, p: *mut u8, l: Layout) { _rjem_sdallocx(p, l.size(), fl(&l)) }
}
#[cfg(not(layout))] #[global_allocator] static G: J = J;
type U<const N: usize> = [u64; N];
type L<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>;
macro_rules! keep { ($($s:ident $t:ty),* $(,)?) => { $( #[used] #[no_mangle] static $s: unsafe fn(*mut $t) = std::ptr::drop_in_place::<$t>; )* }; }
pub struct R56 { m: L<u64, U<3>>, t: BTreeSet<A20> }
#[repr(C)] pub struct S354 { a: L<u64, R56>, x: u64, b: L<u64, BTreeSet<A20>>, y: U<5>, c: BTreeSet<A20> }
keep!(K1 S354);
#[inline(never)] #[no_mangle] pub fn c1(m: BTreeSet<A20>) -> Vec<A20> { m.into_iter().collect() }
#[inline(never)] #[no_mangle] pub fn c2(m: BTreeMap<u64, R56>) -> Vec<(u64, R56)> { m.into_iter().collect() }
fn main() {}
