#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
use std::alloc::{GlobalAlloc, Layout};
extern "C" { fn _rjem_malloc(s: usize) -> *mut u8; fn _rjem_mallocx(s: usize, f: i32) -> *mut u8; fn _rjem_sdallocx(p: *mut u8, s: usize, f: i32); }
struct J;
#[inline] fn fl(l: &Layout) -> i32 { if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 } }
unsafe impl GlobalAlloc for J {
  #[inline] unsafe fn alloc(&self, l: Layout) -> *mut u8 { let f = fl(&l); if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } }
  #[inline] unsafe fn dealloc(&self, p: *mut u8, l: Layout) { _rjem_sdallocx(p, l.size(), fl(&l)) }
}
#[global_allocator] static G: J = J;
type U<const N: usize> = [u64; N];
type W<const N: usize> = [u32; N];
type L<V> = Result<VecDeque<(W<2>, V)>, BTreeMap<W<2>, V>>;
macro_rules! keep { ($($s:ident $t:ty),* $(,)?) => { $( #[used] #[no_mangle] static $s: unsafe fn(*mut $t) = std::ptr::drop_in_place::<$t>; )* }; }
#[repr(C)] pub struct S29f4540 { a: L<W<2>>, b: L<W<8>>, x: U<3>, c: L<W<44>>, y: u64, d: L<W<2>>, e: L<W<2>> }
keep!(K1 S29f4540);
#[inline(never)] #[no_mangle] pub fn c1(m: BTreeMap<W<2>, W<2>>) -> Vec<(W<2>, W<2>)> { m.into_iter().collect() }
#[inline(never)] #[no_mangle] pub fn c2(m: BTreeMap<W<2>, W<8>>) -> Vec<(W<2>, W<8>)> { m.into_iter().collect() }
#[inline(never)] #[no_mangle] pub fn c3(m: BTreeMap<W<2>, W<44>>) -> Vec<(W<2>, W<44>)> { m.into_iter().collect() }
fn main() {}
