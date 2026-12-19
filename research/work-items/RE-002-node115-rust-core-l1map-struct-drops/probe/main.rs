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
#[cfg(not(layout))] #[global_allocator] static G: J = J;
type U<const N: usize> = [u64; N];
type W<const N: usize> = [u32; N];
type L<V> = Result<VecDeque<(W<2>, V)>, BTreeMap<W<2>, V>>;
macro_rules! keep { ($($s:ident $t:ty),* $(,)?) => { $( #[used] #[no_mangle] static $s: unsafe fn(*mut $t) = std::ptr::drop_in_place::<$t>; )* }; }
#[repr(C)] pub struct S29f4540 { a: L<W<2>>, b: L<W<8>>, x: U<3>, c: L<W<44>>, y: u64, d: L<W<2>>, e: L<W<2>> }
keep!(K1 S29f4540);
#[repr(C)] pub struct V80 { a: U<10>, s: String, b: U<3> }
pub struct S29f3ba0 { o1: Option<L<W<2>>>, o2: Option<L<W<2>>>, o3: Option<L<W<2>>>, m: Result<VecDeque<(u64, V80)>, BTreeMap<u64, V80>>, c: E16 }
#[derive(Clone, Copy)] pub enum E16 { A(u64), B(u64) }
keep!(K2 S29f3ba0);
#[inline(never)] #[no_mangle] pub fn c4(m: BTreeMap<u64, V80>) -> Vec<(u64, V80)> { m.into_iter().collect() }
#[inline(never)] #[no_mangle] pub fn c1(m: BTreeMap<W<2>, W<2>>) -> Vec<(W<2>, W<2>)> { m.into_iter().collect() }
#[inline(never)] #[no_mangle] pub fn c2(m: BTreeMap<W<2>, W<8>>) -> Vec<(W<2>, W<8>)> { m.into_iter().collect() }
#[inline(never)] #[no_mangle] pub fn c3(m: BTreeMap<W<2>, W<44>>) -> Vec<(W<2>, W<44>)> { m.into_iter().collect() }
#[cfg(not(layout))] fn main() {}
// rustc --cfg layout main.rs prints the field offsets that the README cites.
#[cfg(layout)] fn main() {
  use std::mem::{offset_of, size_of};
  println!("S29f4540 a {:x} b {:x} x {:x} c {:x} y {:x} d {:x} e {:x} size {:x}", offset_of!(S29f4540, a), offset_of!(S29f4540, b), offset_of!(S29f4540, x), offset_of!(S29f4540, c), offset_of!(S29f4540, y), offset_of!(S29f4540, d), offset_of!(S29f4540, e), size_of::<S29f4540>());
  println!("S29f3ba0 c {:x} m {:x} o1 {:x} o2 {:x} o3 {:x} size {:x}", offset_of!(S29f3ba0, c), offset_of!(S29f3ba0, m), offset_of!(S29f3ba0, o1), offset_of!(S29f3ba0, o2), offset_of!(S29f3ba0, o3), size_of::<S29f3ba0>());
}
