#![allow(dead_code, non_camel_case_types, improper_ctypes, improper_ctypes_definitions)]
use std::collections::{BTreeMap, VecDeque};
use std::mem::{ManuallyDrop, MaybeUninit};
use std::sync::atomic::{fence, AtomicUsize, Ordering};
use std::alloc::{GlobalAlloc, Layout};
extern "C" { fn _rjem_malloc(s: usize) -> *mut u8; fn _rjem_mallocx(s: usize, f: i32) -> *mut u8; fn _rjem_sdallocx(p: *mut u8, s: usize, f: i32); }
struct J;
#[inline] fn fl(l: &Layout) -> i32 { if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 } }
unsafe impl GlobalAlloc for J {
  #[inline] unsafe fn alloc(&self, l: Layout) -> *mut u8 { let f = fl(&l); if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } }
  #[inline] unsafe fn dealloc(&self, p: *mut u8, l: Layout) { _rjem_sdallocx(p, l.size(), fl(&l)) }
}
#[global_allocator] static G: J = J;
extern "Rust" { fn sink(a: u32, p: *mut u8); }
extern "C" { fn csink(a: u32, p: *mut u8); }
type P = *mut u8;
macro_rules! users { ($($a:ident $b:ident $c:ident $k:ty, $v:ty);*) => { $( #[no_mangle] fn $a(m: BTreeMap<$k, $v>) { for (k, _) in m { std::hint::black_box(k); } } #[no_mangle] fn $b(m: BTreeMap<$k, $v>, n: &mut u64) { for (k, _) in m { *n += 1; std::hint::black_box(k); } } #[no_mangle] fn $c(m: BTreeMap<$k, $v>, n: &mut u64) { for (k, _) in m { *n *= 3; std::hint::black_box(k); } } )* }; }
type U<const N: usize> = [u64; N];
// A leaf owns PAYLOAD and its Drop calls the function named after its node 115 address.
// l: defined in this unit, may unwind. n: defined here, cannot unwind. x: undefined symbol, called through the GOT.
macro_rules! leaf {
  ($n:ident, $f:ident, l, $p:ty) => { struct $n($p); impl Drop for $n { #[inline] fn drop(&mut self) { unsafe { $f(self as *mut _ as P) } } } #[no_mangle] #[inline(never)] unsafe fn $f(p: P) { sink(line!(), p) } };
  ($n:ident, $f:ident, n, $p:ty) => { struct $n($p); impl Drop for $n { #[inline] fn drop(&mut self) { unsafe { $f(self as *mut _ as P) } } } #[no_mangle] #[inline(never)] unsafe fn $f(p: P) { csink(line!(), p) } };
  ($n:ident, $f:ident, v, $p:ty) => { struct $n($p); impl Drop for $n { #[inline] fn drop(&mut self) { unsafe { $f(&mut self.0) } } } #[no_mangle] #[inline(never)] unsafe fn $f(p: &mut $p) { let n = p.len() as u32; sink(line!() + n, p.vptr()) } };
  ($n:ident, $f:ident, x, $p:ty) => { struct $n($p); extern "Rust" { fn $f(p: P); } impl Drop for $n { #[inline] fn drop(&mut self) { unsafe { $f(self as *mut _ as P) } } } };
}
macro_rules! arcs { ($($n:ident $f:ident),*) => { $( struct $n(std::ptr::NonNull<AtomicUsize>); extern "Rust" { fn $f(p: P); }
  impl Drop for $n { #[inline] fn drop(&mut self) { unsafe { if self.0.as_ref().fetch_sub(1, Ordering::Release) != 1 { return; } fence(Ordering::Acquire); $f(self as *mut _ as P) } } } )* }; }
macro_rules! keep { ($($s:ident $t:ty),* $(,)?) => { $( #[used] #[no_mangle] static $s: unsafe fn(*mut $t) = std::ptr::drop_in_place::<$t>; )* }; }
type Raw<const N: usize> = Vec<MaybeUninit<U<N>>>;
trait Vp { fn vptr(&mut self) -> P; }
impl<T> Vp for Vec<T> { #[inline] fn vptr(&mut self) -> P { self.as_mut_ptr() as P } }
impl<T> Vp for VecDeque<T> { #[inline] fn vptr(&mut self) -> P { let (a, b) = self.as_mut_slices(); if a.len() > b.len() { a.as_mut_ptr() as P } else { b.as_mut_ptr() as P } } }
type Cap = ManuallyDrop<Vec<u8>>;
mod m {
use super::*;
users!(ua1 ua2 ua3 [u8; 20], ());
leaf!(L23114c0, n115_23114c0, l, U<24>);
users!(ub1 ub2 ub3 String, ());
pub struct Id48(String, U<3>);
pub struct E2327610 { set: BTreeMap<String, ()>, rows: Vec<Id48>, x: u64 }
pub struct E2324ec0 { a: L23114c0, b: Option<BTreeMap<[u8; 20], ()>> }
keep!(K1 Vec<E2324ec0>, K5 Vec<E2327610>, K6 Vec<Id48>, K7 BTreeMap<String, ()>, K2 BTreeMap<[u8; 20], ()>, K3 Option<BTreeMap<[u8; 20], ()>>, K4 (u64, BTreeMap<[u8; 20], ()>));
}
fn main() {}
