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
arcs!(A5a8c980 n115_5a8c980, A5a8e3c0 n115_5a8e3c0, A5a8e230 n115_5a8e230, A5a8ca60 n115_5a8ca60, A5a8da20 n115_5a8da20, A457c350 n115_457c350, A5a8bb00 n115_5a8bb00, A5a8c0f0 n115_5a8c0f0, A5a8b8e0 n115_5a8b8e0);
macro_rules! keep { ($($s:ident $t:ty),* $(,)?) => { $( #[used] #[no_mangle] static $s: unsafe fn(*mut $t) = std::ptr::drop_in_place::<$t>; )* }; }
type Raw<const N: usize> = Vec<MaybeUninit<U<N>>>;
trait Vp { fn vptr(&mut self) -> P; }
impl<T> Vp for Vec<T> { #[inline] fn vptr(&mut self) -> P { self.as_mut_ptr() as P } }
impl<T> Vp for VecDeque<T> { #[inline] fn vptr(&mut self) -> P { let (a, b) = self.as_mut_slices(); if a.len() > b.len() { a.as_mut_ptr() as P } else { b.as_mut_ptr() as P } } }
type Cap = ManuallyDrop<Vec<u8>>;
enum S4 { S(String), B, C, D }
enum S2 { S(String), B, C }


use std::future::Future; use std::pin::Pin; use std::task::{Context, Poll};
macro_rules! fut { ($n:ident, $f:ident, $p:ident, $sz:expr) => { struct $n(U<$sz>); impl Drop for $n { #[inline] fn drop(&mut self) { unsafe { $f(self as *mut _ as P) } } } #[no_mangle] #[inline(never)] unsafe fn $f(p: P) { sink(line!(), p) }
  extern "Rust" { fn $p(p: P) -> bool; }
  impl Future for $n { type Output = (); fn poll(self: Pin<&mut Self>, _c: &mut Context) -> Poll<()> { if unsafe { $p(self.get_unchecked_mut() as *mut _ as P) } { Poll::Ready(()) } else { Poll::Pending } } } }; }
extern "Rust" { fn mk2aa1170(u: L2a97d80) -> F2aa1170; }
leaf!(L2a97d80, n115_2a97d80, l, U<87>);
fut!(F2aa1170, n115_2aa1170, p2aa1170, 345);
async fn a2a9fb70(u: L2a97d80) { unsafe { mk2aa1170(u) }.await }
fn b2a9fb70(u: L2a97d80) -> impl Future<Output = ()> { async move { unsafe { mk2aa1170(u) }.await } }
#[no_mangle] fn r1(u: L2a97d80) -> P { Box::into_raw(Box::new(a2a9fb70(u))) as P }
#[no_mangle] fn r2(u: L2a97d80) -> P { Box::into_raw(Box::new(b2a9fb70(u))) as P }
#[no_mangle] unsafe fn d1(p: P) { let _ = Box::from_raw(p as *mut std::mem::ManuallyDrop<()>); }
leaf!(U2aabe00, n115_2aa59f0, l, U<490>);
fut!(F2aabe00, n115_2aa9d60, p2aa9d60, 496);
extern "Rust" { fn mk2aabe00(u: U2aabe00) -> F2aabe00; }
async fn w2aabe00_a(z: u8, u: U2aabe00) { std::hint::black_box((z,)); unsafe { mk2aabe00(u) }.await }
#[no_mangle] fn rw2aabe00_a(z: u8, u: U2aabe00) -> P { Box::into_raw(Box::new(w2aabe00_a(z, u))) as P }
leaf!(U29ea4e0, n115_29f5390, l, U<13>);
fut!(F29ea4e0, n115_29e4430, p29e4430, 25);
extern "Rust" { fn mk29ea4e0(u: U29ea4e0) -> F29ea4e0; }
async fn w29ea4e0_d(c: U<6>, z: u8, u: U29ea4e0) { std::hint::black_box((c, z,)); unsafe { mk29ea4e0(u) }.await }
#[no_mangle] fn rw29ea4e0_d(c: U<6>, z: u8, u: U29ea4e0) -> P { Box::into_raw(Box::new(w29ea4e0_d(c, z, u))) as P }
fut!(F2ac34f0, n115_2ac6d10, p2ac6d10, 113);
extern "Rust" { fn mk2ac34f0(c: U<4>) -> F2ac34f0; fn mkstr() -> String; }
async fn x2ac34f0_a(c: U<4>) { let s = unsafe { mkstr() }; unsafe { mk2ac34f0(c) }.await; std::hint::black_box(&s); }
#[no_mangle] fn rx2ac34f0_a(c: U<4>) -> P { Box::into_raw(Box::new(x2ac34f0_a(c))) as P }
async fn x2ac34f0_b(c: U<4>) { let s = unsafe { mkstr() }; unsafe { mk2ac34f0(c) }.await; drop(s); }
#[no_mangle] fn rx2ac34f0_b(c: U<4>) -> P { Box::into_raw(Box::new(x2ac34f0_b(c))) as P }
#[repr(C)] struct Hdr { state: AtomicUsize, q: usize, vt: &'static Vt }
#[repr(C)] struct Vt { f: [unsafe fn(std::ptr::NonNull<Hdr>); 4], drop_join_handle_slow: unsafe fn(std::ptr::NonNull<Hdr>) }
struct Jh(std::ptr::NonNull<Hdr>);
impl Drop for Jh { #[inline] fn drop(&mut self) { unsafe { let h = self.0.as_ref(); if h.state.compare_exchange(0xcc, 0x84, Ordering::AcqRel, Ordering::Acquire).is_err() { (h.vt.drop_join_handle_slow)(self.0) } } } }
impl Future for Jh { type Output = (); fn poll(self: Pin<&mut Self>, _c: &mut Context) -> Poll<()> { if unsafe { csink(1, self.0.as_ptr() as P); true } { Poll::Ready(()) } else { Poll::Pending } } }
extern "Rust" { fn spawn2aaab40(s: String) -> Jh; }
async fn x2aaab40_a(s: String, c: U<5>) { std::hint::black_box((c,)); unsafe { spawn2aaab40(s) }.await }
#[no_mangle] fn rx2aaab40_a(s: String, c: U<5>) -> P { Box::into_raw(Box::new(x2aaab40_a(s, c))) as P }
async fn x2aaab40_b(s: String, c: U<5>) { unsafe { spawn2aaab40(s) }.await; std::hint::black_box((c,)); }
#[no_mangle] fn rx2aaab40_b(s: String, c: U<5>) -> P { Box::into_raw(Box::new(x2aaab40_b(s, c))) as P }
async fn x2aaab40_c(s: String, _c: U<5>) { unsafe { spawn2aaab40(s) }.await }
#[no_mangle] fn rx2aaab40_c(s: String, c: U<5>) -> P { Box::into_raw(Box::new(x2aaab40_c(s, c))) as P }
async fn x2aaab40_d(s: String, c: U<4>) { unsafe { spawn2aaab40(s) }.await; std::hint::black_box(c); }
#[no_mangle] fn rx2aaab40_d(s: String, c: U<4>) -> P { Box::into_raw(Box::new(x2aaab40_d(s, c))) as P }
async fn x2aaab40_e(s: String, c: U<3>) { unsafe { spawn2aaab40(s) }.await; std::hint::black_box(c); }
#[no_mangle] fn rx2aaab40_e(s: String, c: U<3>) -> P { Box::into_raw(Box::new(x2aaab40_e(s, c))) as P }
arcs!(A5a8cdb0 n115_5a8cdb0, A5a8eef0 n115_5a8eef0, A5a8e4c0 n115_5a8e4c0);
fut!(F2ac67f0, n115_2ac67f0, p2ac67f0, 3);
fut!(F2ac2bf0, n115_2ac2bf0, p2ac2bf0, 4);
extern "Rust" { fn mka2ac08b0(a: A5a8cdb0) -> F2ac67f0; fn mkb2ac08b0() -> F2ac2bf0; fn mkc2ac08b0(a: A5a8cdb0) -> F2ac2bf0; }
async fn y2ac08b0_a(c: U<3>, a: A5a8cdb0) { std::hint::black_box(c); unsafe { mka2ac08b0(a) }.await; unsafe { mkb2ac08b0() }.await }
#[no_mangle] fn ry2ac08b0_a(c: U<3>, a: A5a8cdb0) -> P { Box::into_raw(Box::new(y2ac08b0_a(c, a))) as P }
async fn y2ac08b0_b(c: U<3>, z: u8, a: A5a8cdb0) { std::hint::black_box((c, z)); unsafe { mka2ac08b0(a) }.await; unsafe { mkb2ac08b0() }.await }
#[no_mangle] fn ry2ac08b0_b(c: U<3>, z: u8, a: A5a8cdb0) -> P { Box::into_raw(Box::new(y2ac08b0_b(c, z, a))) as P }
async fn y2ac08b0_c(c: U<3>, z: u8, a: A5a8cdb0) { std::hint::black_box((c, z)); if z > 3 { unsafe { mka2ac08b0(a) }.await } else { unsafe { mkc2ac08b0(a) }.await } }
#[no_mangle] fn ry2ac08b0_c(c: U<3>, z: u8, a: A5a8cdb0) -> P { Box::into_raw(Box::new(y2ac08b0_c(c, z, a))) as P }
fut!(F2ac2050, n115_2ac2050, p2ac2050, 536);
extern "Rust" { fn mk2ac2bf0(v: Option<Vec<u32>>, a: A5a8cdb0, b: A5a8eef0) -> F2ac2050; }
async fn y2ac2bf0_a(v: Option<Vec<u32>>, a: A5a8cdb0, b: A5a8eef0, c: U<3>) { std::hint::black_box(c); unsafe { mk2ac2bf0(v, a, b) }.await }
#[no_mangle] fn ry2ac2bf0_a(v: Option<Vec<u32>>, a: A5a8cdb0, b: A5a8eef0, c: U<3>) -> P { Box::into_raw(Box::new(y2ac2bf0_a(v, a, b, c))) as P }
async fn y2ac2bf0_b(v: Option<Vec<u32>>, a: A5a8cdb0, b: A5a8eef0, c: U<3>, z: u8) { std::hint::black_box((c, z)); unsafe { mk2ac2bf0(v, a, b) }.await }
#[no_mangle] fn ry2ac2bf0_b(v: Option<Vec<u32>>, a: A5a8cdb0, b: A5a8eef0, c: U<3>, z: u8) -> P { Box::into_raw(Box::new(y2ac2bf0_b(v, a, b, c, z))) as P }
fut!(F2aa9de0, n115_2aa9de0, p2aa9de0, 448);
extern "Rust" { fn mk2aab8c0(a: A5a8e4c0) -> F2aa9de0; fn cl2aab8c0(a: &A5a8e4c0) -> A5a8e4c0; }
async fn y2aab8c0_a(a: A5a8e4c0) { let x = unsafe { cl2aab8c0(&a) }; unsafe { mk2aab8c0(a) }.await; drop(x) }
#[no_mangle] fn ry2aab8c0_a(a: A5a8e4c0) -> P { Box::into_raw(Box::new(y2aab8c0_a(a))) as P }
async fn y2aab8c0_b(a: A5a8e4c0) { let x = unsafe { cl2aab8c0(&a) }; unsafe { mk2aab8c0(x) }.await; drop(a) }
#[no_mangle] fn ry2aab8c0_b(a: A5a8e4c0) -> P { Box::into_raw(Box::new(y2aab8c0_b(a))) as P }
fn main() {}
