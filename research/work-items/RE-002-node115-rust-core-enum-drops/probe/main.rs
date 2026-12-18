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
macro_rules! leaf {
  ($n:ident, $f:ident, l, $p:ty) => { struct $n($p); impl Drop for $n { #[inline] fn drop(&mut self) { unsafe { $f(self as *mut _ as P) } } } #[no_mangle] #[inline(never)] unsafe fn $f(p: P) { sink(line!(), p) } };
  ($n:ident, $f:ident, b, $p:ty) => { struct $n($p); impl Drop for $n { #[inline] fn drop(&mut self) { unsafe { $f(*(self as *mut _ as *mut P)) } } } #[no_mangle] #[inline(never)] unsafe fn $f(p: P) { sink(line!(), p) } };
}
macro_rules! arcs { ($($n:ident $f:ident),*) => { $( struct $n(std::ptr::NonNull<AtomicUsize>); extern "Rust" { fn $f(p: P); }
  impl Drop for $n { #[inline] fn drop(&mut self) { unsafe { if self.0.as_ref().fetch_sub(1, Ordering::Release) != 1 { return; } fence(Ordering::Acquire); $f(self as *mut _ as P) } } } )* }; }
arcs!(Ac n115_5a8b8e0);
macro_rules! keep { ($($s:ident $t:ty),* $(,)?) => { $( #[used] #[no_mangle] static $s: unsafe fn(*mut $t) = std::ptr::drop_in_place::<$t>; )* }; }
#[repr(u32)] enum T2 { A, B }
#[repr(C)] struct InnerP(T2, U<9>);
// Copy tuple: Inner variant drop, boxed state drop (argument promoted), enum name.
macro_rules! copy { ($i:ident $bb:ident $s:ident $e:ident $k:ident) => {
  mod $s { pub struct InnerPair { pub x: std::num::NonZeroU64, pub a: super::Ac, pub s: String } }
  enum $e { I($i), B($bb, $s::InnerPair) }
  keep!($k $e);
}; }
leaf!(I1, n115_2ab9750, l, InnerP);
leaf!(B1, n115_2ac3a80, b, P);
copy!(I1 B1 m1 E2abace0 K1);
leaf!(I2, n115_2c9d280, l, InnerP);
leaf!(B2, n115_2ca6e30, b, P);
copy!(I2 B2 m2 E2c9e520 K2);
leaf!(I3, n115_5a50650, l, InnerP);
leaf!(B3, n115_5a57e10, b, P);
copy!(I3 B3 m3 E5a510e0 K3);
type Cap = ManuallyDrop<Vec<u8>>;
#[repr(C)] struct Row140(U<7>, String, String, String, U<24>);
// The Vec of 0x140-byte rows shares its capacity niche with two or more dataless variants: the check is a sign test.
enum Nb3 { V(Vec<Row140>), A, B }
macro_rules! rows { ($x:ident $s:ident $k:ident) => { struct $s { a: $x, b: Nb3 } keep!($k Option<$s>); }; }
leaf!(X1, n115_2ab4880, l, (Cap, U<19>));
rows!(X1 S2a9e540 R1);
leaf!(X2, n115_2c9a120, l, (Cap, U<19>));
rows!(X2 S2c8b4f0 R2);
leaf!(X3, n115_51c3960, l, (Cap, U<19>));
rows!(X3 S51b5da0 R3);
leaf!(X4, n115_5635ef0, l, (Cap, U<19>));
rows!(X4 S5627440 R4);
leaf!(X5, n115_5a4d200, l, (Cap, U<19>));
rows!(X5 S5a41e20 R5);
fn main() {}
