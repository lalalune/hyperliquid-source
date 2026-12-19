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
#[repr(u64)] enum T38 { W0, W1, W2, W3, W4, W5, W6, W7, W8, W9, W10, W11, W12, W13, W14, W15, W16, W17, W18, W19, W20, W21, W22, W23, W24, W25, W26, W27, W28, W29, W30, W31, W32, W33, W34, W35, W36, W37 }
#[repr(C)] struct XP(T38, U<3>);
leaf!(X2abe8e0, n115_2abe8e0, l, XP);
enum Y3 { A0, A1, A2, A3, A4, A5, A6, A7, A8, A9, A10, X(X2abe8e0), A12, D(Box<dyn Tr>) }
trait Tr { fn f(&self) -> u8; }
enum E2b { A(U<2>), B(Box<str>) }
type E34 = Option<E2b>;
struct S34 { os: Option<String>, e: E34 }
enum G2ab9db0 { V0([u8; 0x40]), V1, V2, V3(u64, Y3), V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15(u64, X2abe8e0), V16, V17, V18, V19, V20, V21(String), V22, V23, V24, V25, V26, V27(String), V28, V29(String), V30(String), V31(u64, String), V32, V33, V34(U<2>, S34), V35, V36(Box<dyn Tr>) }
keep!(KG G2ab9db0);
macro_rules! leafv { ($n:ident, $f:ident, $p:ty) => { struct $n($p); impl Drop for $n { #[inline] fn drop(&mut self) { unsafe { $f(&mut self.0) } } } #[no_mangle] #[inline(never)] unsafe fn $f(p: &mut $p) { let n = p.len() as u32; sink(line!() + n, p.as_mut_slices().0.as_mut_ptr() as P) } }; }
leafv!(Q1, n115_24fa3b0, VecDeque<MaybeUninit<U<7>>>);
leaf!(M1, n115_247bf30, l, U<3>);
leaf!(M2, n115_2470ac0, l, U<3>);
leaf!(M3, n115_247c450, l, U<3>);
leafv!(Q4, n115_2501180, VecDeque<MaybeUninit<U<25>>>);
leaf!(M4, n115_2470560, l, U<3>);
enum F1 { S(Q1), L(M1) }
enum F2 { S(VecDeque<U<6>>), L(M2) }
enum F3 { S(VecDeque<U<16>>), L(M3) }
enum F4 { S(Q4), L(M4) }
struct Vt { f: unsafe fn(*mut Obj) }
struct Obj { vt: &'static Vt }
struct TaskRef(Option<std::ptr::NonNull<Obj>>);
impl Drop for TaskRef { #[inline] fn drop(&mut self) { if let Some(p) = self.0 { unsafe { ((*p.as_ptr()).vt.f)(p.as_ptr()) } } } }
#[repr(C)] struct R2a9dea0(String, U<5>, TaskRef, U<2>);

leaf!(X7, n115_2df9c40, l, (Cap, U<19>));
mod tb { use super::*;
  macro_rules! tt { ($t:ident $x:ident $k:ident) => { pub struct $t { pub f1: F1, pub f2: F2, pub f3: F3, pub f4: F4, pub x: $x, pub r: R2a9dea0 } keep!($k $t); }; }
  tt!(T2abdc20 X1 KT1); tt!(T2ca1990 X2 KT2); tt!(T2dff5c0 X7 KT3);
}
#[no_mangle] fn use_f4(x: F4, y: F1) { drop(x); drop(y) }
fn main() {}
mod sx { use super::*;
  use std::collections::HashMap; use std::hash::{BuildHasherDefault, DefaultHasher}; use std::cell::UnsafeCell; use std::time::Duration;
  type M<K, V> = HashMap<K, V, BuildHasherDefault<DefaultHasher>>;
  #[repr(C)] pub struct At<const P: usize, T, const Q: usize>([u64; P], T, [u64; Q]);
  #[repr(C, align(8))] pub struct Q8(bool, [u32; 1]);
  pub struct A97i<X> { m: At<0, M<[u64; 3], [u64; 3]>, 3>, w: At<1, UnsafeCell<X>, 0>, q: Q8, d: Duration }
  extern "Rust" { fn n115_15516f0(p: P); }
  pub struct Lk(Q8, U<4>);
  impl Drop for Lk { #[inline] fn drop(&mut self) { unsafe { n115_15516f0(self as *mut _ as P) } } }
  arcs!(Ac2 n115_2ee4040);
  macro_rules! sx { ($s:ident $x:ident $y:ident $k:ident) => {
    pub struct $s { a: Ac2, b: String, f: Lk, y1: $y, y2: $y, o: Option<A97i<$x>>, c0: Option<u64>, c1: Q8 }
    keep!($k $s);
  }; }
  leaf!(Y1, n115_2a931a0, l, (Q8, U<84>));
  leaf!(Y2, n115_2c820f0, l, (Q8, U<84>));
  leaf!(Y3, n115_5a39fb0, l, (Q8, U<84>));
  sx!(S2a9da10 X1 Y1 KS1); sx!(S2c8abe0 X2 Y2 KS2); sx!(S5a416b0 X5 Y3 KS3);
}
