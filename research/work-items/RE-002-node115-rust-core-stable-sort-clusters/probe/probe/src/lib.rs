#![allow(dead_code)]
use std::cell::Cell;
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
pub type Ad = [u8; 20];
pub type U256 = ruint::Uint<256, 4>;
#[derive(Clone, Copy)] #[repr(C)]
pub struct E<const A: usize, K, const B: usize> { a: [u64; A], k: K, b: [u64; B] }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Dt { d: i32, s: u32, f: u32 }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum I10 { A, B, C, D, E, F, G, H, I, J }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum M9 { In(I10), B, C, D, E, F, G, H, I }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum O3 { In(M9), B, C, D, E, F, G, H }
#[repr(C, u64)]
pub enum H5 { A([u64; 13], u64, [Cell<u64>; 27]), B([u64; 12], u64, [Cell<u64>; 28]), C([u64; 14], u64, [Cell<u64>; 26]), D([u64; 16], u64, [Cell<u64>; 24]), E([u64; 14], u64, [Cell<u64>; 26]) }
impl H5 { #[inline] fn n(&self) -> u64 { match self { H5::A(_, n, _) => *n, H5::B(_, n, _) => *n, H5::C(_, n, _) => *n, H5::D(_, n, _) => *n, H5::E(_, n, _) => *n } } }
pub struct Act<const N: usize>([u64; N]);
impl<const N: usize> Act<N> { fn c(&self, o: &Act<N>) -> Ordering { for i in 0..N { if self.0[i] != o.0[i] { return self.0[i].cmp(&o.0[i]) } } Ordering::Equal } }
impl<const N: usize> PartialEq for Act<N> { fn eq(&self, o: &Act<N>) -> bool { self.0 == o.0 } }
impl<const N: usize> Eq for Act<N> {}
impl<const N: usize> PartialOrd for Act<N> { fn partial_cmp(&self, o: &Act<N>) -> Option<Ordering> { Some(self.c(o)) } #[inline(never)] fn lt(&self, o: &Act<N>) -> bool { self.c(o) == Ordering::Less } }
impl<const N: usize> Ord for Act<N> { fn cmp(&self, o: &Act<N>) -> Ordering { self.c(o) } }
macro_rules! fl { ($($n:ident |$b:ident| $e:expr;)*) => { $(
#[derive(Clone, Copy)] pub struct $n(pub f64);
impl $n { #[inline] pub fn k(&self) -> u64 { let $b = self.0.to_bits(); $e } }
impl PartialEq for $n { #[inline] fn eq(&self, o: &Self) -> bool { self.k() == o.k() } }
impl Eq for $n {}
impl PartialOrd for $n { #[inline] fn partial_cmp(&self, o: &Self) -> Option<Ordering> { Some(self.cmp(o)) } }
impl Ord for $n { #[inline] fn cmp(&self, o: &Self) -> Ordering { self.k().cmp(&o.k()) } }
)* } }
fl! {
 F |b| if b >> 63 == 1 { !b } else { b | 1 << 63 };
 G |b| if b >> 63 == 0 { b | 1 << 63 } else { !b };
 G2 |b| if (b as i64) < 0 { !b } else { b | 1 << 63 };
 G3 |b| if b & (1 << 63) != 0 { !b } else { b | (1 << 63) };
 G4 |b| if (b as i64) >= 0 { b | 1 << 63 } else { !b };
 G5 |b| if b & (1 << 63) == 0 { b ^ (1 << 63) } else { !b };
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum Rb { U, V(bool) }
pub struct Za { s: String, g: Cell<u64>, n: u64, r: [u64; 6] }
impl PartialEq for Za { #[inline] fn eq(&self, o: &Self) -> bool { self.n == o.n } }
impl Eq for Za {}
impl PartialOrd for Za { #[inline] fn partial_cmp(&self, o: &Self) -> Option<Ordering> { Some(self.cmp(o)) }
 #[inline] fn lt(&self, o: &Self) -> bool { (&self.s, &self.n) < (&o.s, &o.n) } }
impl Ord for Za { #[inline] fn cmp(&self, o: &Self) -> Ordering { (&self.s, self.n).cmp(&(&o.s, o.n)) } }
#[no_mangle] pub fn a56(v: &mut [E<5, u64, 1>]) { v.sort_by(|x, y| x.k.cmp(&y.k)) }
#[no_mangle] pub fn b168(v: &mut [E<9, u64, 11>]) { v.sort_by(|x, y| x.k.cmp(&y.k)) }
#[no_mangle] pub fn c224(v: &mut [E<26, u64, 1>]) { v.sort_by(|x, y| x.k.cmp(&y.k)) }
#[no_mangle] pub fn d168(v: &mut [E<14, [u64; 2], 5>]) { v.sort_by(|x, y| (x.k[1], x.k[0]).cmp(&(y.k[1], y.k[0]))) }
#[no_mangle] pub fn f64a(v: &mut [E<0, ([u8; 20], u64), 4>]) { v.sort_by(|x, y| x.k.cmp(&y.k)) }
#[no_mangle] pub fn g32(v: &mut [E<2, Option<u64>, 0>]) { v.sort_by(|x, y| x.k.unwrap_or(0).cmp(&y.k.unwrap_or(0))) }
#[no_mangle] pub fn i16(v: &mut [E<1, &'static Dt, 0>]) { v.sort_by(|x, y| x.k.cmp(y.k)) }
#[no_mangle] pub fn j64(v: &mut [E<6, Dt, 0>]) { v.sort_by_key(|x| x.k) }
#[no_mangle] pub fn k616(v: &mut [E<0, O3, 76>]) { v.sort_by(|x, y| x.k.cmp(&y.k)) }
#[no_mangle] pub fn l64(v: &mut [E<0, U256, 4>]) { v.sort_by(|x, y| x.k.cmp(&y.k)) }
#[no_mangle] pub fn m32(v: &mut [(G, Ad)]) { v.sort() }
#[no_mangle] pub fn n32(v: &mut [(G, Option<Ad>)]) { v.sort_by_key(|x| *x) }
#[no_mangle] pub fn o88(v: &mut [Za]) { v.sort() }
#[no_mangle] pub fn q112(v: &mut [E<0, ([u8; 32], u64, u64), 8>]) { v.sort_by(|x, y| x.k.cmp(&y.k)) }
#[no_mangle] pub fn r32(v: &mut [E<0, Rb, 3>]) { v.sort_by(|x, y| y.k.cmp(&x.k)) }
#[no_mangle] pub fn t72(v: &mut [E<8, u64, 0>]) { v.sort_by(|x, y| x.k.cmp(&y.k)) }
#[no_mangle] pub fn u32(v: &mut [(u64, Ad)]) { v.sort_by_key(|x| Reverse(*x)) }
#[no_mangle] pub fn h352(v: &mut [E<2, H5, 0>]) { v.sort_by_key(|x| Reverse(x.k.n())) }
#[no_mangle] pub fn e304(v: &mut [Act<38>]) { v.sort() }
#[inline(never)]
pub fn run_all() {
    black_box(a56 as fn(&mut [E<5, u64, 1>]));
    black_box(b168 as fn(&mut [E<9, u64, 11>]));
    black_box(c224 as fn(&mut [E<26, u64, 1>]));
    black_box(d168 as fn(&mut [E<14, [u64; 2], 5>]));
    black_box(f64a as fn(&mut [E<0, ([u8; 20], u64), 4>]));
    black_box(g32 as fn(&mut [E<2, Option<u64>, 0>]));
    black_box(i16 as fn(&mut [E<1, &'static Dt, 0>]));
    black_box(j64 as fn(&mut [E<6, Dt, 0>]));
    black_box(k616 as fn(&mut [E<0, O3, 76>]));
    black_box(l64 as fn(&mut [E<0, U256, 4>]));
    black_box(m32 as fn(&mut [(G, Ad)]));
    black_box(n32 as fn(&mut [(G, Option<Ad>)]));
    black_box(o88 as fn(&mut [Za]));
    black_box(q112 as fn(&mut [E<0, ([u8; 32], u64, u64), 8>]));
    black_box(r32 as fn(&mut [E<0, Rb, 3>]));
    black_box(t72 as fn(&mut [E<8, u64, 0>]));
    black_box(u32 as fn(&mut [(u64, Ad)]));
    black_box(h352 as fn(&mut [E<2, H5, 0>]));
    black_box(e304 as fn(&mut [Act<38>]));
}

macro_rules! ten { ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* } }
macro_rules! st { ($a:ident) => { $a[0] = $a[1].wrapping_mul(3).rotate_left(5) ^ $a[2]; } }
/// Straight-line code whose only purpose is its rustc size estimate (codegen-unit merging).
#[cfg(feature = "merged")]
pub mod ballast0 { #[inline(never)] pub fn b(a: &mut [u64; 7]) { ten! { ten! { ten! { st!(a); } } } ten! { ten! { st!(a); } } ten! { ten! { st!(a); } } ten! { ten! { st!(a); } } ten! { ten! { st!(a); } }  } }
#[cfg(feature = "merged")]
pub mod ballast1 { #[inline(never)] pub fn b(a: &mut [u64; 7]) { ten! { ten! { ten! { st!(a); } } } ten! { ten! { ten! { st!(a); } } } ten! { ten! { st!(a); } }  } }
