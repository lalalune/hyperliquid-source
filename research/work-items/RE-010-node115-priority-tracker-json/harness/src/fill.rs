//! Fillers and ballast: they only move the partition into codegen units. No filler function is compared.
#![allow(unused)]
use std::hint::black_box as b;
macro_rules! ten { ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* } }
#[inline(never)] pub fn seed() -> u64 { b(3) }
macro_rules! ballast { ($($f:ident)*) => { $( #[inline(never)] fn $f(mut x: u64) -> u64 { ten!{ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }}} x } )* pub fn run(mut x: u64) { $( x = $f(x); )* std::hint::black_box(x); } } }
#[cfg(g0)] mod g0 { ballast!(a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 a11 a12 a13 a14 a15 a16 a17 a18 a19); }
#[cfg(g1)] mod g1 { ballast!(a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 a11 a12 a13 a14 a15 a16 a17 a18 a19); }
#[inline(never)] pub fn run(x: u64) {       #[cfg(g0)] g0::run(x); #[cfg(g1)] g1::run(x); }
