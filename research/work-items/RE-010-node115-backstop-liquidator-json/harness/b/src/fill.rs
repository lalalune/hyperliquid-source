//! Fillers: each module takes a codegen unit of its own and only moves the partition. No filler function is compared.
#![allow(unused)]
use std::hint::black_box as b;
macro_rules! ten { ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* } }
#[inline(never)] pub fn seed() -> u64 { b(3) }
pub mod g0 {
    #[inline(never)] fn a0(mut x: u64) -> u64 { ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }} ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }} ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }} ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }} ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }} ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }} ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }} ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }} ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }} ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }} x }
    #[inline(never)] fn a1(mut x: u64) -> u64 { ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }} ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }} ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }} ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }} ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }} ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }} ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }} ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }} ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }} ten!{ten!{ x = x.rotate_left(5) ^ super::seed(); }} x }
    pub fn run(mut x: u64) { x = a0(x); x = a1(x); std::hint::black_box(x); }
}
#[inline(never)] pub fn run(x: u64) { g0::run(x); }
