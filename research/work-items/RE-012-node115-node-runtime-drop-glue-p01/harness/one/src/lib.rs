#![allow(dead_code, unused)]
pub(crate) use dep::*;
pub(crate) use std::any::Any;
pub(crate) use std::collections::*;
pub(crate) use std::hint::black_box;
pub(crate) use std::num::*;
pub(crate) use std::ptr::drop_in_place;
pub(crate) use std::sync::*;
pub(crate) use tags::*;
#[path = "../../nr/src/tags.rs"]
mod tags;
#[path = "../../nr/src/base.rs"]
mod base;
pub(crate) use base::*;
// MODS
mod i102;
mod p188;
// END
#[inline(never)]
pub(crate) fn pin<T: ?Sized>() -> usize { black_box(drop_in_place::<T> as *const () as usize) }
macro_rules! pins { ($($t:ty),* $(,)?) => { pub fn go() -> usize { let mut k = 0; $( k ^= pin::<$t>(); )* k } } }
pub(crate) use pins;

pub fn run() {
    exercise(black_box(true));
    let mut k = 0;
    // CALL
    k ^= i102::go();
    k ^= p188::go();
    // DONE
    black_box(k);
}
