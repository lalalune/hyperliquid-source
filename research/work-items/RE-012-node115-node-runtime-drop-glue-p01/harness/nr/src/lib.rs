#![allow(dead_code, unused)]
pub(crate) use dep::*;
pub(crate) use std::any::Any;
pub(crate) use std::collections::*;
pub(crate) use std::hint::black_box;
pub(crate) use std::num::*;
pub(crate) use std::ptr::drop_in_place;
pub(crate) use std::sync::*;
pub(crate) use tags::*;
mod tags;
mod base;
pub(crate) use base::*;
// MODS
mod b31;
mod c137;
mod c33;
mod d36;
mod e42;
mod f62;
mod k109;
mod o187;
mod q193;
mod r291;
mod r291b;
// END
#[inline(never)]
pub(crate) fn pin<T: ?Sized>() -> usize { black_box(drop_in_place::<T> as *const () as usize) }
macro_rules! pins { ($($t:ty),* $(,)?) => { pub fn go() -> usize { let mut k = 0; $( k ^= pin::<$t>(); )* k } } }
pub(crate) use pins;

pub fn run() {
    exercise(black_box(true));
    let mut k = 0;
    // CALL
    k ^= b31::go();
    k ^= c137::go();
    k ^= c33::go();
    k ^= d36::go();
    k ^= e42::go();
    k ^= f62::go();
    k ^= k109::go();
    k ^= o187::go();
    k ^= q193::go();
    k ^= r291::go();
    k ^= r291b::go();
    // DONE
    black_box(k);
}
