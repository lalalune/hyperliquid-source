//! Types, one parallel visitor and filler of a crate below the harness.
use indexmap::IndexMap;
use rayon::prelude::*;
use std::hint::black_box;

macro_rules! x4 {
    ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* };
}
macro_rules! x8 {
    ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* };
}
/// A body that is too long to be inlined; it stands for a visitor that is not modelled.
#[macro_export]
macro_rules! long {
    (four $($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* };
    (sixteen $($t:tt)*) => { $crate::long!(four $($t)* $($t)* $($t)* $($t)*) };
    ($($e:expr),*) => { $crate::long!(sixteen $({ ::std::hint::black_box($e); })*) };
}
/// Filler: a long body that compiles to nothing. Every codegen unit that calls it gets its own copy, so it adds weight to that
/// unit when rustc merges the smallest units.
#[inline]
pub fn weight<const N: u64>(x: u64) -> u64 {
    let mut x = x;
    x8! { x8! { x8! { x8! { x8! { x ^= N; } } } } }
    x
}

pub type User = [u8; 20];
pub type Mark = [u64; 12];
pub type Keyed = [u64; 15];
/// 0x510 bytes with an index map of 0x98-byte entries at +0x60.
#[repr(C)]
pub struct Outer {
    pub mark: Mark,
    pub map: IndexMap<User, Keyed>,
    pub tail: [u64; 141],
}
const _: () = assert!(size_of::<Outer>() == 0x510);

pub fn mark_keyed(map: &mut IndexMap<User, Keyed>, mark: &Mark) {
    map.par_iter_mut().for_each(|(k, v)| {
        x4! { x4! { x4! { black_box((k, &mut *v, &mark[0])); } } }
    })
}
