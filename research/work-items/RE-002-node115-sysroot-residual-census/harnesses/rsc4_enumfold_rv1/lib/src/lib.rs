#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]
//! Package enumfold (round 4, reviewer probe over element types with a [u32; 3] tail): `<VecDeque<T> as Clone>::clone`
//! over std-only element types (tuples, arrays, NonZero,
//! char, Option of tuples with a niche field) whose layout and per-field copy order were solved from
//! node #115's Cloned/Enumerate copy loops. Clone-only context: `<VecDeque<T> as Clone>::clone` is the
//! sole user of `spec_extend`, as in #115 where it is inlined into the clone.
use std::cmp::Ordering;
use std::collections::VecDeque;
use std::hint::black_box as bb;
use std::num::NonZeroU64;

pub fn pin<T: Clone + 'static>() {
    bb(<VecDeque<T> as Clone>::clone as fn(&VecDeque<T>) -> VecDeque<T>);
}
#[inline(never)]
pub fn run_all(_n: usize) {
    pin::<(NonZeroU64, [u32; 3])>();
    pin::<(u64, (u32, u32, u32))>();
    pin::<(Option<NonZeroU64>, [u32; 3])>();
    pin::<(u64, [u8; 12])>();
    pin::<(f64, [u32; 3])>();
    pin::<((u32, u32), [u32; 3])>();
    pin::<(NonZeroU64, (char, u32, u32))>();
    pin::<([u32; 2], (u32, u64))>();
    pin::<(NonZeroU64, (u32, [u32; 2]))>();
    pin::<((u64, [u64; 2]), (NonZeroU64, [u32; 3]))>();
    pin::<((u64, (u64, u64)), u64, (u32, u32, u32))>();
    pin::<((u64, [u64; 2], u64), [u32; 3])>();
    pin::<(([u64; 2], u64), u64, bool)>();
    pin::<(NonZeroU64, [u64; 2], f64, u64, [u32; 3])>();
}
