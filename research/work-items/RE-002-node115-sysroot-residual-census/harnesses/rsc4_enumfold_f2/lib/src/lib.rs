#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]
//! Package enumfold (round 4): VecDeque<T>::clone, VecDeque<T>::extend(iter().cloned()) and
//! VecDeque<T>::extend(slice.iter().cloned()) over std-only element types (tuples, arrays, NonZero,
//! char, Option of tuples with a niche field) whose layout and per-field copy order were solved from
//! node #115's Cloned/Enumerate copy loops.
use std::cmp::Ordering;
use std::collections::VecDeque;
use std::hint::black_box as bb;
use std::num::NonZeroU64;

#[inline(never)]
pub fn dq_clone<T: Clone>(d: &VecDeque<T>) -> VecDeque<T> {
    d.clone()
}
#[inline(never)]
pub fn dq_ext<T: Clone>(d: &mut VecDeque<T>, s: &VecDeque<T>) {
    d.extend(s.iter().cloned())
}
#[inline(never)]
pub fn dq_exts<T: Clone>(d: &mut VecDeque<T>, s: &[T]) {
    d.extend(s.iter().cloned())
}
pub fn pin<T: Clone + 'static>() {
    bb(dq_clone::<T> as fn(&VecDeque<T>) -> VecDeque<T>);
    bb(<VecDeque<T> as Clone>::clone as fn(&VecDeque<T>) -> VecDeque<T>);
    bb(dq_ext::<T> as fn(&mut VecDeque<T>, &VecDeque<T>));
    bb(dq_exts::<T> as fn(&mut VecDeque<T>, &[T]));
}
#[inline(never)]
pub fn run_all(_n: usize) {
    pin::<(NonZeroU64, (char, Option<NonZeroU64>))>();
    pin::<(NonZeroU64, (u32, Option<NonZeroU64>))>();
    pin::<(NonZeroU64, char, Option<NonZeroU64>)>();
    pin::<(NonZeroU64, u32, Option<NonZeroU64>)>();
    pin::<(Option<NonZeroU64>, (char, NonZeroU64))>();
    pin::<(Option<NonZeroU64>, (char, Option<NonZeroU64>))>();
    pin::<(Option<NonZeroU64>, (char, f64))>();
    pin::<(Option<NonZeroU64>, (u32, NonZeroU64))>();
    pin::<(Option<NonZeroU64>, (u32, Option<NonZeroU64>))>();
    pin::<(Option<NonZeroU64>, (u32, f64))>();
    pin::<([u8; 20], [u64; 3])>();
    pin::<(char, ([u64; 3], bool))>();
    pin::<(char, ([u64; 3], char))>();
    pin::<(char, ([u64; 3], f64))>();
    pin::<(char, ([u64; 3], u16))>();
    pin::<(char, ([u64; 3], u64))>();
    pin::<(char, (bool, [u64; 3]))>();
    pin::<(char, (char, [u64; 3]))>();
    pin::<(char, (f64, [u64; 3]))>();
    pin::<(char, (u16, [u64; 3]))>();
    pin::<(char, (u64, [u64; 3]))>();
    pin::<(char, (Option<NonZeroU64>, bool))>();
    pin::<(char, (Option<NonZeroU64>, Option<bool>))>();
    pin::<(char, (Option<NonZeroU64>, u8))>();
    pin::<(u32, (Option<NonZeroU64>, bool))>();
    pin::<(u32, (Option<NonZeroU64>, Option<bool>))>();
    pin::<(u32, (Option<NonZeroU64>, u8))>();
    pin::<(u32, (f64, bool))>();
    pin::<(u32, (f64, Option<bool>))>();
    pin::<(u32, (f64, u8))>();
    pin::<(u32, (u64, bool))>();
    pin::<(Option<NonZeroU64>, NonZeroU64)>();
    pin::<([u8; 20], ([u64; 3], bool))>();
    pin::<([u8; 20], ([u64; 3], char))>();
    pin::<([u8; 20], ([u64; 3], f64))>();
    pin::<([u8; 20], ([u64; 3], u16))>();
    pin::<([u8; 20], ([u64; 3], u64))>();
    pin::<([u8; 20], (bool, [u64; 3]))>();
    pin::<([u8; 20], (char, [u64; 3]))>();
    pin::<([u8; 20], (f64, [u64; 3]))>();
    pin::<([u8; 20], (u16, [u64; 3]))>();
    pin::<([u8; 20], (u64, [u64; 3]))>();
    pin::<(([u64; 2], bool), (NonZeroU64, NonZeroU64))>();
    pin::<(([u64; 2], bool), (u64, NonZeroU64))>();
    pin::<(([u64; 2], u16), (NonZeroU64, NonZeroU64))>();
    pin::<(([u64; 2], u32), (NonZeroU64, NonZeroU64))>();
    pin::<(([u64; 2], u64), (NonZeroU64, NonZeroU64))>();
    pin::<(([u8; 20], bool), (NonZeroU64, NonZeroU64))>();
    pin::<(([u8; 20], u16), (NonZeroU64, NonZeroU64))>();
    pin::<(([u8; 20], u32), (NonZeroU64, NonZeroU64))>();
    pin::<([u64; 3], (NonZeroU64, NonZeroU64))>();
    pin::<([u64; 3], (Option<NonZeroU64>, NonZeroU64))>();
    pin::<(([u64; 2], bool), (NonZeroU64, bool))>();
    pin::<(([u64; 2], bool), (NonZeroU64, u8))>();
    pin::<(([u64; 2], bool), (u64, bool))>();
    pin::<(([u64; 2], bool), (u64, u8))>();
    pin::<(([u64; 2], u16), (NonZeroU64, bool))>();
    pin::<(([u64; 2], u16), (NonZeroU64, u8))>();
    pin::<(([u64; 2], u16), (u64, bool))>();
    pin::<(([u64; 2], u16), (u64, u8))>();
    pin::<(([u64; 2], u32), (NonZeroU64, bool))>();
    pin::<(([u64; 2], u32), (NonZeroU64, u8))>();
    pin::<([u64; 2], (Option<NonZeroU64>, Option<u64>))>();
    pin::<([u64; 2], Option<NonZeroU64>, Option<u64>)>();
    pin::<([u64; 2], u64, u64, NonZeroU64)>();
    pin::<([u64; 2], u64, u64, u64)>();
    pin::<(Option<NonZeroU64>, [u64; 2], Option<u64>)>();
    pin::<(u64, [u64; 2], u64, NonZeroU64)>();
    pin::<(u64, [u64; 2], u64, u64)>();
    pin::<(([u8; 32], [u8; 32]), ([u64; 2], [u8; 20]))>();
    pin::<(([u8; 32], [u8; 32]), ([u8; 20], [u64; 2]))>();
    pin::<(([u8; 32], [u8; 32]), ([u8; 20], [u8; 20]))>();
    pin::<(([u8; 32], [u8; 32]), ([u8; 32], u64))>();
    pin::<(([u8; 32], [u8; 32]), (u64, [u8; 32]))>();
    pin::<(f64, (f64, NonZeroU64))>();
    pin::<(f64, (f64, f64))>();
    pin::<(f64, (f64, u64))>();
    pin::<(f64, f64, NonZeroU64)>();
    pin::<(f64, f64, f64)>();
    pin::<(f64, f64, u64)>();
    pin::<(u32, [u64; 2], char)>();
    pin::<(u32, char, Option<u64>)>();
    pin::<(u64, (NonZeroU64, NonZeroU64))>();
    pin::<(u64, (NonZeroU64, f64))>();
}
