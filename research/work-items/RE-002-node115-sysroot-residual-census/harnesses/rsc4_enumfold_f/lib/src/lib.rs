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
    pin::<([u8; 20], bool)>();
    pin::<([u8; 20], u8)>();
    pin::<Option<([u8; 20], bool)>>();
    pin::<Option<([u8; 20], Option<bool>)>>();
    pin::<([u8; 20], Ordering)>();
    pin::<Option<([u8; 20], Ordering)>>();
    pin::<Option<([u8; 20], Option<Ordering>)>>();
    pin::<([u8; 20], NonZeroU64)>();
    pin::<([u8; 20], f64)>();
    pin::<([u8; 20], u64)>();
    pin::<Option<([u8; 20], NonZeroU64)>>();
    pin::<([u8; 20], (u16, u16))>();
    pin::<([u8; 20], char)>();
    pin::<([u8; 20], u16, u16)>();
    pin::<([u8; 20], u32)>();
    pin::<(u16, [u8; 20], u16)>();
    pin::<Option<([u8; 20], char)>>();
    pin::<([u8; 32], bool)>();
    pin::<([u8; 32], u8)>();
    pin::<Option<([u8; 32], bool)>>();
    pin::<Option<([u8; 32], Option<bool>)>>();
    pin::<Option<([u64; 2], [u64; 2], bool)>>();
    pin::<Option<([u64; 2], [u64; 2], Option<bool>)>>();
    pin::<([u8; 32], Ordering)>();
    pin::<Option<([u8; 32], Ordering)>>();
    pin::<Option<([u8; 32], Option<Ordering>)>>();
    pin::<([u64; 2], (char, char))>();
    pin::<([u64; 2], char, char)>();
    pin::<([u64; 2], NonZeroU64)>();
    pin::<([u64; 2], f64)>();
    pin::<(char, char, Option<u64>)>();
    pin::<(NonZeroU64, (NonZeroU64, NonZeroU64))>();
    pin::<(NonZeroU64, (NonZeroU64, f64))>();
    pin::<(NonZeroU64, (NonZeroU64, u64))>();
    pin::<(NonZeroU64, NonZeroU64, NonZeroU64)>();
    pin::<(NonZeroU64, NonZeroU64, f64)>();
    pin::<(NonZeroU64, NonZeroU64, u64)>();
    pin::<(NonZeroU64, Option<u64>)>();
    pin::<Option<([u8; 20], u8, bool)>>();
    pin::<Option<([u8; 20], u8, Option<bool>)>>();
    pin::<Option<(u8, [u8; 20], bool)>>();
    pin::<Option<(u8, [u8; 20], Option<bool>)>>();
    pin::<Option<([u8; 20], u8, Ordering)>>();
    pin::<Option<([u8; 20], u8, Option<Ordering>)>>();
    pin::<(NonZeroU64, (char, NonZeroU64))>();
    pin::<(NonZeroU64, (char, f64))>();
    pin::<(NonZeroU64, (char, u64))>();
    pin::<(NonZeroU64, (u32, NonZeroU64))>();
    pin::<(NonZeroU64, (u32, f64))>();
    pin::<(NonZeroU64, (u32, u64))>();
    pin::<(NonZeroU64, char, NonZeroU64)>();
    pin::<(NonZeroU64, char, f64)>();
    pin::<(NonZeroU64, char, u64)>();
    pin::<(NonZeroU64, u32, NonZeroU64)>();
    pin::<(NonZeroU64, u32, f64)>();
    pin::<(NonZeroU64, u32, u64)>();
    pin::<(char, (u16, u16))>();
    pin::<(char, char)>();
    pin::<(char, u16, u16)>();
    pin::<(u16, u16, char)>();
    pin::<(u16, u32, u16)>();
    pin::<(u32, (u16, u16))>();
    pin::<(u32, u16, u16)>();
    pin::<Option<(char, u16, u16)>>();
    pin::<Option<(u16, char, u16)>>();
    pin::<Option<(u16, u16, char)>>();
    pin::<(NonZeroU64, NonZeroU64)>();
    pin::<(f64, f64)>();
    pin::<(u16, u16)>();
    pin::<([u8; 20], [u8; 20])>();
    pin::<([u64; 2], ([u64; 2], [u8; 32]))>();
    pin::<([u64; 2], ([u8; 32], [u64; 2]))>();
    pin::<([u64; 2], [u64; 2], [u8; 32])>();
    pin::<([u8; 32], ([u64; 2], [u64; 2]))>();
    pin::<([u8; 32], ([u8; 20], f64))>();
    pin::<([u8; 32], ([u8; 20], u64))>();
    pin::<([u8; 32], (f64, [u8; 20]))>();
    pin::<([u8; 32], (u64, [u8; 20]))>();
    pin::<([u8; 32], [u64; 2], [u64; 2])>();
    pin::<([u8; 32], [u8; 32])>();
    pin::<([u64; 2], [u64; 2])>();
    pin::<([u64; 2], (NonZeroU64, Option<u64>))>();
    pin::<([u64; 2], u64, Option<u64>)>();
    pin::<(u64, [u64; 2], Option<u64>)>();
    pin::<([u8; 20], ([u64; 2], [u8; 32]))>();
    pin::<([u8; 20], ([u8; 32], [u64; 2]))>();
    pin::<([u8; 20], ([u64; 2], [u64; 2]))>();
    pin::<([u8; 20], ([u8; 20], f64))>();
    pin::<([u8; 20], ([u8; 20], u64))>();
    pin::<([u8; 20], (f64, [u8; 20]))>();
    pin::<([u8; 20], (u64, [u8; 20]))>();
    pin::<([u8; 20], ([u64; 2], bool))>();
    pin::<([u8; 20], ([u64; 2], char))>();
    pin::<([u8; 20], ([u64; 2], f64))>();
    pin::<([u8; 20], ([u64; 2], u16))>();
    pin::<([u8; 20], ([u64; 2], u64))>();
    pin::<([u8; 20], (bool, [u64; 2]))>();
    pin::<([u8; 20], (char, [u64; 2]))>();
    pin::<([u8; 20], (f64, [u64; 2]))>();
    pin::<([u8; 20], (u16, [u64; 2]))>();
    pin::<([u8; 20], (u64, [u64; 2]))>();
    pin::<([u8; 20], ([u8; 20], bool))>();
    pin::<([u8; 20], (bool, [u8; 20]))>();
    pin::<([u8; 20], (NonZeroU64, NonZeroU64))>();
    pin::<([u8; 20], (f64, f64))>();
    pin::<([u8; 20], (NonZeroU64, bool))>();
    pin::<([u8; 20], (NonZeroU64, Option<bool>))>();
    pin::<([u8; 20], (NonZeroU64, u8))>();
    pin::<([u8; 20], (f64, bool))>();
    pin::<([u8; 20], (f64, Option<bool>))>();
    pin::<([u8; 20], (f64, u8))>();
    pin::<([u8; 20], (u64, bool))>();
    pin::<([u8; 20], (u64, Option<bool>))>();
    pin::<([u8; 20], (u64, u8))>();
    pin::<(NonZeroU64, ([u8; 20], bool))>();
    pin::<(NonZeroU64, (bool, [u8; 20]))>();
    pin::<(f64, ([u8; 20], bool))>();
    pin::<(f64, (bool, [u8; 20]))>();
    pin::<(u64, ([u8; 20], bool))>();
    pin::<(u64, (bool, [u8; 20]))>();
    pin::<(NonZeroU64, ([u64; 2], bool))>();
    pin::<(NonZeroU64, ([u64; 2], char))>();
    pin::<(NonZeroU64, ([u64; 2], f64))>();
    pin::<(NonZeroU64, ([u64; 2], u16))>();
    pin::<(NonZeroU64, ([u64; 2], u64))>();
    pin::<(NonZeroU64, ([u8; 20], char))>();
    pin::<(NonZeroU64, (bool, [u64; 2]))>();
    pin::<(NonZeroU64, (char, [u64; 2]))>();
    pin::<(NonZeroU64, (char, [u8; 20]))>();
    pin::<(NonZeroU64, (f64, [u64; 2]))>();
    pin::<(NonZeroU64, (u16, [u64; 2]))>();
    pin::<(NonZeroU64, (u64, [u64; 2]))>();
    pin::<(NonZeroU64, ([u64; 2], [u8; 32]))>();
    pin::<(NonZeroU64, ([u8; 32], [u64; 2]))>();
    pin::<(f64, ([u64; 2], [u8; 32]))>();
    pin::<(f64, ([u8; 32], [u64; 2]))>();
    pin::<(u64, ([u64; 2], [u8; 32]))>();
    pin::<(u64, ([u8; 32], [u64; 2]))>();
    pin::<(NonZeroU64, ([u8; 32], [u8; 32]))>();
    pin::<(f64, ([u8; 32], [u8; 32]))>();
    pin::<(u64, ([u8; 32], [u8; 32]))>();
    pin::<(u32, ([u8; 20], f64))>();
    pin::<(char, ([u64; 2], [u64; 2]))>();
    pin::<(char, ([u8; 20], f64))>();
    pin::<(char, ([u8; 20], u64))>();
    pin::<(char, (f64, [u8; 20]))>();
    pin::<(char, (u64, [u8; 20]))>();
    pin::<(u32, ([u64; 2], [u64; 2]))>();
    pin::<(u32, ([u8; 20], u64))>();
    pin::<(u32, (f64, [u8; 20]))>();
    pin::<(u32, (u64, [u8; 20]))>();
    pin::<(u32, (NonZeroU64, NonZeroU64))>();
    pin::<(char, (NonZeroU64, NonZeroU64))>();
    pin::<(char, (f64, f64))>();
    pin::<(u32, (f64, f64))>();
    pin::<(char, (NonZeroU64, bool))>();
    pin::<(char, (NonZeroU64, Option<bool>))>();
    pin::<(char, (NonZeroU64, u8))>();
    pin::<(char, (f64, bool))>();
    pin::<(char, (f64, Option<bool>))>();
    pin::<(char, (f64, u8))>();
    pin::<(char, (u64, bool))>();
    pin::<(char, (u64, Option<bool>))>();
    pin::<(char, (u64, u8))>();
    pin::<(u32, (NonZeroU64, bool))>();
    pin::<(u32, (NonZeroU64, Option<bool>))>();
    pin::<(u32, (NonZeroU64, u8))>();
    pin::<Option<([u64; 2], u64, u64, bool)>>();
    pin::<(char, (NonZeroU64, u64))>();
}
