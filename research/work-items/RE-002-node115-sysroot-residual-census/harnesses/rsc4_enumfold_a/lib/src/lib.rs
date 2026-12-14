#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Package enumfold (round 4): VecDeque<T>::clone and VecDeque<T>::extend(iter().cloned()) over std-only
//! element types whose layout and per-field clone order are solved from node #115's copy loops:
//! Option<tuple> payloads with a bool niche (the clone reads the niche byte first, then the fields in declaration order).
use std::collections::VecDeque;
use std::hint::black_box as bb;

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
    pin::<Option<([u64; 2], u64, u64, bool)>>();
    pin::<(char, (std::num::NonZeroU64, u64))>();
}
