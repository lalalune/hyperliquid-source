#![forbid(unsafe_code)]
//! Package foldctx round 5 (d): a lone VecDeque<T>::clone function pointer in a crate built at codegen-units 3.
use std::collections::VecDeque;
use std::hint::black_box as bb;
use std::num::NonZeroU64;

#[inline(never)]
pub fn ctx_dqc<V: Clone + 'static>() {
    bb(<VecDeque<V> as Clone>::clone as fn(&VecDeque<V>) -> VecDeque<V>);
}

#[inline(never)]
pub fn run_all(_n: usize) {
    ctx_dqc::<([u8; 20], (NonZeroU64, NonZeroU64))>();
}
