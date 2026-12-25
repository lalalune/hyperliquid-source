//! Two users of the whole struct, so that its drop code is a function of its own.
use crate::types::Whole;
use std::hint::black_box;

pub fn keep(w: Whole) {
    black_box(&w);
}
pub fn keep2(w: Whole, n: &mut u64) {
    *n += 1;
    black_box(&w);
}
