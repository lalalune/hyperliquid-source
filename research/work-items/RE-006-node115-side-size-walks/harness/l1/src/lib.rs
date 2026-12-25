//! Independently authored reconstruction of a per-side size walk of node 115.
#![forbid(unsafe_code)]
#![allow(dead_code)]
pub mod side_sz;

/// Keep the reconstructed function alive through ThinLTO.
#[inline(never)]
pub fn anchor_all() {
    use std::hint::black_box as b;
    b(side_sz::walks as fn(&_, &_, &_, &_, &_, &_, &_, &_) -> _);
}
