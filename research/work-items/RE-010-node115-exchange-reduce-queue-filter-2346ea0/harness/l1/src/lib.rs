#![forbid(unsafe_code)]
//! RE-004 harness: signed-side collect closure 0x2427bc0.

pub mod fast;
pub mod sign;
pub mod sweep;

#[inline(never)]
pub fn anchor_all() {
    sign::anchor();
    sweep::anchor_sweep();
}
