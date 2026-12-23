#![forbid(unsafe_code)]
//! RE-007 harness: L1Map IterMut settle pass 0x4205de0.

pub mod iterm;

#[inline(never)]
pub fn anchor_all() {
    iterm::anchor();
}
