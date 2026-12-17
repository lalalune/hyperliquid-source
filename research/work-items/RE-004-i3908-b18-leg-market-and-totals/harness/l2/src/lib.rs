#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod totals;

#[inline(never)]
pub fn anchor_all() {
    totals::anchor();
}
