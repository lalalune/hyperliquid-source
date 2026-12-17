#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod meta;
pub mod reward;

#[inline(never)]
pub fn anchor_all() {
    reward::anchor();
}
