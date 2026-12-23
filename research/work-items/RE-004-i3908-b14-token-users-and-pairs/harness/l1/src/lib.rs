#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod spot_meta;
pub mod freeze;
pub mod meta;
pub mod tokens;

#[inline(never)]
pub fn anchor_all() {
    freeze::anchor();
    tokens::anchor();
}
