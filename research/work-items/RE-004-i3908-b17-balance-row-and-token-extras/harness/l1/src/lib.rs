#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod spot_meta;
pub mod balance;
pub mod extras;
pub mod meta;

#[inline(never)]
pub fn anchor_all() {
    balance::anchor();
    extras::anchor();
    meta::anchor();
}
