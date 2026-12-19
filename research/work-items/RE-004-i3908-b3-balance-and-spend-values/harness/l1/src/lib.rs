#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod account;
pub mod map;
pub mod outcome;
pub mod qtys;
pub mod spot_meta;

#[inline(never)]
pub fn anchor_all() {
    account::anchor();
    outcome::anchor();
    spot_meta::anchor();
}
