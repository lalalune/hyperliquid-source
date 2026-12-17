#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod err;
pub mod freeze;
pub mod ledger;
pub mod smallmap;
pub mod spend;
pub mod weight;

#[inline(never)]
pub fn anchor_all() {
    err::anchor();
    freeze::anchor();
    spend::anchor();
    weight::anchor();
}
