#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod error;
pub mod fee;
pub mod l1_map;
pub mod ledger;
pub mod spot_meta;

#[inline(never)]
pub fn anchor_all() {
    ledger::anchor();
    fee::anchor();
}
