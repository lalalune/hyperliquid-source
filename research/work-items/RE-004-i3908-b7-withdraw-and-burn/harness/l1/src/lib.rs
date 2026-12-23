#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod burn;
pub mod err;
pub mod ledger;
pub mod names;
pub mod qtys;
pub mod spot_meta;
pub mod totals;
pub mod withdraw;

#[inline(never)]
pub fn anchor_all() {
    burn::anchor();
    ledger::anchor();
    totals::anchor();
    withdraw::anchor();
    err::anchor();
}
