#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod ledger;
pub mod names;
pub mod qtys;
pub mod removal;
pub mod spot_meta;
pub mod totals;
pub mod volume;

#[inline(never)]
pub fn anchor_all() {
    ledger::anchor();
    totals::anchor();
    volume::anchor();
    removal::anchor();
}
