#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod claim;
pub mod error;
pub mod events;
pub mod ledger;
pub mod names;
pub mod qtys;
pub mod spot_meta;
pub mod totals;

#[inline(never)]
pub fn anchor_all() {
    ledger::anchor();
    events::anchor();
    totals::anchor();
    claim::anchor();
}
