//! Independently authored reconstruction of selected node #115 `fees` code:
//! the keyed fee/volume ledger rows and the map operations made on them.
#![forbid(unsafe_code)]
#![allow(dead_code)]
pub mod credit;
pub mod ledger;
pub mod qtys;
pub mod schedlab;
pub mod schedule;

#[inline(never)]
pub fn anchor_all() {
    ledger::anchor();
    credit::anchor();
    schedule::anchor();
    schedlab::anchor();
}
