//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]
pub mod ledger;
pub mod names;
pub mod qtys;
pub mod release;
pub mod spot_meta;
pub mod totals;

/// Never inlined: a small function would be compiled in the driver crate.
#[inline(never)]
pub fn keep() {
    ledger::keep();
    totals::keep();
    std::hint::black_box(release::release_short as fn(_, _));
    std::hint::black_box(release::release_long as fn(_, _));
}
