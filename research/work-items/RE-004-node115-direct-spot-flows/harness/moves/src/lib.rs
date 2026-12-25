#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod claim;
pub mod dex_registry;
pub mod err;
pub mod moves;
pub mod qtys;
pub mod rows;
pub mod small_map;
pub mod spot_meta;
pub mod state;

#[inline(never)]
pub fn anchor_all() {
    claim::anchor();
    err::anchor();
    moves::anchor();
    rows::anchor();
    small_map::anchor();
    state::anchor();
}
