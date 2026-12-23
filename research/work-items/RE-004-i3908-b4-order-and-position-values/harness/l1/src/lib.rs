#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod asset;
pub mod assets;
pub mod closing;
pub mod err;
pub mod outcome;
pub mod perp_meta;
pub mod qty;
pub mod qtys;
pub mod spot_meta;
pub mod trigger;
pub mod volume;

#[inline(never)]
pub fn anchor_all() {
    assets::anchor();
    closing::anchor();
    err::anchor();
    outcome::anchor();
    trigger::anchor();
    volume::anchor();
}
