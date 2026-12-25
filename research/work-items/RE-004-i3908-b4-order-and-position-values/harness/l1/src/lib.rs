#![forbid(unsafe_code)]
#![allow(dead_code)]
#![allow(private_interfaces)]

pub mod asset;
pub mod assets;
pub mod book;
pub mod closing;
pub mod err;
pub mod gate;
pub mod outcome;
pub mod perm;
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
    gate::anchor();
    outcome::anchor();
    trigger::anchor();
    volume::anchor();
}
