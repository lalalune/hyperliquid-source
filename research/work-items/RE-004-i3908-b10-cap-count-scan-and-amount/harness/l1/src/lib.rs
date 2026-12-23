#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod asset;
pub mod cap;
pub mod count;
pub mod perp_meta;
#[path = "qtys/mod.rs"]
pub mod qty;
pub mod scan;
pub mod smallmap;
pub mod spot_value;

#[inline(never)]
pub fn anchor_all() {
    cap::anchor();
    count::anchor();
    scan::anchor();
    spot_value::anchor();
}
