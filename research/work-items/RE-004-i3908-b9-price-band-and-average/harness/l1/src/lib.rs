#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod average;
pub mod band;
pub mod convert;
pub mod leverage;
pub mod perp_meta;
pub mod qty;
pub mod smallmap;
pub mod spot_meta;

#[inline(never)]
pub fn anchor_all() {
    average::anchor();
    band::anchor();
    convert::anchor();
    leverage::anchor();
}
