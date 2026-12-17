#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod average;
pub mod band;
pub mod convert;
pub mod leverage;
pub mod qty;
pub mod smallmap;

#[inline(never)]
pub fn anchor_all() {
    average::anchor();
    band::anchor();
    convert::anchor();
    leverage::anchor();
}
