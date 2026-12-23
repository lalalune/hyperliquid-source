#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod spot_meta;
pub mod apply;
pub mod err;
pub mod flagmap;
pub mod flags;
pub mod meta;

#[inline(never)]
pub fn anchor_all() {
    err::anchor();
    flags::anchor();
}
