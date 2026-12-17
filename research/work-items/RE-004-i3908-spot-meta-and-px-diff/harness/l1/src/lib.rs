#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod err;
pub mod map;
pub mod px_diff;
pub mod spot_meta;

#[inline(never)]
pub fn anchor_all() {
    err::anchor();
    spot_meta::anchor();
    px_diff::anchor();
}
