#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod asset;
pub mod err;
pub mod map;
pub mod perp_meta;
pub mod quote_rule;
pub mod spot_meta;

#[inline(never)]
pub fn anchor_all() {
    err::anchor();
    perp_meta::anchor();
    spot_meta::anchor();
}
