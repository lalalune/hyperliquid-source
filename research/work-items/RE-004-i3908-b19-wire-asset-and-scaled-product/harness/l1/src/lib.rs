#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod spot_meta;
pub mod dexes;
pub mod err;
pub mod meta;
pub mod product;
pub mod resolve;

#[inline(never)]
pub fn anchor_all() {
    err::anchor();
    meta::anchor();
    product::anchor();
    resolve::anchor();
}
