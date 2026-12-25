#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod spot_meta;
pub mod dex_registry;
pub mod err;
pub mod meta;
pub mod names;
pub mod parse;

#[inline(never)]
pub fn anchor_all() {
    err::anchor();
    names::anchor();
    parse::anchor();
}
