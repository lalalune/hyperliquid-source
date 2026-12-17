#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod err;
pub mod meta;
pub mod names;

#[inline(never)]
pub fn anchor_all() {
    err::anchor();
    names::anchor();
}
