#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod convert;
pub mod err;
pub mod excess;
pub mod insufficient;
pub mod qty;
pub mod rows;

#[inline(never)]
pub fn anchor_all() {
    convert::anchor();
    err::anchor();
    excess::anchor();
    insufficient::anchor();
    rows::anchor();
}
