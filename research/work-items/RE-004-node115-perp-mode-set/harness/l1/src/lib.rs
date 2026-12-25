#![allow(dead_code)]

pub mod err;
pub mod mode;

#[inline(never)]
pub fn anchor_all() {
    err::anchor();
    mode::anchor();
}
