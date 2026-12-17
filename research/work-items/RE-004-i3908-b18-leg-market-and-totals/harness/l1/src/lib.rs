#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod alert;
pub mod leg;
pub mod market;
pub mod meta;

#[inline(never)]
pub fn anchor_all() {
    alert::anchor();
    leg::anchor();
    market::anchor();
    meta::anchor();
}
