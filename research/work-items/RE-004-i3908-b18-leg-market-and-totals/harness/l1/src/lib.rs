#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod alert;
pub mod leg;
pub mod meta;
pub mod qtys;
pub mod spot_meta;

#[inline(never)]
pub fn anchor_all() {
    alert::anchor();
    leg::anchor();
    meta::anchor();
}
