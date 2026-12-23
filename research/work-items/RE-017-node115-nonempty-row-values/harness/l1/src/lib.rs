#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod l1_map;
pub mod rows;

#[inline(never)]
pub fn anchor_all() {
    rows::anchor();
}
