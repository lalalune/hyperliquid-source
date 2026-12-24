#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod fields;
pub mod glue;
pub mod names;
pub mod orders;
pub mod sweep;
pub mod times;

#[inline(never)]
pub fn anchor_all() {
    fields::anchor();
    glue::anchor();
    names::anchor();
    orders::anchor();
    sweep::anchor_sweep();
    times::anchor();
}
