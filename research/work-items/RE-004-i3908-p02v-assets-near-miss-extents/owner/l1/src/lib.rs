#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod spot_meta;
pub mod deploy;

#[inline(never)]
pub fn anchor_all() {
    deploy::anchor();
}
