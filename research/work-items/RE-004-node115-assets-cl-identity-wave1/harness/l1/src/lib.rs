//! Independently authored reconstruction of selected node #115 `assets` functions.
#![forbid(unsafe_code)]
#![allow(dead_code)]
pub mod meta;
pub mod perp_names;
pub mod queues;
pub mod wire_px;
mod err;

#[inline(never)]
pub fn anchor_all() {
    perp_names::anchor();
    wire_px::anchor();
    queues::anchor();
}
