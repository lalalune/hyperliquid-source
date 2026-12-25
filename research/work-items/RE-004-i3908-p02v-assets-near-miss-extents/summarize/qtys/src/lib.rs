#![forbid(unsafe_code)]
//! Stand-in for the external quantity-alert hook (called through the GOT in node 115).
use std::hint::black_box;
use std::panic::Location;

#[inline(never)]
pub fn quantity_alert(kind: u32, location: &'static Location<'static>) {
    black_box((kind, location));
}
