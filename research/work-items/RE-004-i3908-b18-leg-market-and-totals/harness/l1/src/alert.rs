#![forbid(unsafe_code)]
//! Report of a quantity overflow.

use std::hint::black_box;
use std::panic::Location;

/// Boundary for the GOT slot `0x64e4ea8` (`0x4524e40`, body not modelled).
#[inline(never)]
pub fn quantity_alert(kind: u32, location: &'static Location<'static>) {
    black_box((kind, location));
}

#[inline(never)]
pub fn anchor() {
    black_box(quantity_alert as fn(u32, &'static Location<'static>));
}
