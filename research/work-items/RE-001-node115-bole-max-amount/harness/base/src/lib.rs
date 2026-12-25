#![forbid(unsafe_code)]
pub mod l1_map;
use std::hint::black_box;
use std::panic::Location;

/// GOT 0x64e4ea8 (0x4524e40); body not modelled.
#[inline(never)]
pub fn overflow_event(kind: u32, location: &'static Location<'static>) {
    black_box((kind, location));
}
