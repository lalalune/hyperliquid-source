#![forbid(unsafe_code)]
use std::hint::black_box;
use std::panic::Location;

/// Cross-crate overflow reporting sink modeled on the GOT-dispatched overflow
/// event helper invoked by saturating Position arithmetic in node #115.
#[inline(never)]
#[track_caller]
pub fn report_overflow(kind: u8) {
    let loc = Location::caller();
    black_box((kind, loc));
}
