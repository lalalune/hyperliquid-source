#![forbid(unsafe_code)]
//! Boundary crate for helpers that must live outside the matched crate: the
//! event reporter, which the target calls through the GOT, and the range limiter.
use std::hint::black_box;

/// Stub for the saturating-arithmetic reporter behind GOT slot `0x64e4ea8`.
#[inline(never)]
pub fn report_overflow(kind: u32, location: &'static std::panic::Location<'static>) {
    if black_box(false) {
        panic!();
    }
    black_box((kind, location));
}

/// Zero for a non-finite input, otherwise the input limited to `[lo, hi]`.
pub fn finite_clamp(x: f64, lo: f64, hi: f64) -> f64 {
    if !x.is_finite() {
        0.0
    } else if x < lo || x > hi {
        x.clamp(lo, hi)
    } else {
        x
    }
}
