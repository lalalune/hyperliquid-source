//! Call boundary outside the state crate; the body is a placeholder.
#![forbid(unsafe_code)]
use std::panic::Location;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// `0x4524e40`: records an arithmetic overflow and returns.
#[inline(never)]
pub fn overflow(kind: u8, at: &'static Location<'static>) {
    std::hint::black_box((kind, at));
}

/// Finite value inside the bounds. Outside the state crate the two comparisons are not merged into one of the absolute value.
pub fn finite_clamp(v: f64, min: f64, max: f64) -> f64 {
    if !v.is_finite() {
        0.0
    } else if v < min || v > max {
        v.clamp(min, max)
    } else {
        v
    }
}
