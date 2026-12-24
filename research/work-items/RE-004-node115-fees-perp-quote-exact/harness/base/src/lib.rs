// SPDX-License-Identifier: MIT
//! Helpers that the node keeps in a crate below the fee code.
#![forbid(unsafe_code)]
use std::panic::Location;

/// Nonfinite values become zero, everything else is limited to `[low, high]`.
pub fn finite_clamp(x: f64, low: f64, high: f64) -> f64 {
    if !x.is_finite() {
        0.0
    } else if x < low || x > high {
        x.clamp(low, high)
    } else {
        x
    }
}

/// Short stand-in for the returning overflow reporter at 0x4524e40.
#[inline(never)]
pub fn report_overflow(kind: u32, at: &'static Location<'static>) {
    eprintln!("overflow {kind} at {at}");
}
