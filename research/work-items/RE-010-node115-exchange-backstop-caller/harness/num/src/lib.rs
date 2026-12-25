// SPDX-License-Identifier: MIT
//! Float helpers in a crate of their own (see RE-004-i3908-qtys-finite-clamp-scale).

/// Limit `v` to `[lo, hi]`. NaN and the infinities give zero.
pub fn finite_clamp(v: f64, lo: f64, hi: f64) -> f64 {
    if !v.is_finite() {
        0.0
    } else if v < lo || v > hi {
        v.clamp(lo, hi)
    } else {
        v
    }
}

/// A fraction of one; anything else counts as one.
pub fn unit(v: f64) -> f64 {
    if !v.is_finite() || v < 0.0 || v > 1.0 {
        1.0
    } else {
        v
    }
}
