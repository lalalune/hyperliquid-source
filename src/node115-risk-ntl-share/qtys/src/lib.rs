// SPDX-License-Identifier: MIT
//! Stand-in for the node #115 `qtys` conversion from a float notional to a signed
//! quantity. Upstream crate, not marked inline: ThinLTO inlines it into the caller.

/// Non-finite values become 0; finite values outside `[min, max]` are clamped.
/// The bounds are parameters: with literal bounds LLVM folds the two symmetric
/// compares into one `fabs` compare, which the target does not have.
pub fn clamp_finite(v: f64, min: f64, max: f64) -> f64 {
    if !v.is_finite() {
        0.0
    } else if v < min || v > max {
        v.clamp(min, max)
    } else {
        v
    }
}

/// `clamp_finite(v, -2^63, 2^63) as i64`.
pub fn ntl_i64_from_f64(v: f64) -> i64 {
    clamp_finite(v, i64::MIN as f64, i64::MAX as f64) as i64
}
