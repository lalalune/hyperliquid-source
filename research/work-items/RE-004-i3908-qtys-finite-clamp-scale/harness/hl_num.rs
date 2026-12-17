//! Numeric helpers. They sit in a crate of their own: with the helper in the caller crate, rustc inlines
//! it before LLVM runs and the two range tests fold into one test of the absolute value.

/// Limit v to [lo, hi]. NaN and the infinities give zero.
pub fn finite_clamp(v: f64, lo: f64, hi: f64) -> f64 {
    if !v.is_finite() {
        0.0
    } else if v < lo || v > hi {
        v.clamp(lo, hi)
    } else {
        v
    }
}
