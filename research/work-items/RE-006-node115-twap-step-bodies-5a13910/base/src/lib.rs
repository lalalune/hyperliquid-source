//! The parts of the node's `base` crate that the TWAP step crosses.
#[path = "../../../../../src/node115-base/src/l1_map.rs"]
pub mod l1_map;
pub mod time;

/// Replace a negative or non-finite value by zero.
#[inline]
pub fn nonnegative(value: f64) -> f64 {
    if value.is_finite() && value >= 0.0 { value } else { 0.0 }
}
/// Whole part of a count, limited to the range of `u64`.
pub fn whole(value: f64) -> u64 {
    value.clamp(0.0, u64::MAX as f64) as u64
}
