//! The two `base` modules that the lookup crosses, kept in their own crate as in the node.
pub mod ema_tracker;
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
pub mod l1_map;

/// Replace a negative or non-finite value by zero. The node's name is unknown.
#[inline]
pub fn nonnegative(value: f64) -> f64 {
    if value.is_finite() && value >= 0. { value } else { 0. }
}
