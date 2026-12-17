//! The `base` modules that the check crosses, kept in their own crate as in the node.
use chrono::NaiveDateTime;

#[path = "../../../RE-001-node115-foundation-ema-lookup/base/src/ema_tracker.rs"]
pub mod ema_tracker;
pub mod file_mod_time_tracker;
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
pub mod l1_map;
#[path = "../../../../../src/node115-base/src/limited_display.rs"]
pub mod limited_display;

/// Seconds with the derived ordering. The node's name is unknown.
#[derive(Clone, Copy, PartialEq, PartialOrd)]
pub struct Seconds(pub f64);

/// Replace a negative or non-finite value by zero. The node's name is unknown.
#[inline]
pub fn nonnegative(value: f64) -> f64 {
    if value.is_finite() && value >= 0. { value } else { 0. }
}

/// Time from `last` to `now`, never negative.
#[inline]
pub fn seconds_since(now: NaiveDateTime, last: NaiveDateTime) -> Seconds {
    let delta = now.signed_duration_since(last);
    let (whole, nanos) = (delta.num_seconds(), delta.subsec_nanos());
    let seconds = (whole as f64 + nanos as f64 / 1e9).max(0.);
    Seconds(if seconds.is_finite() { seconds } else { 0. })
}
