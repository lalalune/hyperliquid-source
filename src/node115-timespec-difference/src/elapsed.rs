//! Sampled time conversion in the #115 caller at 0x15642f0.
use node115_timespec_difference::Timestamp;

/// A future start yields positive zero. Convert whole seconds before
/// adding fractional seconds to preserve the caller's rounding order.
/// Normalized timestamps cannot reach the caller's infinity sentinel.
pub fn elapsed_seconds(now: Timestamp, start: Timestamp) -> f64 {
    match now.difference(start) {
        Ok(duration) => duration.as_secs_f64(),
        Err(_) => 0.0,
    }
}
