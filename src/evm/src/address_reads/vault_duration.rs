//! Node #115 duration conversion at 0x15ed960, called on a vault user hit.
use std::time::Duration;

/// Seconds from payload +120. Valid seconds retain nanosecond precision.
/// Failed conversions retry in rounded microseconds, clearing nonfinite
/// results before saturating the unsigned count.
pub fn vault_duration(seconds: f64) -> Duration {
    Duration::try_from_secs_f64(seconds).unwrap_or_else(|_| {
        let micros = (seconds * 1_000_000.0).round();
        let value = if !micros.is_finite() {
            0.0
        } else if micros < 0.0 || micros > u64::MAX as f64 {
            micros.clamp(0.0, u64::MAX as f64)
        } else {
            micros
        };
        Duration::from_micros(value as u64)
    })
}
