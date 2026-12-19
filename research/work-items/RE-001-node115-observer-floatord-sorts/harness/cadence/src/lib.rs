//! duration_from_seconds, copied from src/node115-base/src/cadence.rs.
use std::time::Duration;

/// Conversion used by the cadence check at 0x154ce88. The fallback at
/// 0x15ed96e rounds to microseconds, rejects nonfinite products and bounds
/// finite products before the unsigned conversion.
#[must_use]
#[inline(never)]
pub fn duration_from_seconds(seconds: f64) -> Duration {
    Duration::try_from_secs_f64(seconds).unwrap_or_else(|_| {
        let micros = (seconds * 1_000_000.0).round();
        let bounded = if !micros.is_finite() {
            0.0
        } else if micros < 0.0 || micros > u64::MAX as f64 {
            micros.clamp(0.0, u64::MAX as f64)
        } else {
            micros
        };
        Duration::from_micros(bounded as u64)
    })
}
