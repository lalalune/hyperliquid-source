//! Conversion of seconds, as in RE-001-node115-foundation-cadence (0x15ed960). A crate of its own, as the call goes
//! through the GOT in the node. MIT.
use std::time::Duration;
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

