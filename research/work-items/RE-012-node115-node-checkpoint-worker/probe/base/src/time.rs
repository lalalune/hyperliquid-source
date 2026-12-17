use std::time::Duration;

/// Stand-in for 0x15ed960.
#[inline(never)]
pub fn seconds(value: f64) -> Duration {
    Duration::from_secs_f64(value.max(0.0))
}
