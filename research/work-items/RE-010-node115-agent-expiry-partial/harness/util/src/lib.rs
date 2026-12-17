use std::time::Duration;

/// Stand-in for the external f64-seconds helper at 0x15ed960 (positive input: round to microseconds).
#[inline(never)]
pub fn duration_from_secs_f64(secs: f64) -> Duration {
    if secs > 0.0 {
        Duration::from_micros((secs * 1e6).round() as u64)
    } else {
        Duration::from_secs_f64(secs)
    }
}
