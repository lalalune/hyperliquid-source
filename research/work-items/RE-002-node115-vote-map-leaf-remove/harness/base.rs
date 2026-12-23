//! Foundation stand-ins (MIT): the seconds conversion from src/node115-base/src/cadence.rs
//! and a global allocator that forwards like tikv-jemallocator (sized free, flags 0
//! for small alignments). The jemalloc symbols stay unresolved; nothing is executed.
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

