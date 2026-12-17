//! Stand-ins for definitions the #115 dex_registry code imports from another crate (MIT).
#![forbid(unsafe_code)]
use chrono::{NaiveDateTime, TimeDelta};
use std::time::Duration;

/// Opaque stand-in for the f64-seconds to Duration helper at #115 0x15ed960 (GOT 0x64e0f70).
/// Only its signature matters here: f64 in xmm0, Duration returned in rax:edx.
#[inline(never)]
pub fn duration_from_secs_f64(secs: f64) -> Duration {
    std::hint::black_box(Duration::from_secs_f64(std::hint::black_box(secs)))
}

/// Advance a timestamp, stopping at the last representable instant.
/// Defined outside the calling crate so that ThinLTO inlines it (keeps the MAX fallback as memory operands).
pub fn saturating_add(time: &NaiveDateTime, delta: TimeDelta) -> NaiveDateTime {
    time.checked_add_signed(delta).unwrap_or(NaiveDateTime::MAX)
}
