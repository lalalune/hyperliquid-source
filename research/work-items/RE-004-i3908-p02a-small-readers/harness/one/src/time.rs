#![forbid(unsafe_code)]
//! Saturating time arithmetic, defined outside the calling crate.

use std::time::Duration;

use chrono::{NaiveDateTime, TimeDelta};

/// Boundary for `0x15ed960` (seconds to a duration; body not claimed).
#[inline(never)]
pub fn duration_from_secs_f64(seconds: f64) -> Duration {
    std::hint::black_box(Duration::from_secs_f64(std::hint::black_box(seconds)))
}

pub fn saturating_add(time: &NaiveDateTime, delta: TimeDelta) -> NaiveDateTime {
    time.checked_add_signed(delta).unwrap_or(NaiveDateTime::MAX)
}

pub fn after_seconds(time: NaiveDateTime, seconds: f64) -> NaiveDateTime {
    let duration = duration_from_secs_f64(seconds);
    saturating_add(&time, TimeDelta::nanoseconds(i64::try_from(duration.as_nanos()).unwrap_or(i64::MAX)))
}
