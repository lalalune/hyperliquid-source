//! Helpers that the node keeps in other crates than the compared functions.
pub mod l1_map;
use chrono::{NaiveDateTime, TimeDelta};
use std::time::Duration;

/// Stand-in for 0x15ed960: only its signature matters.
#[inline(never)]
pub fn duration_from_seconds(seconds: f64) -> Duration {
    if seconds > 0.0 { Duration::from_nanos((seconds * 1e9).round() as u64) } else { Duration::ZERO }
}

pub fn add_seconds(time: &NaiveDateTime, seconds: f64) -> NaiveDateTime {
    time.checked_add_signed(TimeDelta::nanoseconds(duration_from_seconds(seconds).as_nanos().min(i64::MAX as u128) as i64))
        .unwrap_or(NaiveDateTime::MAX)
}
