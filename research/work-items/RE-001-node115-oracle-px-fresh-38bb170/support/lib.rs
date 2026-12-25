//! Helpers that node 115 keeps in other crates than the compared function (MIT).
#![forbid(unsafe_code)]
use chrono::{NaiveDateTime, TimeDelta};
use std::time::Duration;

/// Advance a timestamp, stopping at the last representable instant. ThinLTO inlines this
/// across the crate boundary; the same helper matches the exchange cooldown (RE-010-node115-exchange-three-bodies).
pub fn saturating_add(time: &NaiveDateTime, delta: TimeDelta) -> NaiveDateTime {
    time.checked_add_signed(delta).unwrap_or(NaiveDateTime::MAX)
}

/// Stand-in for the foundation seconds-to-Duration helper (node 115 0x15ed960, reached through the GOT).
/// Only its signature matters to the compared caller.
#[inline(never)]
pub fn duration_from_secs(secs: f64) -> Duration {
    if secs > 0.0 { Duration::from_nanos((secs * 1e9).round() as u64) } else { Duration::ZERO }
}
