//! Milliseconds of a time and of a number of seconds. MIT.
use chrono::NaiveDateTime;
pub type Time = NaiveDateTime;
pub fn ms(t: &Time) -> u64 { t.and_utc().timestamp_millis().max(0) as u64 }
pub fn dur_ms(s: f64) -> u64 { clean_u64((s * 1000.0).round()) }
#[must_use]
pub fn clean_u64(x: f64) -> u64 { let b = if !x.is_finite() { 0.0 } else if x < 0.0 || x > u64::MAX as f64 { x.clamp(0.0, u64::MAX as f64) } else { x }; b as u64 }
