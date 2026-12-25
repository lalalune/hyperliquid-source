//! Clock helpers of another crate: link-time inlining keeps their form in the observer.
use chrono::{NaiveDateTime, TimeDelta, Utc};
use std::time::Duration;
#[inline(never)]
pub fn duration_from_seconds(seconds: f64) -> Duration {
    Duration::try_from_secs_f64(seconds).unwrap_or_else(|_| {
        let micros = (seconds * 1_000_000.0).round();
        let bounded = if !micros.is_finite() { 0.0 } else if micros < 0.0 || micros > u64::MAX as f64 { micros.clamp(0.0, u64::MAX as f64) } else { micros };
        Duration::from_micros(bounded as u64)
    })
}
pub fn utc_now() -> NaiveDateTime { Utc::now().naive_utc() }
fn delta(period: Duration) -> TimeDelta { TimeDelta::nanoseconds(period.as_nanos().min(i64::MAX as u128) as i64) }
/// Seconds added to a time, stopping at the last calendar time.
pub fn after(time: &NaiveDateTime, seconds: f64) -> NaiveDateTime {
    time.checked_add_signed(delta(duration_from_seconds(seconds))).unwrap_or(NaiveDateTime::MAX)
}
/// 0x1570f30
#[inline(never)]
pub fn deadline(start: &NaiveDateTime, seconds: f64) -> NaiveDateTime { after(start, seconds) }
/// Seconds from one time to another, never negative.
pub fn seconds_between(now: &NaiveDateTime, start: NaiveDateTime) -> f64 {
    let delta = now.signed_duration_since(start);
    let (seconds, nanos) = (delta.num_seconds(), delta.subsec_nanos());
    let value = (seconds as f64 + f64::from(nanos) / 1e9).max(0.0);
    if value.is_finite() { value } else { 0.0 }
}
