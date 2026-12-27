use chrono::{NaiveDateTime, TimeDelta};
pub type Time = NaiveDateTime;

/// Milliseconds since 1970, zero for earlier times.
pub fn ms(t: Time) -> u64 {
    t.and_utc().timestamp_millis().max(0) as u64
}

/// Whole nanoseconds up to `i64::MAX`; the latest representable time when the date overflows. The conversion stands
/// inside the call: `time` is copied before the seconds are converted.
pub fn add_seconds(time: &Time, secs: f64) -> Time {
    time.checked_add_signed(TimeDelta::nanoseconds(base::duration_from_seconds(secs).as_nanos().min(i64::MAX as u128) as i64))
        .unwrap_or(NaiveDateTime::MAX)
}

pub fn seconds_since(later: &Time, earlier: &Time) -> f64 {
    let d = later.signed_duration_since(*earlier);
    (d.num_seconds() as f64 + d.subsec_nanos() as f64 / 1e9).max(0.)
}

/// The second time by value: the node loads its nanoseconds before it needs them.
pub fn before(a: &Time, b: Time) -> bool {
    *a < b
}

pub fn clean(x: f64) -> f64 {
    if x.is_finite() && x >= 0. { x } else { 0. }
}

pub fn to_u64(x: f64) -> u64 {
    clean(x).clamp(0., u64::MAX as f64) as u64
}

pub use crate::total::total;
pub fn add(a: usize, b: usize) -> usize {
    let (next, overflow) = a.overflowing_add(b);
    if overflow { a.saturating_add(b) } else { next }
}
