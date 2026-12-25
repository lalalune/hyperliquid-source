//! Later times, clamped to the last one. MIT. Names are inferred.
use chrono::{NaiveDateTime, TimeDelta};
use node115_base::cadence::duration_from_seconds;

pub fn later(time: &NaiveDateTime, by: f64) -> NaiveDateTime {
    time.checked_add_signed(TimeDelta::nanoseconds(duration_from_seconds(by).as_nanos().try_into().unwrap_or(i64::MAX))).unwrap_or(NaiveDateTime::MAX)
}
/// The same on a copy. It is overwritten, not returned directly: #115 has the marker of a second slot.
pub fn after(mut time: NaiveDateTime, by: f64) -> NaiveDateTime {
    time = later(&time, by);
    time
}
