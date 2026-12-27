#[path = "../../../../../src/node115-base/src/cadence.rs"]
pub mod cadence;

use chrono::{NaiveDateTime, TimeDelta};
pub fn deadline(deploy: &NaiveDateTime, seconds: f64) -> NaiveDateTime {
    let interval = cadence::duration_from_seconds(seconds);
    let nanos = interval.as_nanos().min(i64::MAX as u128) as i64;
    let due = deploy.checked_add_signed(TimeDelta::nanoseconds(nanos));
    *due.as_ref().unwrap_or(&NaiveDateTime::MAX)
}
