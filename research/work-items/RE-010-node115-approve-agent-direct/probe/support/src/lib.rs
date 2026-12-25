//! Helper crate (MIT): add_seconds as in RE-001-i3917-bridge-retain-predicates/probe/support.
use chrono::{NaiveDateTime, TimeDelta};


pub fn add_seconds(time: &NaiveDateTime, secs: f64) -> NaiveDateTime {
    time.checked_add_signed(TimeDelta::nanoseconds(base::duration_from_seconds(secs).as_nanos().min(i64::MAX as u128) as i64)).unwrap_or(NaiveDateTime::MAX)
}
