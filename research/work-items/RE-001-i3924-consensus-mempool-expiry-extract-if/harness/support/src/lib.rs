//! Helper crate (MIT): the saturating add that ThinLTO inlines across crates,
//! as in RE-010-node115-exchange-three-bodies, and add_seconds, which converts the
//! seconds inside the helper so the timestamp copy precedes the duration call.
use chrono::{NaiveDateTime, TimeDelta};

pub fn saturating_add(time: &NaiveDateTime, delta: TimeDelta) -> NaiveDateTime {
    time.checked_add_signed(delta).unwrap_or(NaiveDateTime::MAX)
}

pub fn add_seconds(time: &NaiveDateTime, secs: f64) -> NaiveDateTime {
    time.checked_add_signed(TimeDelta::nanoseconds(base::duration_from_seconds(secs).as_nanos().min(i64::MAX as u128) as i64)).unwrap_or(NaiveDateTime::MAX)
}
