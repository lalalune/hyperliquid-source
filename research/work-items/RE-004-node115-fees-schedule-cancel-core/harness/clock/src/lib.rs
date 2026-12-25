//! Calendar sample plus a period, compiled in a crate of its own like the node's base crate.
#![forbid(unsafe_code)]
use chrono::{NaiveDateTime, TimeDelta};
use node115_base::time::Sample;
use std::time::Duration;

fn delta(period: Duration) -> TimeDelta {
    TimeDelta::nanoseconds(period.as_nanos().min(i64::MAX as u128) as i64)
}

/// The sum saturates at the last calendar second.
pub fn after(time: Sample, period: Duration) -> Sample {
    Sample(time.0.checked_add_signed(delta(period)).unwrap_or(NaiveDateTime::MAX))
}
