//! Clock and saturating time addition. `Time` only names the pair of operations.
use chrono::{NaiveDateTime, TimeDelta, Utc};
use std::time::Duration;

#[inline(never)]
pub fn now() -> NaiveDateTime {
    Utc::now().naive_utc()
}

#[derive(Clone, Copy, PartialEq, PartialOrd)]
pub struct Time(pub NaiveDateTime);

/// Held at the largest time. Not `#[inline]`: it is inlined only by ThinLTO.
impl std::ops::Add<Duration> for Time {
    type Output = Time;
    fn add(self, wait: Duration) -> Time {
        let wait = TimeDelta::nanoseconds(i64::try_from(wait.as_nanos()).unwrap_or(i64::MAX));
        Time(self.0.checked_add_signed(wait).unwrap_or(NaiveDateTime::MAX))
    }
}
