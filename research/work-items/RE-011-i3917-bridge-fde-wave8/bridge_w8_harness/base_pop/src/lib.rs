#![forbid(unsafe_code)]
#![allow(dead_code)]

use chrono::NaiveDateTime;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(pub NaiveDateTime);

#[inline(never)]
pub fn duration_from_seconds(seconds: f64) -> Duration {
    Duration::try_from_secs_f64(seconds).unwrap_or(Duration::ZERO)
}

fn delta(period: Duration) -> chrono::TimeDelta {
    chrono::TimeDelta::nanoseconds(period.as_nanos().min(i64::MAX as u128) as i64)
}

impl std::ops::Add<f64> for Time {
    type Output = Self;

    fn add(self, seconds: f64) -> Self {
        Self(
            self.0
                .checked_add_signed(delta(duration_from_seconds(seconds)))
                .unwrap_or(NaiveDateTime::MAX),
        )
    }
}
