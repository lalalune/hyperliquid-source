use chrono::{NaiveDateTime, TimeDelta};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(pub NaiveDateTime);

#[inline(never)]
pub fn duration_from_seconds(seconds: f64) -> Duration {
    Duration::try_from_secs_f64(seconds).unwrap_or_else(|_| {
        let micros = (seconds * 1_000_000.0).round();
        let bounded = if !micros.is_finite() {
            0.0
        } else if micros < 0.0 || micros > u64::MAX as f64 {
            micros.clamp(0.0, u64::MAX as f64)
        } else {
            micros
        };
        Duration::from_micros(bounded as u64)
    })
}
impl std::ops::Add<Duration> for Time {
    type Output = Self;
    fn add(self, period: Duration) -> Self {
        let delta = TimeDelta::nanoseconds(period.as_nanos().min(i64::MAX as u128) as i64);
        Self(self.0.checked_add_signed(delta).unwrap_or(NaiveDateTime::MAX))
    }
}
impl Time {
    /// Seconds from `earlier` to `self`, zero when `earlier` is the later one.
    pub fn seconds_since(self, earlier: Self) -> f64 {
        let delta = self.0.signed_duration_since(earlier.0);
        crate::nonnegative((delta.num_seconds() as f64 + f64::from(delta.subsec_nanos()) / 1_000_000_000.0).max(0.0))
    }
}
