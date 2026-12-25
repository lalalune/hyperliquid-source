//! Ordered UTC samples and the interval gate.
use chrono::{NaiveDateTime, TimeDelta, Utc};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Sample(pub NaiveDateTime);
impl Ord for Sample {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering { self.0.cmp(&other.0) }
}
impl PartialOrd for Sample {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(other)) }
}
#[inline]
pub fn now() -> Sample { Sample(Utc::now().naive_utc()) }

#[inline(never)]
pub fn duration_from_seconds(seconds: f64) -> Duration {
    Duration::try_from_secs_f64(seconds).unwrap_or_else(|_| Duration::from_micros((seconds * 1e6).round() as u64))
}
fn delta(period: Duration) -> TimeDelta { TimeDelta::nanoseconds(period.as_nanos().min(i64::MAX as u128) as i64) }
impl std::ops::Add<f64> for Sample {
    type Output = Self;
    fn add(self, seconds: f64) -> Self {
        Self(self.0.checked_add_signed(delta(duration_from_seconds(seconds))).unwrap_or(NaiveDateTime::MAX))
    }
}
pub struct Cadence { pub interval: f64, pub last: Option<Sample> }
impl Cadence {
    #[inline]
    pub fn tick(&mut self, now: Sample) -> bool {
        let due = match self.last {
            None => true,
            Some(_) => passed(now, self.interval, self.last.unwrap()),
        };
        if due { self.last = Some(now); }
        due
    }
}
#[inline(always)]
fn passed(now: Sample, interval: f64, previous: Sample) -> bool { previous + interval < now }
