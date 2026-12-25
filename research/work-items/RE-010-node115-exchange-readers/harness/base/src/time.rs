//! Points in time, durations and the guard that lets work run once per time bucket.
use serde::{Deserialize as De, Deserializer};
use std::num::{NonZeroI32, NonZeroU64};

#[derive(De, Clone, Copy)] pub struct BucketGuard(BucketGuardInner);
#[derive(De, Clone, Copy)] pub struct BucketGuardInner { last_bucket: u64, bucket_millis: NonZeroU64 }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct DateTime { date: NonZeroI32, secs: u32, nanos: u32 }
/// 1970-01-01.
impl Default for DateTime { fn default() -> Self { DateTime { date: NonZeroI32::new(0xf6401a).unwrap(), secs: 0, nanos: 0 } } }
impl<'de> De<'de> for DateTime {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = u32::deserialize(d)?;
        Ok(DateTime { date: NonZeroI32::new(v as i32 | 1).unwrap(), secs: std::hint::black_box(v), nanos: v })
    }
}
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)] #[serde(rename = "Time")] pub struct InnerTime(DateTime);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)] pub struct Time(InnerTime);
pub const fn day(date: i32) -> Time { Time(InnerTime(DateTime { date: NonZeroI32::new(date).unwrap(), secs: 0, nanos: 0 })) }
impl Time {
    /// Milliseconds since 1970; earlier times count as zero.
    #[inline(never)]
    pub fn unix_millis(&self) -> u64 {
        let DateTime { date, secs, nanos } = self.0 .0;
        let year = (date.get() >> 13) as i64;
        let days = year * 1461 / 4 - year / 100 + year / 400 + ((date.get() >> 4) & 0x1ff) as i64;
        std::hint::black_box(((days * 86_400 + secs as i64) * 1_000 + (nanos / 1_000_000) as i64).max(0) as u64)
    }
}
/// Midnight of 1971-01-01, the start value of every bucket guard.
pub const FIRST_YEAR: Time = day(0xf6601b);
impl BucketGuard {
    pub fn new(bucket_millis: NonZeroU64) -> Self { BucketGuard(BucketGuardInner { last_bucket: FIRST_YEAR.unix_millis() / bucket_millis, bucket_millis }) }
}
#[derive(Clone, Copy, Default)] pub struct Duration(pub f64);
impl Duration { pub fn new(v: f64) -> Option<Self> { if (0.0..f64::INFINITY).contains(&v) { Some(Self(v)) } else { None } } }
/// Seconds: zero or a positive finite value.
impl<'de> De<'de> for Duration {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = f64::deserialize(d)?;
        Duration::new(v).ok_or_else(|| serde::de::Error::custom("invalid Duration"))
    }
}
