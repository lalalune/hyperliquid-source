//! Time and Unix-day conversion grounded in node #115 `base/src/time.rs` (`0x15027d0..0x15028e1`).

pub use chrono::NaiveDateTime;

use crate::cadence::duration_from_seconds;
use crate::limited_display::LimitedDisplay;
use chrono::Timelike;

/// Whole milliseconds since the Unix epoch, floored at zero (node #115 `0x1567990`).
pub fn unix_millis(time: &NaiveDateTime) -> u64 {
    time.and_utc().timestamp_millis().max(0) as u64
}

/// UTC wall-clock read delegated to Chrono at `0x1567a40`.
pub fn utc_now() -> NaiveDateTime {
    chrono::Utc::now().naive_utc()
}

/// UTC sample whose order is the calendar order and whose sum with a period of
/// seconds saturates at the last calendar second. The gate at `0x154ce40`
/// compares such a sum against the next sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample(pub NaiveDateTime);

/// The wide nanosecond count is capped at `i64::MAX` (`0x154ce95..0x154ceb8`).
fn delta(period: std::time::Duration) -> chrono::TimeDelta {
    chrono::TimeDelta::nanoseconds(period.as_nanos().min(i64::MAX as u128) as i64)
}

impl Ord for Sample {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.cmp(&other.0)
    }
}

impl PartialOrd for Sample {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl std::ops::Add<f64> for Sample {
    type Output = Self;

    fn add(self, seconds: f64) -> Self {
        // The receiver is copied at 0x154ce7a, before the conversion call.
        Self(
            self.0
                .checked_add_signed(delta(duration_from_seconds(seconds)))
                .unwrap_or(NaiveDateTime::MAX),
        )
    }
}

/// Absolute separation with the target's signed fractional-second conversion (`0x1567ba0`).
pub fn absolute_seconds(a: &NaiveDateTime, b: &NaiveDateTime) -> f64 {
    let delta = a.signed_duration_since(*b);
    let seconds = delta.num_seconds();
    let nanos = delta.subsec_nanos();
    let value = seconds as f64 + f64::from(nanos) / 1_000_000_000.0;
    if value.is_finite() { value.abs() } else { 0.0 }
}

pub const NANOS_PER_SEC: u64 = 1_000_000_000;
pub const SECS_PER_HOUR: u32 = 3_600;
pub const SECS_PER_DAY: u32 = 86_400;
/// Upper bound enforced by `base/src/time.rs:57` (`0x1567ad8`, `0xe1000 = 256 * 3600`).
pub const MAX_U8_HOUR_SECS: u32 = 256 * SECS_PER_HOUR;
/// Secondary day-window guard enforced at `0x1567af3` (`0x15f90 = 90_000 = 25 * 3600`).
pub const MAX_EXTENDED_DAY_SECS: u32 = 90_000;
/// Proleptic Gregorian day offset of 1970-01-01 embedded at `0x150285f` (`0xaf93b`).
pub const UNIX_EPOCH_DAYS: u32 = 719_163;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HourDecodeError {
    ExceedsU8HourRange,
    ExceedsExtendedDayWindow,
}

/// Reconstructs the `base/src/time.rs:57` (`0x1567ad0..0x1567b94`, 196 B) hour extraction
/// and dual range check (`secs < 0xe1000`, `hour = (secs / 3600) as u8`, `secs < 0x15f90`).
pub const fn hour_from_secs_of_day(secs: u32) -> Result<u8, HourDecodeError> {
    if secs >= MAX_U8_HOUR_SECS {
        return Err(HourDecodeError::ExceedsU8HourRange);
    }
    let hour = (secs / SECS_PER_HOUR) as u8;
    if secs >= MAX_EXTENDED_DAY_SECS {
        return Err(HourDecodeError::ExceedsExtendedDayWindow);
    }
    Ok(hour)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeDecodeError {
    NanosOutOfRange,
    SecsExceedsU32,
    DateOutOfRange,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackedDaySeconds {
    pub packed_date: u32,
    pub secs_of_day: u32,
}

/// Reconstructs the `0x15027d0..0x15028e1` Unix-seconds + nanoseconds to `(packed_date, secs_of_day)`
/// check and day-offset conversion via `node115_daycount_date`.
pub fn split_unix_day_seconds(secs: u64, nanos: u64) -> Result<PackedDaySeconds, TimeDecodeError> {
    if nanos >= NANOS_PER_SEC {
        return Err(TimeDecodeError::NanosOutOfRange);
    }
    if (secs >> 32) != 0 {
        return Err(TimeDecodeError::SecsExceedsU32);
    }
    let secs32 = secs as u32;
    let days = secs32 / SECS_PER_DAY;
    let secs_of_day = secs32 - days * SECS_PER_DAY;
    let ce_days = i32::try_from(
        days.checked_add(UNIX_EPOCH_DAYS)
            .ok_or(TimeDecodeError::DateOutOfRange)?,
    )
    .map_err(|_| TimeDecodeError::DateOutOfRange)?;
    let packed_date = node115_daycount_date::node115_date_from_ce_days(ce_days);
    if packed_date == 0 {
        return Err(TimeDecodeError::DateOutOfRange);
    }
    Ok(PackedDaySeconds {
        packed_date,
        secs_of_day,
    })
}

/// Construct a UTC calendar timestamp from unsigned milliseconds since the epoch.
pub fn from_unix_millis(ms: u64) -> anyhow::Result<NaiveDateTime> {
    let seconds = (ms / 1_000) as i64;
    let nanos = (ms % 1_000) as u32 * 1_000_000;
    match chrono::DateTime::from_timestamp(seconds, nanos) {
        Some(time) => Ok(time.naive_utc()),
        None => invalid_millis(&ms),
    }
}

#[cold]
#[inline(never)]
fn invalid_millis(ms: &u64) -> anyhow::Result<NaiveDateTime> {
    let message = LimitedDisplay(format_args!("from_unix_millis: out-of-range input {}", *ms));
    Err(anyhow::Error::msg(format!("{message}")))
}

/// Parse the complete input using the caller's calendar format (#115 0x1567800).
pub fn parse_calendar_time(input: &str, format: &str) -> anyhow::Result<NaiveDateTime> {
    Ok(NaiveDateTime::parse_from_str(input, format)?)
}

/// Return the calendar hour with the two checked conversions at #115 0x1567ad0.
pub fn calendar_hour(time: &NaiveDateTime) -> u8 {
    checked_hour(u8::try_from(time.hour()).unwrap()).unwrap()
}

fn checked_hour(hour: u8) -> anyhow::Result<u8> {
    anyhow::ensure!(hour <= 24, "hour out of range: {hour}");
    Ok(hour)
}

include!("time/modified.rs");

/// Convert a supplied Linux realtime reading into the three words consumed
/// at 0x4e3dfca. The UTC producer accepts seconds beyond the u32 day splitter.
/// Errors represent clock or calendar failures before rotation can run.
pub fn collector_stamp(
    seconds: i64,
    nanos: u64,
) -> Result<crate::latency_ema_projection::line::Stamp, crate::time_producer::Error> {
    let sample = crate::time_producer::from_clock_read(seconds, nanos)?;
    Ok([
        sample.date.packed as u32,
        sample.seconds_of_day,
        sample.nanoseconds,
    ])
}
