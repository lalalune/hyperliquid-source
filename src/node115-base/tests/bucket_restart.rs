//! `BucketGuard::restart` (node 115 0x469b7e0) and `time::unix_millis` (0x1567990).
use chrono::{NaiveDate, NaiveDateTime};
use core::num::NonZeroU64;
use node115_base::bucket_guard::BucketGuard;
use node115_base::time::unix_millis;

fn at(y: i32, m: u32, d: u32, h: u32, mi: u32, s: u32, nanos: u32) -> NaiveDateTime {
    NaiveDate::from_ymd_opt(y, m, d).unwrap().and_hms_nano_opt(h, mi, s, nanos).unwrap()
}

fn step(ms: u64) -> NonZeroU64 {
    NonZeroU64::new(ms).unwrap()
}

#[test]
fn restart_stores_floor_quotient_then_period() {
    let mut guard = BucketGuard { bucket_millis: 7, last_bucket: 99 };
    guard.restart(step(60_000), &at(1970, 1, 1, 0, 2, 59, 999_999_999));
    assert_eq!(guard, BucketGuard { bucket_millis: 60_000, last_bucket: 2 });
}

#[test]
fn pre_epoch_clock_clamps_to_bucket_zero() {
    let mut guard = BucketGuard::new(1);
    guard.restart(step(1), &at(1969, 12, 31, 23, 59, 59, 999_000_000));
    assert_eq!(guard.last_bucket, 0);
    assert_eq!(unix_millis(&at(-262_143, 1, 1, 0, 0, 0, 0)), 0);
}

#[test]
fn leap_fraction_and_far_dates_keep_whole_milliseconds() {
    assert_eq!(unix_millis(&at(1970, 1, 1, 0, 0, 59, 1_999_999_999)), 60_999);
    let far = at(262_142, 12, 31, 23, 59, 59, 999_999_999);
    assert_eq!(unix_millis(&far), far.and_utc().timestamp_millis() as u64);
    let mut guard = BucketGuard::new(0);
    guard.restart(step(u64::MAX), &far);
    assert_eq!(guard, BucketGuard { bucket_millis: u64::MAX, last_bucket: 0 });
}
