//! Out-of-line pieces of the daily line writer (0x1546700, 0x1546000) and the bucket window, from
//! RE-012-i3911-rate-buckets-new-4784130 (report/src/lib.rs). The settings are the real `global_constants::STATIC_CONFIG`.
pub use node115_base::daily_liner::DailyLiner;
use node115_base::time::{NaiveDateTime, utc_now};
use std::{hint::black_box, num::NonZeroU64};
/// Takes only the stream name; home, clock and random word live inside.
#[inline(never)]
pub fn open_liner(name: &str) -> DailyLiner { DailyLiner::open(&global_constants::STATIC_CONFIG.cham_dir, name, utc_now, || black_box(0)) }
/// Takes the liner by value and reads the clock itself.
#[inline(never)]
pub fn into_hourly(liner: DailyLiner) -> DailyLiner {
    let now: NaiveDateTime = utc_now();
    liner.into_hourly(&now)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window { pub bucket_millis: NonZeroU64, pub last_bucket: u64 }
impl Window {
    /// Caps `seconds` at two days, scales to milliseconds and counts the buckets of one year.
    pub fn new(seconds: u64) -> Self {
        let bucket_millis = NonZeroU64::new(seconds.min(0x2a300) * 1_000).unwrap();
        Window { bucket_millis, last_bucket: 0x757b12c00 / bucket_millis }
    }
}
