#![forbid(unsafe_code)]
use chrono::NaiveDateTime;
use core::num::NonZeroU64;
pub struct Bucket {
    interval_ms: NonZeroU64,
    last_bucket: u64,
}
impl Bucket {
    pub fn reset(&mut self, interval_ms: NonZeroU64, clock: &NaiveDateTime) {
        let millis = clock.and_utc().timestamp_millis().max(0) as u64;
        self.last_bucket = millis / interval_ms;
        self.interval_ms = interval_ms;
    }
}
