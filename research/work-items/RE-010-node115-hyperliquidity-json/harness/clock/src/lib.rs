// SPDX-License-Identifier: MIT
//! A date with a time of day, in a crate of its own as in the node.
#![forbid(unsafe_code)]
use std::num::NonZeroI32;

/// Year times 8192, day of the year times 16 and year flags, then seconds and nanoseconds.
pub struct Time { date: NonZeroI32, secs: u32, nanos: u32 }
impl Time {
    /// Midnight of the first day of 1971.
    pub const FIRST_YEAR: Self = Self { date: NonZeroI32::new(1971 << 13 | 1 << 4 | 0xb).unwrap(), secs: 0, nanos: 0 };
    /// Milliseconds since 1970; earlier times count as zero.
    #[inline(never)]
    pub fn unix_millis(&self) -> u64 {
        let year = i64::from(self.date.get() >> 13) - 1;
        let days = year * 365 + year / 4 - year / 100 + year / 400 + i64::from(self.date.get() >> 4 & 0x1ff) - 719_163;
        ((days * 86_400 + i64::from(self.secs)) * 1_000 + i64::from(self.nanos / 1_000_000)).max(0).cast_unsigned()
    }
}
