// SPDX-License-Identifier: MIT
//! RE-006 #3915, node 115: date and time with the layout and the day arithmetic of chrono 0.4.38 `NaiveDateTime`
//! (MIT OR Apache-2.0, src/naive/date/mod.rs and src/datetime/mod.rs), reduced to the millisecond timestamp.
use std::num::NonZeroI32;

/// Year << 13 | ordinal << 4 | year flags; never zero.
#[derive(Clone, Copy)]
pub struct Date(pub NonZeroI32);
#[derive(Clone, Copy)]
pub struct Clock { pub secs: u32, pub frac: u32 }
#[derive(Clone, Copy)]
pub struct DateTime { pub date: Date, pub time: Clock }

impl Date {
    #[inline]
    const fn year(&self) -> i32 { self.0.get() >> 13 }
    #[inline]
    const fn ordinal(&self) -> u32 { ((self.0.get() & 0x1ff0) >> 4) as u32 }
    /// Days in the proleptic Gregorian calendar; January 1 of year 1 is day 1.
    pub const fn days(&self) -> i32 {
        let mut year = self.year() - 1;
        let mut days = 0;
        if year < 0 {
            let cycles = 1 + (-year) / 400;
            year += cycles * 400;
            days -= cycles * 146_097;
        }
        let centuries = year / 100;
        days += ((year * 1461) >> 2) - centuries + (centuries >> 2);
        days + self.ordinal() as i32
    }
}

impl DateTime {
    #[inline]
    pub const fn seconds(&self) -> i64 {
        let day = self.date.days() as i64;
        let secs = self.time.secs as i64;
        (day - 719_163) * 86_400 + secs
    }
    #[inline]
    pub const fn millis(&self) -> i64 {
        let ms = self.seconds() * 1000;
        ms + (self.time.frac / 1_000_000) as i64
    }
}
