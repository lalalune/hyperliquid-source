//! Packed calendar operations shared by stake eligibility and the main oracle.

use std::time::Duration;

/// A validated date/time triple, ordered by signed date then unsigned time
/// words as at 0x2c59445 and 0x2c5927d.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExchangeTime {
    date: i32,
    seconds: u32,
    nanos: u32,
}

fn days_before_year(year: i32) -> i32 {
    let y = year - 1;
    365 * y + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400)
}

/// Day count of a packed date word; node115_date_from_ce_days inverts it.
pub(crate) fn ce_day(date: i32) -> i32 {
    days_before_year(date >> 13) + ((date >> 4) & 511)
}

impl From<dex_registry::disabled_record::Timestamp> for ExchangeTime {
    fn from(timestamp: dex_registry::disabled_record::Timestamp) -> Self {
        let (year, ordinal) = timestamp.date.year_ordinal();
        let day = days_before_year(year) + i32::from(ordinal);
        let (seconds, nanos) = timestamp.time.seconds_nanos();
        Self {
            date: l1_shared::daycount_date::node115_date_from_ce_days(day) as i32,
            seconds,
            nanos,
        }
    }
}

impl From<ExchangeTime> for dex_registry::disabled_record::Timestamp {
    fn from(clock: ExchangeTime) -> Self {
        use dex_registry::disabled_record::{Date, Time};
        Self {
            date: Date::new(clock.date >> 13, ((clock.date >> 4) & 511) as u16)
                .expect("validated exchange date"),
            time: Time::new(clock.seconds, clock.nanos).expect("validated exchange time"),
        }
    }
}

impl ExchangeTime {
    /// Fallback at 0x4679d0 when the new date cannot be represented.
    pub const MAX: Self = Self {
        date: 0x7fff_d6de,
        seconds: 86_399,
        nanos: 999_999_999,
    };

    fn day(self) -> i32 {
        ce_day(self.date)
    }

    /// The raw words use Chrono's packed ordinal, seconds-of-day and
    /// nanoseconds. Validation here is a safe Rust input constraint.
    pub fn from_words([date, seconds, nanos]: [u32; 3]) -> Option<Self> {
        let time = Self {
            date: date as i32,
            seconds,
            nanos,
        };
        if date == 0
            || seconds >= 86_400
            || nanos >= 2_000_000_000
            || (nanos >= 1_000_000_000 && seconds % 60 != 59)
            || l1_shared::daycount_date::node115_date_from_ce_days(time.day()) != date
        {
            return None;
        }
        Some(time)
    }

    pub fn words(self) -> [u32; 3] {
        [self.date as u32, self.seconds, self.nanos]
    }

    pub fn unix_millis(self) -> u64 {
        l1_shared::nonce_set::clock_to_unix_millis(
            self.date >> 13,
            (self.date as u32 >> 4) & 511,
            self.seconds,
            self.nanos,
        )
    }

    /// Positive duration calls at 0x2c5939c and 0x2be64ca. The caller caps
    /// the delay at i64::MAX nanoseconds before the calendar helpers run.
    pub fn deadline(self, delay: Duration) -> Self {
        let delay_ns = delay.as_nanos().min(i64::MAX as u128) as u64;
        let mut seconds = delay_ns / 1_000_000_000;
        let mut nanos = self.nanos + (delay_ns % 1_000_000_000) as u32;
        if self.nanos >= 1_000_000_000 {
            // 0x162a9cf..0x162aa12 keeps an offset inside the leap second.
            if seconds == 0 && nanos < 2_000_000_000 {
                return Self { nanos, ..self };
            }
            nanos -= 1_000_000_000;
        }
        seconds += u64::from(self.seconds) + u64::from(nanos / 1_000_000_000);
        let day = self.day() + (seconds / 86_400) as i32;
        let date = l1_shared::daycount_date::node115_date_from_ce_days(day);
        if date == 0 {
            return Self::MAX;
        }
        Self {
            date: date as i32,
            seconds: (seconds % 86_400) as u32,
            nanos: nanos % 1_000_000_000,
        }
    }
}
