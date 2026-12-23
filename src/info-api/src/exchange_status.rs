// SPDX-License-Identifier: MIT
//! Projection of the two clocks consumed together at #115 VA 0x2b7c760.
use crate::handler::InfoStateSnapshot;
use node115_checkpoint_clock_text::time_producer::from_ce_day;
use node115_checkpoint_clock_text::ClockWords;
use node115_date_time_display::{render, Date, Time};

struct Clock {
    key: (i32, u32, u32),
    date: Date,
    time: Time,
    millis: u64,
}

impl Clock {
    fn from_words(words: ClockWords) -> Option<Self> {
        let packed = words.date_word as i32;
        let seconds = words.seconds;
        let nanos = words.nanos;
        let year = packed >> 13;
        let ordinal = ((packed >> 4) & 511) as u16;
        let date = Date::new(year, ordinal)?;
        let time = Time::new(seconds, nanos)?;
        let y = i64::from(year) - 1;
        let day =
            y * 365 + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400) + i64::from(ordinal);
        // Local input guard. Inconsistent packed flags would perturb signed date ordering.
        if from_ce_day(day.try_into().ok()?)?.packed != packed {
            return None;
        }
        let epoch_seconds = (day - 719_163) * 86_400 + i64::from(seconds);
        let millis = (epoch_seconds * 1_000 + i64::from(nanos / 1_000_000)).max(0) as u64;
        Some(Self {
            key: (packed, seconds, nanos),
            date,
            time,
            millis,
        })
    }
}

impl InfoStateSnapshot {
    /// Project exchangeStatus from one materialized compact or expanded #115 image.
    /// The caller supplies the image for this chain and height. An unrecognized
    /// layout, stale height or invalid clock leaves the snapshot unchanged.
    pub fn apply_exchange_status(&mut self, image: &[u8]) -> Option<()> {
        let deadline = match image.len() {
            0x42c8 => 0x4294,
            0x4e38 => 0x4e04,
            _ => return None,
        };
        let read = |offset: usize| -> Option<ClockWords> {
            let bytes = &image[offset..offset + 12];
            Some(ClockWords {
                date_word: u32::from_le_bytes(bytes[..4].try_into().ok()?),
                seconds: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
                nanos: u32::from_le_bytes(bytes[8..12].try_into().ok()?),
            })
        };
        let height = u64::from_le_bytes(image[0x28..0x30].try_into().ok()?);
        self.apply_exchange_status_clocks(height, read(0x60)?, read(deadline)?)
    }

    /// Apply the decoded current and post-only clocks from one checkpoint.
    /// The caller checks the chain. A stale height or either invalid clock
    /// leaves both response fields unchanged.
    pub fn apply_exchange_status_clocks(
        &mut self,
        height: u64,
        time: ClockWords,
        post_only_until_time: ClockWords,
    ) -> Option<()> {
        if self.height != height {
            return None;
        }
        let now = Clock::from_words(time)?;
        let until = Clock::from_words(post_only_until_time)?;
        // Only the response time is truncated. Even a one-nanosecond lead counts.
        let statuses = (now.key < until.key).then(|| {
            vec![format!(
                "time={} before post_only_until_time={}",
                render(now.date, now.time).as_str(),
                render(until.date, until.time).as_str()
            )]
        });
        self.exchange_time_ms = now.millis;
        self.exchange_special_statuses = statuses;
        Some(())
    }
}
