// SPDX-License-Identifier: MIT
//! Projection of the two clocks consumed together at #115 VA 0x2b7c760.
use crate::handler::InfoStateSnapshot;
use node115_checkpoint_clock_text::time_producer::from_ce_day;
use node115_date_time_display::{render, Date, Time};

struct Clock {
    key: (i32, u32, u32),
    date: Date,
    time: Time,
    millis: u64,
}

impl Clock {
    fn read(bytes: &[u8]) -> Option<Self> {
        let packed = i32::from_le_bytes(bytes[..4].try_into().ok()?);
        let seconds = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
        let nanos = u32::from_le_bytes(bytes[8..12].try_into().ok()?);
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
        if image[0x28..0x30] != self.height.to_le_bytes() {
            return None;
        }
        let now = Clock::read(&image[0x60..0x6c])?;
        let until = Clock::read(&image[deadline..deadline + 12])?;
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
