//! Daily tier refresh inputs from the #115 driver at 0x54c7b10.
use super::{DateOverflow, OverflowSink, exchange_volume_from_history};
use crate::daily_lanes::DailyVolumes;
use crate::rate_selection_triplets::PackedNaiveDate;

/// The two clock words at the prior timestamp and exchange +0x60.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeClock {
    pub date: PackedNaiveDate,
    pub seconds_of_day: u32,
}

impl FeeClock {
    /// 0x54c7c4c..0x54c7cce. Mode 2 ignores the date and tests for a
    /// different minute, including backward changes and midnight wrap.
    pub fn refresh_due(self, previous: Self, mode: u8) -> bool {
        if mode == 2 {
            self.seconds_of_day / 60 != previous.seconds_of_day / 60
        } else {
            (previous.date.0 as i32) < self.date.0 as i32
        }
    }

    /// None represents the jump to 0x54c85e8 before either volume reader.
    /// A refresh with zero exchange volume still yields Some(0).
    pub fn refresh_volume<'a>(
        self,
        previous: Self,
        mode: u8,
        weigh_spot: bool,
        spot: &DailyVolumes<i32>,
        perps: impl IntoIterator<Item = (u64, &'a DailyVolumes<i32>)>,
        sink: &mut impl OverflowSink,
    ) -> Result<Option<u64>, DateOverflow> {
        if !self.refresh_due(previous, mode) {
            return Ok(None);
        }
        exchange_volume_from_history(self.date, spot, weigh_spot, mode, perps, sink).map(Some)
    }
}
