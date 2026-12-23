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

/// Logical inputs at exchange +0x80, +0x88 and +0x590. The last field
/// projects either native storage variant onto its unsigned key/value map.
pub struct SupplyLookup<'a> {
    pub tag: u32,
    pub key: u64,
    pub amounts: &'a std::collections::BTreeMap<u64, u64>,
}

/// Shared arguments captured at 0x54c7e0c..0x54c7e41.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefreshInputs {
    pub today: PackedNaiveDate,
    pub exchange_lane0: u64,
    pub supply: Option<u64>,
}

impl RefreshInputs {
    /// Resolve supply before the clock check. Mode 2 only substitutes a
    /// fixed amount later, inside stake selection, if the key was present.
    pub fn prepare<'a>(
        current: FeeClock,
        previous: FeeClock,
        mode: u8,
        supply: SupplyLookup<'_>,
        weigh_spot: bool,
        spot: &DailyVolumes<i32>,
        perps: impl IntoIterator<Item = (u64, &'a DailyVolumes<i32>)>,
        sink: &mut impl OverflowSink,
    ) -> Result<Option<Self>, DateOverflow> {
        let supply = if supply.tag == 1 {
            supply.amounts.get(&supply.key).copied()
        } else {
            None
        };
        let volume = current.refresh_volume(previous, mode, weigh_spot, spot, perps, sink)?;
        Ok(volume.map(|exchange_lane0| Self {
            today: current.date,
            exchange_lane0,
            supply,
        }))
    }

    /// Materialize the arguments read at 0x5b35b16 for one worker's user.
    pub fn for_user(
        self,
        user: crate::UserAddress,
    ) -> crate::rate_selection_triplets::FeeSelectionRequest {
        crate::rate_selection_triplets::FeeSelectionRequest {
            user,
            trial_today: self.today.0,
            exchange_lane0: self.exchange_lane0,
            supply: self.supply,
        }
    }
}
