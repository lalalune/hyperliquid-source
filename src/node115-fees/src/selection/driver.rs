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

use crate::UserAddress;
use crate::daily_trial::DailyRecord;
use crate::rate_selection_triplets::{
    FeeSelectionContext, TripletOverflowSink, TripletSelectionError,
};

/// One nonempty group at 0x5b35a80. The owner can differ from the first
/// record's user because changed sub-accounts precede their master.
#[derive(Debug, PartialEq)]
pub struct RefreshGroup {
    pub owner: UserAddress,
    pub records: Vec<DailyRecord>,
}

impl RefreshInputs {
    /// Process a single unsplit slice from exchange +0x970 (0x5b359e0).
    /// Only the address at +0x48 is decoded. Account data comes from the
    /// same logical snapshot in context. No writes occur between users.
    pub fn select_batch(
        self,
        rows: &[[u8; 96]],
        context: &FeeSelectionContext,
        sink: &mut impl TripletOverflowSink,
    ) -> Result<Vec<RefreshGroup>, TripletSelectionError> {
        let mut groups = Vec::new();
        for row in rows {
            let mut owner = [0; 20];
            owner.copy_from_slice(&row[0x48..0x5c]);
            let records = context.select_user_fee_records(&self.for_user(owner), sink)?;
            if !records.is_empty() {
                groups.push(RefreshGroup { owner, records });
            }
        }
        Ok(groups)
    }
}

impl RefreshGroup {
    /// Reduce the flattened worker output on the small-sort path at 0x4dbfd70.
    /// Larger inputs take a separate sort and are returned untouched.
    pub fn reduce_small(groups: Vec<Self>) -> Result<Vec<Self>, Vec<Self>> {
        if groups.len() > 20 {
            return Err(groups);
        }
        Ok(Self::reduce(groups))
    }

    /// Drain worker vectors in linked-list order (0x5b33e30..0x5b33fc6).
    /// A single stable reduction across the concatenation lets the last
    /// occurrence win even when duplicates span different workers.
    pub fn reduce_workers(workers: Vec<Vec<Self>>) -> Vec<Self> {
        let count: usize = workers.iter().map(Vec::len).sum();
        if count == 0 {
            return Vec::new();
        }
        let mut groups = Vec::with_capacity(count.max(4));
        for mut worker in workers {
            groups.append(&mut worker);
        }
        Self::reduce(groups)
    }

    /// Both insertion sort and the driftsort call at 0x4dbfe50 preserve
    /// equal-owner order before the shared replacement pass at 0x4dbfd9c.
    pub fn reduce(mut groups: Vec<Self>) -> Vec<Self> {
        groups.sort_by_key(|group| group.owner);
        // At 0x5b2e1d1 and 0x5b2e2be the newer vector replaces the
        // previous one, even when their first record addresses differ.
        groups.dedup_by(|later, earlier| {
            if later.owner != earlier.owner {
                return false;
            }
            std::mem::swap(later, earlier);
            true
        });
        groups
    }
}

use crate::token_settlement::{ReassessRecord, UserEntry, apply_batch, credit_collected};
use std::collections::BTreeMap;

impl From<DailyRecord> for ReassessRecord {
    fn from(record: DailyRecord) -> Self {
        // Logical projection of +8..+0x80. Zero the inactive trial payload
        // and the padding above its date instead of modeling stale bytes.
        let state = record.state;
        let mut words = [0; 15];
        words[..4].copy_from_slice(&state.rates.map(f64::to_bits));
        words[4] = state.level.to_bits();
        if let Some((date, rates)) = state.trial {
            words[5..13].copy_from_slice(&rates.map(f64::to_bits));
            words[13] = date.get().into();
        }
        words[14] = state.factor.to_bits();
        Self {
            tag: record.tag,
            l: record.day,
            fee_state: words,
            user: record.user,
        }
    }
}

impl RefreshGroup {
    /// From flattened worker output through the final credit at 0x54c85ab.
    /// Owners determine order and duplicate removal. Each record selects
    /// its own ledger. Unsupported group counts leave both maps untouched.
    pub fn settle_small(
        groups: Vec<Self>,
        users: &mut Vec<(UserAddress, UserEntry)>,
        collected: &mut BTreeMap<u64, u64>,
        sink: &mut impl OverflowSink,
    ) -> Result<(), Vec<Self>> {
        if groups.len() > 20 {
            return Err(groups);
        }
        Self::settle(groups, users, collected, sink);
        Ok(())
    }

    /// Settle flattened worker groups through either stable sort path.
    /// Replace duplicate owners before applying any record to a ledger.
    pub fn settle(
        groups: Vec<Self>,
        users: &mut Vec<(UserAddress, UserEntry)>,
        collected: &mut BTreeMap<u64, u64>,
        sink: &mut impl OverflowSink,
    ) {
        let mut total = 0;
        for group in Self::reduce(groups) {
            let records: Vec<_> = group
                .records
                .into_iter()
                .map(ReassessRecord::from)
                .collect();
            total = apply_batch(users, &records, total, sink);
        }
        credit_collected(collected, total, sink);
    }
}
