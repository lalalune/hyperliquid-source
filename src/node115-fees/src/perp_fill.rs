//! One side of #115's perpetual volume writer, from the amounts computed at
//! 0x4489b10 through the last DEX counter at 0x448a197.
//! See RE-004-i3913-pair23-A-perp-volume for carry and failure-order cases.

use node115_assets::qtys::{Ntl, OverflowSink};

use crate::credit::{FeeLedger, FeeScaleError, settle_fill_fee};
use crate::daily_credit::day_entry;
use crate::daily_lanes::DailyVolumes;
use crate::fill_settlement::FillQuoteRecord;
use crate::selection::credited_lane;
use crate::{RawVlm, ScaledVlm, UserAddress, UserVolumeTotals};

/// Volume fields in one resolved DEX +0x60 map value.
pub struct PerpVolume {
    /// Date to (maker, taker) at +0x28.
    pub days: DailyVolumes<i32>,
    /// Scaled +0x50 and raw +0x58.
    pub totals: UserVolumeTotals,
    /// +0x60, accumulated separately from both daily lanes.
    pub third_total: u64,
}

pub struct PerpFillSide<'a> {
    /// Index 0 or 1 of the selected side.
    pub side: u8,
    /// Fill +0x274. Values other than 0 and 1 match neither side.
    pub marker: u8,
    pub date: i32,
    pub user: UserAddress,
    pub token: u64,
    pub quote: &'a FillQuoteRecord,
    /// The (scaled, raw, third) result of [`crate::compute_fill_fee_triple_from`].
    pub amounts: (u64, u64, u64),
}

/// Settlement and volume accounting with the selected user's map value and
/// the DEX +0x2f8 window supplied by the caller. Map lookup and allocation
/// failures are outside this projection. The error represents the target's
/// checked scaling panic, after ledger credit and before any volume update.
pub fn write_perp_side(
    ledger: &mut FeeLedger,
    user: &mut PerpVolume,
    exchange: &mut DailyVolumes<i32>,
    fill: &PerpFillSide<'_>,
    sink: &mut impl OverflowSink,
) -> Result<(), FeeScaleError> {
    let (scaled, raw, third) = fill.amounts;
    if let Some(record) = fill.quote.distribution_record() {
        settle_fill_fee(
            ledger,
            fill.user,
            fill.token,
            fill.quote.tag,
            scaled,
            &record,
            sink,
        )?;
    }

    // Tag 2 rejoins at 0x4489dbd. A carry reports before committing that word.
    user.totals.scaled = user.totals.scaled.sat_add(ScaledVlm(scaled), sink);
    user.totals.raw = user.totals.raw.sat_add(RawVlm(raw), sink);
    let day = day_entry(&mut user.days, fill.date);
    let slot = if credited_lane(fill.side, fill.marker) == 0 {
        &mut day.0
    } else {
        &mut day.1
    };
    *slot = Ntl(*slot).sat_add(Ntl(scaled), sink).0;
    user.third_total = Ntl(user.third_total).sat_add(Ntl(third), sink).0;
    if fill.side != 0 {
        let day = day_entry(exchange, fill.date);
        day.0 = Ntl(day.0).sat_add(Ntl(scaled), sink).0;
        day.1 = Ntl(day.1).sat_add(Ntl(raw), sink).0;
    }
    Ok(())
}
