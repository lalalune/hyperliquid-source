//! The spot fill writer `0x3c10000` of node #115: fee ledger credits, the unscaled fee
//! distribution and the spot volume words of one fill side.
//!
//! `RE-004-i3913-spot-fill-writer` runs the writer from entry to return with the price
//! conversion `0x434f660`, the mode reader `0x3d4e450`, the token test `0x3c07600`, the
//! distributor `0x3c1ae50`, the credit `0x3c1a250` and the ledger and day-window code as target
//! code. [`settle_spot_fill`] reproduces every interpreted case.
//!
//! - Raw volume (`0x3c10000..0x3c102ba`): for quote token 0 or a token of the `A+0x350` set the
//!   checked product of fill `+0x250` and `+0x260` (0 on overflow or above `i64::MAX - 1`), put
//!   through `0x434f660` with the quote token's `A+0x298` entry; a failed or too large conversion
//!   keeps the product. Otherwise a base token of the `A+0x338` set gives its `A+0x298` entry
//!   times fill `+0x260`, and any other pair gives 0.
//! - Scaled volume (`0x3c102c0..0x3c10442`): `0x3d4e450` mode 1 (base token in the `A+0x300` set)
//!   divides by 5, mode 2 (a classified base token) multiplies by `A+0x1c8` with a saturating
//!   cast; mode 0 keeps the raw volume. Both are divided by 1,000,000 afterwards.
//! - A base token is classified when it is in the `A+0x210` set or keys the `A+0x58` map
//!   (`0x3c1047f..0x3c105da`).
//! - The side record is the quote at side `+0x38` (kind 2: no ledger change). An unclassified
//!   token adds the scaled volume to the side user's `V`; a classified one adds it to the
//!   counterparty's and then the user's `V`, and only when the debit (less the referral for an
//!   odd kind) exceeds the builder amount. The record goes to the distributor **unscaled**: the
//!   writer has no call to `0x46a6860`, unlike the perp writer.
//! - Volumes (`0x3c10bed..0x3c110fb`): the user-volume map value has the scaled total `+0x40`,
//!   the raw total `+0x48` and a day window `+0x20` whose lane is `fill +0x284 == side`. A scaled
//!   volume below 1e6 only raises the raw total. The exchange window `A+0x4d0` gets both.

use std::collections::{BTreeMap, VecDeque};

use node115_assets::qtys::{OverflowKind, OverflowSink};

use crate::credit::FeeDistributionRecord;
use crate::daily_credit::day_entry;
use crate::daily_lanes::DailyVolumes;
use crate::fill_settlement::{FeeUsers, FillQuoteRecord, NO_FEE_RECORD};
use crate::token_settlement::Address;

/// A product above this is no volume (`0x3c100f4` `leaq -0x2(%rsi)`, `cmova`).
pub const NOTIONAL_LIMIT: u64 = i64::MAX as u64 - 1;

/// A converted value at or above this falls back to the product (`0x3c102a3`).
pub const CONVERTED_LIMIT: u64 = 0x28f_5c28_f5c2_8f5c;

/// The divisor of both volumes (`0x3c10442` `0x431bde82d7b634db`, shift 18).
pub const VOLUME_UNIT: u64 = 1_000_000;

/// How the writer values the fill.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Valuation {
    /// Quote token 0 or of the `A+0x350` set: its `A+0x298` entry and the decimal exponent
    /// `0x434f660` reads (token row `+0x49` minus `+0x48`; 0 for token 0).
    Converted { price: u64, exponent: u32 },
    /// Base token of the `A+0x338` set: its `A+0x298` entry.
    BaseValue { value: u64 },
    /// Neither.
    Unpriced,
}

/// The scaling `0x3d4e450` selects.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum VolumeMode {
    /// Mode 0.
    Plain,
    /// Mode 1: base token in the `A+0x300` set.
    Fifth,
    /// Mode 2: classified base token, factor `A+0x1c8`.
    Factor(f64),
}

/// The writer would panic (`0x434f660`: negative exponent or a power of ten above `u64`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConversionPanic;

fn product(a: u64, b: u64) -> u64 {
    match a.checked_mul(b) {
        Some(p) if p <= NOTIONAL_LIMIT => p,
        _ => 0,
    }
}

/// `0x434f660(amount, token, price)`: `amount * price / 10^exponent`; on a product overflow
/// `(amount / 10^exponent) * price`, whose own overflow is the failure flag.
pub fn convert(amount: u64, price: u64, exponent: u32) -> Result<(bool, u64), ConversionPanic> {
    let divisor = 10u64.checked_pow(exponent).ok_or(ConversionPanic)?;
    Ok(match amount.checked_mul(price) {
        Some(p) => (true, p / divisor),
        None => {
            let (value, overflow) = (amount / divisor).overflowing_mul(price);
            (!overflow, value)
        }
    })
}

/// The raw volume of fill words `+0x250` and `+0x260`, before the division by 1e6.
pub fn raw_volume(size: u64, price: u64, valuation: Valuation) -> Result<u64, ConversionPanic> {
    Ok(match valuation {
        Valuation::Converted {
            price: quote_price,
            exponent,
        } => {
            let notional = product(size, price);
            match convert(notional, quote_price, exponent)? {
                (true, value) if value < CONVERTED_LIMIT => value,
                _ => notional,
            }
        }
        Valuation::BaseValue { value } => product(value, price),
        Valuation::Unpriced => 0,
    })
}

/// The scaled volume, before the division by 1e6.
pub fn scaled_volume(raw: u64, mode: VolumeMode) -> u64 {
    match mode {
        VolumeMode::Plain => raw,
        VolumeMode::Fifth => raw / 5,
        // cvtsi2sd/mulsd, clamp to the i64 range, cvttsd2si, NaN and negatives give 0.
        VolumeMode::Factor(factor) => ((raw as f64 * factor) as i64).max(0) as u64,
    }
}

/// One value of the user-volume map at `A+0x370`.
pub struct VolumeEntry {
    /// `+0x40`.
    pub scaled_total: u64,
    /// `+0x48`.
    pub raw_total: u64,
    /// `+0x20`, keyed by fill `+0x278`.
    pub days: DailyVolumes<u32>,
}

/// The user-volume map and the exchange window `A+0x4d0`.
pub struct SpotVolumes {
    pub users: BTreeMap<Address, VolumeEntry>,
    pub exchange: DailyVolumes<u32>,
}

/// Where an overflow is reported: the volume Location `0x6493948` (word `V` and the volume
/// words) or the distributor's own sites.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Site {
    Volume,
    Distributor,
}

/// Receives each saturation with its site, in order.
pub trait SiteSink {
    fn report(&mut self, site: Site, kind: OverflowKind);
}

struct At<'a, S>(&'a mut S, Site);

impl<S: SiteSink> OverflowSink for At<'_, S> {
    fn report(&mut self, kind: OverflowKind) {
        self.0.report(self.1, kind);
    }
}

fn add(left: u64, right: u64, sink: &mut impl OverflowSink) -> u64 {
    left.checked_add(right).unwrap_or_else(|| {
        sink.report(OverflowKind::UnsignedAdd);
        u64::MAX
    })
}

/// One call of the writer for fill side `side`.
pub struct SpotFill<'a> {
    pub side: usize,
    /// Side 0 and side 1 users (side `+0x100`).
    pub users: [Address; 2],
    /// Fill `+0x284`.
    pub marker: u8,
    /// Fill `+0x278`.
    pub date: u32,
    /// Spot row `+0x08`: the ledger key.
    pub token: u64,
    pub classified: bool,
    /// Raw and scaled volume before the division by 1e6.
    pub raw: u64,
    pub scaled: u64,
    /// The quote at side `+0x38`.
    pub quote: &'a FillQuoteRecord,
}

impl SpotFill<'_> {
    /// Debit, less the referral for an odd kind, above the builder amount (`0x3c10663..0x3c10696`).
    pub fn fee_beyond_builder(&self) -> bool {
        let q = self.quote;
        let net = if q.tag & 1 == 1 {
            q.debit.saturating_sub(q.referral_amount)
        } else {
            q.debit
        };
        net > q.builder.as_ref().map_or(0, |b| b.1)
    }

    /// The unscaled record `0x3c1095f..0x3c10bc9` builds; the flag is the kind's low bit.
    pub fn record(&self) -> FeeDistributionRecord {
        let q = self.quote;
        FeeDistributionRecord {
            primary: (q.tag & 1 == 1).then_some((q.referrer, q.referral_amount)),
            secondary: q.builder.clone(),
            gross: q.debit,
            rebate: q.rebate,
            protocol: q.trial,
        }
    }
}

/// `0x3c10000` for one side.
pub fn settle_spot_fill(
    fees: &mut FeeUsers,
    volumes: &mut SpotVolumes,
    fill: &SpotFill<'_>,
    sink: &mut impl SiteSink,
) {
    let (own, other) = (fill.users[fill.side], fill.users[1 - fill.side]);
    let (raw, scaled) = (fill.raw / VOLUME_UNIT, fill.scaled / VOLUME_UNIT);
    let kind = fill.quote.tag;
    let beyond = fill.fee_beyond_builder();
    if kind != NO_FEE_RECORD {
        let credited: &[Address] = match (fill.classified, beyond) {
            (false, _) => &[own],
            (true, true) => &[other, own],
            (true, false) => &[],
        };
        for user in credited {
            let cell = fees.cell(*user, fill.token);
            cell.v = add(cell.v, scaled, &mut At(&mut *sink, Site::Volume));
        }
        let record = fill.record();
        fees.distribute(
            own,
            fill.token,
            &record,
            &mut At(&mut *sink, Site::Distributor),
        );
    }
    let own_lane = fill.marker == fill.side as u8;
    let keys: Vec<(Address, bool)> = if !fill.classified {
        vec![(own, own_lane)]
    } else if kind != NO_FEE_RECORD && beyond {
        vec![(own, own_lane), (other, !own_lane)]
    } else {
        Vec::new()
    };
    let mut at = At(&mut *sink, Site::Volume);
    for (user, lane) in keys {
        let entry = volumes.users.entry(user).or_insert_with(|| VolumeEntry {
            scaled_total: 0,
            raw_total: 0,
            days: DailyVolumes::Ring(VecDeque::new()),
        });
        if fill.scaled >= VOLUME_UNIT {
            entry.scaled_total = add(entry.scaled_total, scaled, &mut at);
            entry.raw_total = add(entry.raw_total, raw, &mut at);
            let day = day_entry(&mut entry.days, fill.date);
            let slot = if lane { &mut day.1 } else { &mut day.0 };
            *slot = add(*slot, scaled, &mut at);
        } else {
            entry.raw_total = add(entry.raw_total, raw, &mut at);
        }
    }
    let exchange = if fill.classified {
        kind != NO_FEE_RECORD && beyond
    } else {
        fill.side != 0
    };
    if exchange {
        let day = day_entry(&mut volumes.exchange, fill.date);
        day.0 = add(day.0, scaled, &mut at);
        day.1 = add(day.1, raw, &mut at);
    }
}
