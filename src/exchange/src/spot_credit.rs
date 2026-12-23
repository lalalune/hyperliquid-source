//! Deferred fee distribution and volume at 0x3c10000 on Linux #115.
//! RE-010-node115-exchange-spot-credit.
use crate::{
    orchestrator::Exchange, spot_fees::SpotCharge, spot_fill::SpotFill, trading::OrderError,
    Address,
};
use action_dispatch::{accounts::AccountState, schedule_cancel::Volume};
use node115_assets::{Ntl, OverflowSink, Side, Token};
use node115_fees::{
    credit::tally_millionths, FeeCreditMode, FeeDistributionRecord, SecondarySplitRow,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default)]
pub struct SpotVolumes {
    /// Clearinghouse +0x350. Quote zero always uses the trade notional.
    pub priced_quotes: BTreeSet<Token>,
    /// +0x338. Fallback to base price times fill price for these base tokens.
    pub priced_bases: BTreeSet<Token>,
    /// Spot user +0x20 by native date word, maker then taker.
    pub daily: BTreeMap<(Address, u32), [u64; 2]>,
    /// Clearinghouse +0x4d0, counted once per ordinary fill.
    pub totals: BTreeMap<u32, Volume>,
}

fn product(price: u64, lots: u64) -> u64 {
    price
        .checked_mul(lots)
        .filter(|&v| v < i64::MAX as u64)
        .unwrap_or(0)
}

fn add(dst: &mut u64, value: u64, sink: &mut impl OverflowSink) {
    *dst = Ntl(*dst).sat_add(Ntl(value), sink).0;
}

impl Exchange {
    // The first word of each 48-byte fee cell is also the contribution
    // read by the next quote and the referral registration volume check.
    pub(super) fn fee_volume_credit(
        &mut self,
        accounts: &mut AccountState,
        user: Address,
        key: u64,
        amount: u64,
        sink: &mut impl OverflowSink,
    ) {
        let row = accounts.referrals.volume_rows.entry(user).or_default();
        let cell = self
            .fee_ledger
            .primary_cells
            .entry((user, key))
            .or_default();
        let previous = row.entry(key).or_insert(cell.extra_credit);
        cell.extra_credit = *previous;
        self.fee_ledger.extra_credit(user, key, amount, sink);
        *previous = self.fee_ledger.primary_cells[&(user, key)].extra_credit;
    }

    /// Apply one participant record. The caller at 0x241a9e6 skips
    /// this entire operation when the fill price is zero.
    pub fn credit_spot_fill(
        &mut self,
        accounts: &mut AccountState,
        fill: &SpotFill,
        side: Side,
        sink: &mut impl OverflowSink,
    ) -> Result<(), OrderError> {
        let charge = fill.settlement.map(|s| s.charges[side.as_u8() as usize]);
        self.credit_spot_participant(accounts, fill, side, charge, sink)
    }

    pub(super) fn credit_spot_participant(
        &mut self,
        accounts: &mut AccountState,
        fill: &SpotFill,
        side: Side,
        charge: Option<SpotCharge>,
        sink: &mut impl OverflowSink,
    ) -> Result<(), OrderError> {
        let trade = fill.placement;
        let pair = self
            .spot_meta
            .universe
            .get(trade.asset.0 as usize)
            .ok_or(OrderError::InvalidLayout)?;
        let (base, quote) = (pair.base, pair.quote);
        let state = &self.spot_orders;
        let amount = if quote == Token(0) || state.volumes.priced_quotes.contains(&quote) {
            self.priority_quote(quote, product(fill.price, trade.lots))?
        } else if state.volumes.priced_bases.contains(&base) {
            product(self.priority_price(base)?, fill.price)
        } else {
            0
        };
        let outcome = state.classified.contains(&base) || state.token_outcomes.contains_key(&base);
        let mode = if state.quote_halted.contains_key(&base) {
            FeeCreditMode::OneFifth
        } else if outcome {
            FeeCreditMode::FloatFactor(
                state
                    .outcome_fee_multiplier
                    .ok_or(OrderError::InvalidLayout)?,
            )
        } else {
            FeeCreditMode::Identity
        };
        let (raw, scaled) = tally_millionths(amount, mode);
        let i = side.as_u8() as usize;
        let current = &fill.sides[i];
        let user = current.user;
        let other = fill.sides[1 - i].user;
        // For a classified base only the participant whose gross debit
        // exceeds both payouts drives the two volume entries.
        let both = outcome
            && charge.is_some_and(|c| {
                c.fees
                    .debit
                    .saturating_sub(c.fees.referral.map_or(0, |(_, v)| v))
                    > c.builder_amount.unwrap_or(0)
            });
        if let Some(c) = charge {
            let secondary = if let Some(amount) = c.builder_amount {
                let builder = current.builder.as_ref().ok_or(OrderError::InvalidLayout)?;
                Some((
                    builder
                        .shares
                        .iter()
                        .map(|r| SecondarySplitRow {
                            recipient: r.builder,
                            numerator: r.share,
                        })
                        .collect(),
                    amount,
                    builder.builder,
                ))
            } else {
                None
            };
            let record = FeeDistributionRecord {
                primary: c.fees.referral,
                secondary,
                gross: c.fees.debit,
                rebate: c.fees.rebate,
                protocol: c.fees.trial,
            };
            if both {
                self.fee_volume_credit(accounts, other, quote.0, scaled, sink);
            }
            if both || !outcome {
                self.fee_volume_credit(accounts, user, quote.0, scaled, sink);
            }
            self.fee_ledger.distribute(user, quote.0, &record, sink);
        }

        let date = fill.time.words()[0];
        let taker = trade.second_side == (side == Side::Ask);
        if !outcome || both {
            let mut tally = |address, cross: bool| {
                let sums = self.open_orders.volumes.spot.entry(address).or_default();
                add(&mut sums.scaled, scaled, sink);
                add(&mut sums.raw, raw, sink);
                if scaled != 0 {
                    let lanes = self
                        .spot_orders
                        .volumes
                        .daily
                        .entry((address, date))
                        .or_default();
                    add(&mut lanes[cross as usize], scaled, sink);
                }
            };
            tally(user, taker);
            if both {
                tally(other, !taker);
            }
        }
        if both || (!outcome && side == Side::Ask) {
            let total = self.spot_orders.volumes.totals.entry(date).or_default();
            add(&mut total.scaled, scaled, sink);
            add(&mut total.raw, raw, sink);
        }
        Ok(())
    }
}
