//! 0x3c0e500. Deferred participant fees for classified bases on Linux #115.
//! RE-010-node115-exchange-spot-outcome-fees.
use crate::{
    orchestrator::Exchange,
    spot_fees::SpotCharge,
    spot_fill::SpotFill,
    spot_match_size::SpotFeeRequest,
    spot_settlement::{credit, fee_delta},
    trading::OrderError,
};
use action_dispatch::{accounts::AccountState, outcome::Owner, vault::netting::Fees};
use clearinghouse::spot_clearinghouse::SpotFillDeltaAccumulator;
use node115_assets::{OverflowSink, Side, Wei};

/// The fee record in the private copy of the selected participant.
/// The original placement still carries the initial settlement records.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpotOutcomeFee {
    pub charge: Option<SpotCharge>,
    /// Quote debited before any owner credit. A skipped debit is absent.
    /// An ask retains its full charge even when the payment is capped.
    pub quote_paid: Option<u64>,
    /// Base then quote, as in the main settlement.
    pub fee_deficits: [bool; 2],
}

impl Exchange {
    /// Apply the outcome step before the volume and basis operations.
    /// The caller has classified the base via 0x3c0f670.
    pub fn charge_spot_outcome(
        &self,
        accounts: &mut AccountState,
        fill: &SpotFill,
        side: Side,
        mode: u8,
        sink: &mut impl OverflowSink,
    ) -> Result<SpotOutcomeFee, OrderError> {
        let i = side.as_u8() as usize;
        let person = &fill.sides[i];
        let trade = fill.placement;
        let mut result = SpotOutcomeFee {
            charge: fill.settlement.map(|s| s.charges[i]),
            ..Default::default()
        };
        if side == Side::Ask && fill.price == 0 {
            return Ok(result);
        }
        let pair = self
            .spot_meta
            .universe
            .get(trade.asset.0 as usize)
            .ok_or(OrderError::InvalidLayout)?;
        // Both 0x3c0e5c9 and 0x3c0e706 select the quote-paying lane.
        let mut quoted = self.spot_fee_quote(
            SpotFeeRequest {
                asset: trade.asset,
                amount: trade.notional,
                user: person.user,
                builder: person.builder.as_ref(),
                mode,
                taker: trade.second_side == (side == Side::Ask),
                side: Side::Ask,
            },
            accounts,
        )?;
        let mut totals = SpotFillDeltaAccumulator::default();
        let requested = if side == Side::Bid {
            let Some(builder) = quoted.builder_amount else {
                return Ok(result);
            };
            builder
        } else {
            quoted.fees.rebate = 0;
            fee_delta(
                &mut totals,
                Side::Ask,
                quoted,
                self.priority_scale(pair.base)?,
                fill.price,
            )?
            .0
        };
        let cell = accounts
            .rewards
            .spot
            .user_states
            .entry(person.user)
            .or_default()
            .entry(pair.quote.0 as usize)
            .or_default();
        // Temporary reservation followed by immediate debit restores hold.
        let available = Wei(cell.total).sat_sub(Wei(cell.hold), sink).0;
        let paid = requested.min(available);
        // 0x3c0eb61 (bid) and 0x3c0eee6 (ask) subtract the capped amount.
        cell.total -= paid;
        result.quote_paid = Some(paid);
        if side == Side::Bid {
            result.charge = Some(SpotCharge {
                fees: Fees {
                    debit: paid,
                    ..Default::default()
                },
                builder_amount: Some(paid),
            });
            return Ok(result);
        }
        result.charge = Some(quoted);
        let [share, rest] = quoted.fees.distribution;
        let owner = self
            .spot_orders
            .token_outcomes
            .get(&pair.base)
            .and_then(|id| accounts.outcomes.outcomes.get(id))
            .map(|o| o.owner);
        if let Some(Owner::Deployed(address)) = owner.filter(|_| share > 0 && rest >= 0) {
            let amount = paid.min(share as u64);
            let balance = credit(accounts, address, pair.quote);
            *balance = Wei(*balance).sat_add(Wei(amount), sink).0;
            totals.quote_credit = Wei(totals.quote_credit).sat_sub(Wei(amount), sink).0;
        }
        result.fee_deficits = [
            self.collect_spot_fee(
                accounts,
                pair.base,
                totals.base_credit,
                totals.base_debit,
                sink,
            ),
            self.collect_spot_fee(
                accounts,
                pair.quote,
                totals.quote_credit,
                totals.quote_debit,
                sink,
            ),
        ];
        Ok(result)
    }
}
