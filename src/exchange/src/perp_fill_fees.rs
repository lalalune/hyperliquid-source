//! Actual-notional fee records and counters at 0x44859a0 on Linux node #115.
//! RE-010-node115-exchange-perp-fill-fees.
use crate::{orchestrator::Exchange, perp_fill_margin::PerpFill, trading::OrderError};
use action_dispatch::{accounts::AccountState, vault::netting::Fees};
use node115_fees::is_privileged_open_order_address;
use OrderError::InvalidLayout;

/// The DEX fields at +0x4a8 and +0x4e8, respectively.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FillFeeCounters {
    pub aggregate: i64,
    pub zero_fee_volume: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FillCharge {
    pub fees: Fees,
    /// Total for the builder record in the corresponding fill participant.
    pub builder_amount: Option<u64>,
    /// Signed debit passed to the account update and position update.
    pub net: i64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PerpFillFees {
    /// Bid then ask. A privileged participant skips just the fee step.
    pub charges: [Option<FillCharge>; 2],
    /// Inputs to 0x4479590, summed separately.
    pub distribution: [i64; 2],
    pub counters: FillFeeCounters,
}

impl Exchange {
    /// Project both charges and DEX totals before modifying the accounts.
    /// Builder identity and share data stay on the fill itself.
    pub fn perp_fill_fees(
        &self,
        fill: &PerpFill,
        accounts: &AccountState,
        mode: u8,
        counters: FillFeeCounters,
    ) -> Result<PerpFillFees, OrderError> {
        if fill.notional == 0
            || fill.notional >= i64::MAX as u64
            || fill.price.checked_mul(fill.lots) != Some(fill.notional)
        {
            return Err(InvalidLayout);
        }
        let scale = self.perp_fee_scale(fill.asset)?;
        let mut result = PerpFillFees {
            counters,
            ..Default::default()
        };
        let signed = |value: u64| i64::try_from(value).map_err(|_| InvalidLayout);
        for (index, side) in fill.sides.iter().enumerate() {
            if is_privileged_open_order_address(&side.user) {
                continue;
            }
            let (fees, builder_amount) = accounts.perp_fill_quote(
                side.user,
                fill.notional,
                index == fill.taker_side.as_u8() as usize,
                mode,
                scale,
                side.builder.as_ref(),
            );
            let net = signed(fees.debit)? - signed(fees.rebate)?;
            result.charges[index] = Some(FillCharge {
                fees,
                builder_amount,
                net,
            });
            for amount in [
                fees.trial,
                fees.referral.map_or(0, |(_, v)| v),
                builder_amount.unwrap_or(0),
            ] {
                result.counters.aggregate =
                    result.counters.aggregate.saturating_sub(signed(amount)?);
            }
            for (total, amount) in result.distribution.iter_mut().zip(fees.distribution) {
                *total = total.saturating_add(amount);
            }
        }
        let [first, second] = result.distribution;
        if result.charges.iter().all(Option::is_some) && first.saturating_add(second) == 0 {
            result.counters.zero_fee_volume =
                counters.zero_fee_volume.saturating_add(fill.notional);
        }
        Ok(result)
    }
}
