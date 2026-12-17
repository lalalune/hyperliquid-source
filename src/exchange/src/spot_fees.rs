//! Spot quotes used for both sizing and settlement on node #115.
//! RE-010-node115-exchange-spot-fees.
use crate::{
    orchestrator::Exchange, perp_match_fees::MatchFees, perp_match_size::OrderMatchSize,
    spot_book_entry::SpotBookOrder, spot_match_size::SpotFeeRequest, trading::OrderError,
};
use action_dispatch::{
    accounts::AccountState,
    fees::{SpotFeeScale, SpotFeeSide},
    vault::netting::Fees,
};
use node115_assets::{Side, SpotAsset};
use node115_orderbook::OrderRecord;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpotCharge {
    pub fees: Fees,
    pub builder_amount: Option<u64>,
}

impl Exchange {
    /// 0x3d4e450 checks the quote table first, then 0x3c07600.
    /// 0x3c11e5e separately resolves the share by the base token.
    pub fn spot_fee_scale(
        &self,
        asset: SpotAsset,
        accounts: &AccountState,
    ) -> Result<SpotFeeScale, OrderError> {
        let base = self
            .spot_meta
            .universe
            .get(asset.0 as usize)
            .ok_or(OrderError::InvalidLayout)?
            .base;
        let metadata = &self.spot_orders;
        if metadata.quote_halted.contains_key(&base) {
            return Ok(SpotFeeScale::Reduced);
        }
        let outcome = metadata.token_outcomes.get(&base);
        if outcome.is_none() && !metadata.classified.contains(&base) {
            return Ok(SpotFeeScale::Ordinary);
        }
        let share = match outcome.filter(|id| accounts.outcomes.outcomes.contains_key(id)) {
            Some(id) => *metadata
                .outcome_fee_shares
                .get(id)
                .ok_or(OrderError::InvalidLayout)?,
            None => 0.,
        };
        let multiplier = metadata
            .outcome_fee_multiplier
            .ok_or(OrderError::InvalidLayout)?;
        // A negative or non-finite scale does not price a fee: the quote
        // turns it into a rebate or a zero fee instead of refusing.
        if !multiplier.is_finite() || multiplier < 0. || !share.is_finite() || share < 0. {
            return Err(OrderError::InvalidLayout);
        }
        Ok(SpotFeeScale::Outcome { multiplier, share })
    }

    /// 0x3c11de0. The fill caller supplies the actual amount for the side.
    pub fn spot_fee_quote(
        &self,
        request: SpotFeeRequest<'_>,
        accounts: &AccountState,
    ) -> Result<SpotCharge, OrderError> {
        if request.amount > i64::MAX as u64 {
            return Err(OrderError::InvalidLayout);
        }
        let scale = self.spot_fee_scale(request.asset, accounts)?;
        let side = match request.side {
            Side::Bid => SpotFeeSide::Bid,
            Side::Ask => SpotFeeSide::Ask(request.builder),
        };
        let (fees, builder_amount) = accounts.spot_fill_quote(
            request.user,
            request.amount,
            request.taker,
            request.mode,
            scale,
            side,
        );
        Ok(SpotCharge {
            fees,
            builder_amount,
        })
    }

    /// The two trial quotes precede the taker's capacity check.
    pub fn priced_spot_match(
        &self,
        pending: &SpotBookOrder,
        maker: &OrderRecord,
        remaining: u64,
        fees: MatchFees<'_>,
    ) -> Result<OrderMatchSize, OrderError> {
        self.size_spot_match(pending, maker, remaining, fees, |request| {
            self.spot_fee_quote(request, fees.accounts)?;
            Ok(())
        })
    }
}
