//! Perpetual trade capacity fee projection at 0x4487fa0 on node #115.
//! RE-010-node115-exchange-perp-match-fees.
use crate::{
    orchestrator::Exchange,
    perp_match_entry::PerpMatchEntry,
    perp_match_size::{MatchFeeRequest, OrderMatchSize},
    trading::OrderError,
};
use action_dispatch::accounts::AccountState;
use action_wire::user::orders::Builder;
use dex_registry::{registry::Pdi, schema::DexMetadata};
use node115_orderbook::OrderRecord;

/// Tracker and optional builder records referenced by the two participants.
/// The maker builder belongs to the resting record, the taker builder to the batch.
#[derive(Clone, Copy, Debug)]
pub struct MatchFees<'a> {
    pub accounts: &'a AccountState,
    /// HandlerContext::mode_b9a.
    pub mode: u8,
    pub maker: Option<&'a Builder>,
    pub taker: Option<&'a Builder>,
}

impl Exchange {
    pub(crate) fn perp_fee_scale(
        &self,
        asset: node115_assets::PerpAsset,
    ) -> Result<Option<(f64, u8)>, OrderError> {
        let slot = self
            .dex_registry
            .get(Pdi(asset.pdi().0 as usize))
            .map_err(|_| OrderError::InvalidLayout)?;
        let scale = match &slot.metadata {
            DexMetadata::Main { .. } => None,
            DexMetadata::Hip3 { .. } => Some(match &slot.clearinghouse.fee_scales {
                None => (5., 0),
                Some(rows) => rows.get(&asset).copied().unwrap_or((1., 1)),
            }),
        };
        // Tag 3 is the absence marker and ignores the multiplier; every
        // other row feeds it into the quote, where a negative value turns
        // the fee into a rebate and a non-finite one zeroes it.
        if let Some((multiplier, tag)) = scale {
            if tag != 3 && !(multiplier.is_finite() && multiplier >= 0.) {
                return Err(OrderError::InvalidLayout);
            }
        }
        Ok(scale)
    }

    /// Charge used for sizing, before the division at 0x44880d7.
    pub fn perp_match_debit(
        &self,
        request: MatchFeeRequest,
        fees: MatchFees<'_>,
    ) -> Result<u64, OrderError> {
        let scale = self.perp_fee_scale(request.asset)?;
        let builder = if request.taker {
            fees.taker
        } else {
            fees.maker
        };
        Ok(fees.accounts.perp_match_debit(
            request.user,
            request.taker,
            fees.mode,
            scale,
            builder.map_or(0, |b| b.fee),
        ))
    }

    /// Perform both capacity checks with the same account settings as
    /// fee trials and referral updates. No fill writes occur in this step.
    pub fn priced_perp_match(
        &self,
        entry: &PerpMatchEntry,
        maker: &OrderRecord,
        remaining: u64,
        fees: MatchFees<'_>,
    ) -> Result<OrderMatchSize, OrderError> {
        self.size_perp_match(entry, maker, remaining, |q| self.perp_match_debit(q, fees))
    }
}
