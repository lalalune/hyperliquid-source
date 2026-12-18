//! Perpetual trigger checks and the two notional products at #115
//! 0x276d0f0 and 0x5b00f70. Account checks precede this projection.
//! The low-level gate also accepts a resolved limit for isolated comparisons.
mod tier;
use crate::{MetaError, Ntl, PerpAsset, PerpMeta, Px, Side, Sz, perp_grid::GridQuantities};
pub use tier::{MarginTables, PriceRoute, TierRows};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum NotionalError {
    Metadata(MetaError),
    InvalidTrigger,
    InvalidLimit,
    /// Plain selector 4 gives 0x85. Larger bytes are outside the dispatch table.
    InvalidSelector(u8),
    /// The caller did not provide the parallel +24 ID column.
    MissingTableId(PerpAsset),
    /// Checked representation of the resolver's missing custom ID panic.
    MissingTable(u32),
    /// 0x6d, before the tier lookup.
    ExcessExposure,
    /// 0x6c, with the returned limit in whole units.
    TierLimit(f64),
}

/// The two price operands are different for market triggers. The first
/// includes the oracle. Only the second may include the shifted price.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotionalInputs {
    pub worst: Px,
    pub effective: Px,
    pub lots: Sz,
}

impl NotionalInputs {
    pub fn check(self, tier: impl FnOnce() -> Ntl) -> Result<(), NotionalError> {
        self.try_check(|| Ok(tier()))
    }

    fn try_check(
        self,
        tier: impl FnOnce() -> Result<Ntl, NotionalError>,
    ) -> Result<(), NotionalError> {
        let exposure = self.worst.checked_mul_sz(self.lots);
        if exposure.is_none_or(|n| n.0 > u64::MAX / 10) {
            return Err(NotionalError::ExcessExposure);
        }
        let order = self.effective.checked_mul_sz(self.lots);
        // The native call is observable even when the second multiply overflowed.
        let limit = tier()?;
        if order.is_none_or(|n| n.0 >= i64::MAX as u64 || n > limit) {
            return Err(NotionalError::TierLimit(limit.0 as f64 / 1_000_000.0));
        }
        Ok(())
    }
}

impl PerpMeta {
    /// Use resolved, grid-converted quantities. A market side applies only
    /// to a trigger. Zero lots skip the helper after trigger validation.
    /// Selector validity, reduce-only, final limit tick and band are separate.
    pub fn notional_inputs(
        &self,
        asset: PerpAsset,
        order: GridQuantities,
        oracle: Px,
        market_trigger: Option<Side>,
    ) -> Result<Option<NotionalInputs>, NotionalError> {
        if let Some(px) = order.trigger {
            if px.raw() > 1_000_000_000_000_000
                || px.raw()
                    % self
                        .price_divisor(asset, px)
                        .map_err(NotionalError::Metadata)?
                    != 0
            {
                return Err(NotionalError::InvalidTrigger);
            }
        }
        if order.lots.is_zero() {
            return Ok(None);
        }
        let effective = match (order.trigger, market_trigger) {
            (Some(px), Some(side)) => {
                let shifted = self
                    .relative_price(asset, px, 0.1, side == Side::Ask)
                    .map_err(NotionalError::Metadata)?;
                order.limit.max(shifted)
            }
            _ => order.limit,
        };
        Ok(Some(NotionalInputs {
            worst: oracle.max(order.limit).max(order.trigger.unwrap_or(oracle)),
            effective,
            lots: order.lots,
        }))
    }
}

mod native;
pub use native::{NotionalFailure, NotionalRow};
