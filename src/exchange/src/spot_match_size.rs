//! Spot maker eligibility and taker capacity at 0x23f1759 on Linux #115.
//! RE-010-node115-exchange-spot-match-size.
use crate::{
    orchestrator::Exchange,
    perp_match_fees::MatchFees,
    perp_match_size::{MakerStatus, OrderMatchSize},
    spot_book_entry::SpotBookOrder,
    trading::OrderError,
    Address,
};
use action_wire::user::orders::Builder;
use node115_assets::{Side, SpotAsset};
use node115_fees::is_privileged_open_order_address;
use node115_orderbook::{would_cross, OrderRecord};

/// Live inputs at the two 0x3c11de0 calls. The sizing pass discards
/// both quotes before checking the taker's available balance.
#[derive(Clone, Copy, Debug)]
pub struct SpotFeeRequest<'a> {
    pub builder: Option<&'a Builder>,
    pub asset: SpotAsset,
    pub amount: u64,
    pub user: Address,
    pub mode: u8,
    pub taker: bool,
    pub side: Side,
}

impl Exchange {
    /// Check one already selected opposite order at its resting price.
    /// The caller retains responsibility for removing an ineligible maker.
    pub fn size_spot_match<'a>(
        &self,
        pending: &SpotBookOrder,
        maker: &OrderRecord,
        remaining: u64,
        fees: MatchFees<'a>,
        mut quote: impl FnMut(SpotFeeRequest<'a>) -> Result<(), OrderError>,
    ) -> Result<OrderMatchSize, OrderError> {
        let taker = &pending.order;
        let asset = pending.asset;
        if maker.side == taker.side
            || maker.limit_px.0 == 0
            || !would_cross(taker.side, taker.limit_px, Some(maker.limit_px))
            || remaining > taker.sz.0
        {
            return Err(OrderError::InvalidLayout);
        }
        let mut size = OrderMatchSize {
            maker: MakerStatus::Unchanged,
            taker_error: None,
            taker_lots: remaining,
            fill_lots: 0,
        };
        if remaining == 0 {
            return Ok(size);
        }
        if maker.user == taker.user
            || (is_privileged_open_order_address(&taker.user)
                && is_privileged_open_order_address(&maker.user))
        {
            size.maker = MakerStatus::SelfTrade;
            return Ok(size);
        }
        if maker.reduce_only {
            size.maker = MakerStatus::ReduceOnly;
            return Ok(size);
        }
        let lots = remaining.min(maker.sz.0);
        if lots == 0 {
            return Ok(size);
        }
        for (user, side, builder, is_taker) in [
            (maker.user, maker.side, fees.maker, false),
            (taker.user, taker.side, fees.taker, true),
        ] {
            quote(SpotFeeRequest {
                builder,
                asset,
                amount: 1_000_000_000,
                user,
                mode: fees.mode,
                taker: is_taker,
                side,
            })?;
        }

        // 0x3c0dc30 selects the token spent by the taker. Only asks
        // require the token's size-to-wei conversion.
        let pair = self
            .spot_meta
            .universe
            .get(asset.0 as usize)
            .ok_or(OrderError::InvalidLayout)?;
        let (token, unit) = match taker.side {
            Side::Bid => (pair.quote, maker.limit_px.0),
            Side::Ask => (
                pair.base,
                self.spot_meta
                    .tokens
                    .get(pair.base.0 as usize)
                    .ok_or(OrderError::InvalidLayout)?
                    .wei_per_sz()
                    .map_err(OrderError::Metadata)?,
            ),
        };
        let available = fees
            .accounts
            .rewards
            .spot
            .user_states
            .get(&taker.user)
            .and_then(|balances| balances.get(&(token.0 as usize)))
            .map_or(0, |b| b.total.saturating_sub(b.hold));
        let cap = available / unit;
        if cap < lots {
            size.taker_error = Some(OrderError::Market {
                external: self.external_spot(asset, fees.accounts)?,
                reason: (1_u64 << 63) | 18,
            });
            size.taker_lots = cap;
        }
        size.fill_lots = lots.min(cap);
        Ok(size)
    }
}
