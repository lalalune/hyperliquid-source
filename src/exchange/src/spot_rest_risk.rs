//! First opposing level or resting hold at 0x23f13be on node #115.
//! RE-010-node115-exchange-spot-rest-risk.
use crate::{
    clock::ExchangeTime, orchestrator::Exchange, placement::PlacementRequest,
    spot_book_entry::SpotBookOrder, trading::OrderError,
};
use action_dispatch::accounts::AccountState;
use node115_assets::{Px, Side, SpotAsset, Token, Wei};
use node115_orderbook::would_cross;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpotMatchEntry {
    /// At 0x23f1759 the first maker has yet to be read.
    Crossing { pending: SpotBookOrder, price: Px },
    /// At 0x23f30b3 the reservation is live. Append must not charge it again.
    Reserved {
        pending: SpotBookOrder,
        token: Token,
        amount: Wei,
    },
}

impl Exchange {
    /// 0x3c0fe80 checks membership of the base in the quote table.
    /// It never reads that entry's halt byte.
    pub fn spot_price_allowed(
        &self,
        asset: SpotAsset,
        side: Side,
        price: Px,
    ) -> Result<bool, OrderError> {
        let pair = self
            .spot_meta
            .universe
            .get(asset.0 as usize)
            .ok_or(OrderError::InvalidLayout)?;
        if pair.quote != Token(0) || !self.spot_orders.quote_halted.contains_key(&pair.base) {
            return Ok(true);
        }
        let unit = self
            .spot_meta
            .usdc_wei_per_base_sz(pair.base)
            .map_err(OrderError::Metadata)?;
        let delta = price.0 as f64 / unit as f64 - 1.0;
        let adverse = if side == Side::Ask { -delta } else { delta };
        Ok(adverse <= 0.2)
    }

    /// New ordinary limits up to the first maker or the first append.
    /// A rejection after allocation retains the consumed order ID.
    pub fn enter_spot_limit(
        &mut self,
        request: &PlacementRequest<'_, SpotAsset>,
        accounts: &mut AccountState,
        now: ExchangeTime,
        priority_alo: bool,
    ) -> Result<SpotMatchEntry, OrderError> {
        let pending = self.allocate_spot_limit(request, accounts, now, priority_alo)?;
        let asset = pending.asset;
        let order = &pending.order;
        let (bid, ask) = self
            .spot_orders
            .books
            .get(&asset)
            .map(|b| b.bbo())
            .unwrap_or_default();
        let opposite = match order.side {
            Side::Bid => ask,
            Side::Ask => bid,
        };
        if let Some(price) = opposite.filter(|_| would_cross(order.side, order.limit_px, opposite))
        {
            if !self.spot_price_allowed(asset, order.side, price)? {
                return Err(OrderError::Market {
                    external: self.external_spot(asset, accounts)?,
                    reason: (1_u64 << 63) | 19,
                });
            }
            return Ok(SpotMatchEntry::Crossing { pending, price });
        }
        let (token, amount) = self.reserve_spot_rest(&pending, order.sz.0, accounts)?;
        Ok(SpotMatchEntry::Reserved {
            pending,
            token,
            amount,
        })
    }

    /// 0x23f2f0d checks the shared cap before the limit price.
    /// 0x3c0de20 computes the reservation from the remaining size.
    pub(crate) fn reserve_spot_rest(
        &self,
        pending: &SpotBookOrder,
        remaining: u64,
        accounts: &mut AccountState,
    ) -> Result<(Token, Wei), OrderError> {
        let order = &pending.order;
        let asset = pending.asset;
        let external = self.external_spot(asset, accounts)?;
        let reject = |reason| OrderError::Market {
            external,
            reason: (1_u64 << 63) | reason,
        };
        if !self.open_orders.allows_rest(order.user, order.reduce_only) {
            return Err(reject(24));
        }
        if !self.spot_price_allowed(asset, order.side, order.limit_px)? {
            return Err(reject(19));
        }
        let (token, amount) =
            self.spot_reservation(asset, order.side, order.limit_px.0, remaining)?;
        let amount = amount.ok_or_else(|| reject(18))?;
        if token.0 as usize >= self.spot_meta.tokens.len() {
            return Err(reject(18));
        }
        if amount != 0 {
            // 0x3bf4b00 requires the user. A vacant token entry is
            // materialized even on the insufficient-balance path.
            let balances = accounts
                .rewards
                .spot
                .user_states
                .get_mut(&order.user)
                .ok_or_else(|| reject(18))?;
            let row = balances.entry(token.0 as usize).or_default();
            row.hold = row
                .hold
                .checked_add(amount)
                .filter(|&v| v <= row.total)
                .ok_or_else(|| reject(18))?;
        }
        Ok((token, Wei(amount)))
    }
}
