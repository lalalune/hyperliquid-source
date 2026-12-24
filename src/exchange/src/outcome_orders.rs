//! Indexed outcome markets on node #115. See RE-010-node115-exchange-outcome-orders.
use crate::{
    orchestrator::Exchange,
    spot_orders::SpotOrder,
    trading::{OrderContext, OrderError},
};
use action_dispatch::{accounts::AccountState, outcome::State};
use node115_assets::{Side, SpotAsset};

mod spot_paired_check;

pub(crate) const OUTCOME_UNIT: u64 = 100_000_000;
pub(crate) const OUTCOME_TICK: u64 = 1_000;
const INDEX_START: u32 = 100_000_000;
const INVALID: OrderError = OrderError::Status(0x195);

/// 0x3c11570 and 0x3c11b90. Zero denotes a missing price. On indexed
/// markets, the opposite book can improve either side of the quoted pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpotPrices {
    pub reference: u64,
    pub bid: u64,
    pub ask: u64,
}

pub(crate) fn single_pair(state: &State, token: usize) -> Option<SpotAsset> {
    let [index] = state.token_spot_pairs.get(&token)?.as_slice() else {
        return None;
    };
    Some(SpotAsset(*index as u64))
}

impl Exchange {
    /// 0x46aac00 requires an exact round trip from the external id through
    /// the side token, unique pair and base-token reverse lookup.
    pub(crate) fn resolve_spot_asset(
        &self,
        external: u32,
        state: &AccountState,
    ) -> Result<(SpotAsset, Option<u64>), OrderError> {
        match external {
            10_000..110_000 => {
                let index = (external - 10_000) as usize;
                let base = self.spot_meta.universe.get(index).ok_or(INVALID)?.base;
                if self.spot_orders.classified.contains(&base)
                    || self.spot_orders.token_outcomes.contains_key(&base)
                {
                    return Err(INVALID);
                }
                Ok((SpotAsset(index as u64), None))
            }
            INDEX_START.. => {
                let packed = external - INDEX_START;
                let id = u64::from(packed / 10);
                let side = (packed % 10) as usize;
                let rows = &state.outcomes;
                let tokens = rows.outcomes.get(&id).ok_or(INVALID)?.tokens;
                let token = *tokens.get(side).ok_or(INVALID)?;
                let asset = single_pair(rows, token).ok_or(INVALID)?;
                let base = self
                    .spot_meta
                    .universe
                    .get(asset.0 as usize)
                    .ok_or(INVALID)?
                    .base;
                if self.spot_orders.token_outcomes.get(&base) != Some(&id)
                    || tokens.iter().position(|&t| t == base.0 as usize) != Some(side)
                {
                    return Err(INVALID);
                }
                Ok((asset, Some(id)))
            }
            _ => {
                self.resolve_perp_asset_id(external)?;
                Err(OrderError::Status(0x67))
            }
        }
    }

    fn levels(&self, index: SpotAsset) -> (u64, u64, u64) {
        let Some(book) = self.spot_orders.books.get(&index) else {
            return (0, 0, 0);
        };
        let (bid, ask) = book.bbo();
        (
            bid.map_or(0, |p| p.0),
            ask.map_or(0, |p| p.0),
            book.last_trade_px().map_or(0, |p| p.0),
        )
    }

    // 0x3c06980 independently resolves the opposite book through its base
    // token. A missing reverse entry can invalidate a quote even when the
    // selected market has already passed 0x46aac00.
    fn inverse_available(&self, asset: SpotAsset, rows: &State) -> bool {
        let Some(pair) = self.spot_meta.universe.get(asset.0 as usize) else {
            return false;
        };
        let Some(&id) = self.spot_orders.token_outcomes.get(&pair.base) else {
            return false;
        };
        let Some(row) = rows.outcomes.get(&id) else {
            return false;
        };
        let base = pair.base.0 as usize;
        let other = row.tokens[usize::from(row.tokens[0] == base)];
        other != base && single_pair(rows, other).is_some()
    }

    pub fn spot_order_prices(
        &self,
        asset: SpotAsset,
        state: &AccountState,
    ) -> Result<SpotPrices, OrderError> {
        let base = self
            .spot_meta
            .universe
            .get(asset.0 as usize)
            .ok_or(INVALID)?
            .base;
        let (bid, ask, last) = self.levels(asset);
        let mut prices = SpotPrices {
            reference: self.spot_orders.reference(asset),
            bid,
            ask,
        };
        if self.spot_orders.classified.contains(&base) {
            return Ok(prices);
        }
        let Some(&id) = self.spot_orders.token_outcomes.get(&base) else {
            return Ok(prices);
        };
        let rows = &state.outcomes;
        let Some(row) = rows.outcomes.get(&id) else {
            return Ok(prices);
        };
        let [Some(first), Some(second)] = row.tokens.map(|t| single_pair(rows, t)) else {
            return Ok(prices);
        };
        let opposite = if asset == first {
            second
        } else if asset == second {
            first
        } else {
            return Ok(prices);
        };
        let (other_bid, other_ask, other_last) = self.levels(opposite);
        // 0x469f430 swaps sides on inversion. Failure of either price
        // conversion at 0x3c06980 discards the combined quote.
        if !self.inverse_available(opposite, rows)
            || other_bid >= OUTCOME_UNIT
            || other_ask >= OUTCOME_UNIT
        {
            return Ok(prices);
        }
        if other_ask != 0 {
            prices.bid = bid.max(OUTCOME_UNIT - other_ask);
        }
        if other_bid != 0 {
            let implied = OUTCOME_UNIT - other_bid;
            prices.ask = if ask == 0 { implied } else { ask.min(implied) };
        }
        // 0x3c059f0 returns the two last trades in outcome side order.
        // Its first word also acts as the option tag at 0x3c1178b.
        // With side one selected that word is side zero's inverted price, so
        // a missing side-zero trade gives OUTCOME_UNIT (0x3c06b03), not zero.
        if other_last >= OUTCOME_UNIT || (first == asset && last == 0) {
            return Ok(prices);
        }
        let mut points = [0; 6];
        points[0] = last;
        points[1] = OUTCOME_UNIT - other_last;
        let mut count = 2;
        for price in [prices.bid, prices.ask] {
            if price != 0 {
                points[count..count + 2].fill(price);
                count += 2;
            }
        }
        points[..count].sort_unstable();
        let median = points[count / 2 - 1].midpoint(points[count / 2]);
        if median != 0 {
            prices.reference = median;
        }
        Ok(prices)
    }

    /// 0x22f0470, after both upper notional checks. Selling at least the
    /// current number of whole lots bypasses this minimum.
    pub(crate) fn check_outcome_minimum(
        &self,
        row: &SpotOrder,
        external: u32,
        prices: SpotPrices,
        context: &OrderContext,
        state: &AccountState,
    ) -> Result<(), OrderError> {
        let pair = &self.spot_meta.universe[row.asset.0 as usize];
        let token = pair.base.0 as usize;
        if row.side == Side::Ask {
            let total = state
                .rewards
                .spot
                .user_states
                .get(&context.user)
                .and_then(|balances| balances.get(&token))
                .map_or(0, |b| b.total);
            let scale = self.spot_meta.tokens[token]
                .wei_per_sz()
                .map_err(OrderError::Metadata)?;
            if row.lots >= total / scale {
                return Ok(());
            }
        }
        let price = match row.side {
            Side::Ask => row.price.max(prices.bid),
            Side::Bid if prices.ask != 0 => row.price.min(prices.ask),
            Side::Bid => row.price,
        };
        let amount = u128::from(price) * u128::from(row.lots);
        if amount < u128::from(OUTCOME_UNIT)
            && context.user != [0xff; 20]
            && context.user != [0xee; 20]
        {
            return Err(OrderError::MinimumNotional {
                external,
                quote: pair.quote,
                limit_bits: 1.0_f64.to_bits(),
            });
        }
        Ok(())
    }
}
