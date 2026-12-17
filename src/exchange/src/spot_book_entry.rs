//! Prepared limit entry at 0x23e88a0 -> 0x23f0a80 on node #115.
//! RE-010-node115-exchange-spot-book-entry.
use crate::{
    clock::ExchangeTime,
    orchestrator::Exchange,
    outcome_orders::{OUTCOME_TICK, OUTCOME_UNIT},
    perp_pretrade::limit_tif,
    placement::PlacementRequest,
    spot_orders::SpotOrder,
    trading::OrderError,
    Address,
};
use action_dispatch::accounts::AccountState;
use node115_assets::{Px, Side, SpotAsset, Sz};
use node115_orderbook::{
    mid_market_order_builder::tick_size_with_cap, tif_name_codec::Tif, would_cross,
    InsertOrderRequest, MAX_SIGNED_NOTIONAL_PRODUCT, SYSTEM_USER_EE, SYSTEM_USER_FF,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotBookOrder {
    pub asset: SpotAsset,
    pub order: InsertOrderRequest,
    pub priority: u32,
    /// Byte derived from the time in force at 0x23e8a80.
    pub market: bool,
}

impl Exchange {
    /// 0x22f0470. The full-balance sale exemption precedes both overflow
    /// checks. The two system addresses only bypass the lower bound.
    pub(crate) fn spot_notional_ok(
        &self,
        row: &SpotOrder,
        user: Address,
        state: &AccountState,
        (bid, ask): (u64, u64),
        minimum: u64,
    ) -> Result<bool, OrderError> {
        if row.side == Side::Ask {
            let token = self.spot_meta.universe[row.asset.0 as usize].base.0 as usize;
            let total = state
                .rewards
                .spot
                .user_states
                .get(&user)
                .and_then(|balances| balances.get(&token))
                .map_or(0, |b| b.total);
            let scale = self
                .spot_meta
                .tokens
                .get(token)
                .ok_or(OrderError::InvalidLayout)?
                .wei_per_sz()
                .map_err(OrderError::Metadata)?;
            if row.lots >= total / scale {
                return Ok(true);
            }
        }
        let price = match row.side {
            Side::Ask => row.price.max(bid),
            Side::Bid if ask != 0 => row.price.min(ask),
            Side::Bid => row.price,
        };
        let product = |price: u64| u128::from(price) * u128::from(row.lots);
        let ceiling = u128::from(MAX_SIGNED_NOTIONAL_PRODUCT);
        let effective = product(price);
        Ok(product(row.price) <= ceiling
            && effective <= ceiling
            && (effective >= u128::from(minimum)
                || user == SYSTEM_USER_EE
                || user == SYSTEM_USER_FF))
    }

    /// Single-book limits with an explicit size and no preset ID. The
    /// outer status handler runs after this point on a rejection.
    pub fn allocate_spot_limit(
        &mut self,
        request: &PlacementRequest<'_, SpotAsset>,
        accounts: &AccountState,
        now: ExchangeTime,
        priority_alo: bool,
    ) -> Result<SpotBookOrder, OrderError> {
        let row = request.order;
        if row.lots == 0 || row.price == 0 {
            return Err(OrderError::InvalidLayout);
        }
        let tif = limit_tif(row.order_type)?;
        let asset = row.asset;
        let pair = self
            .spot_meta
            .universe
            .get(asset.0 as usize)
            .ok_or(OrderError::InvalidLayout)?;
        let external = self.external_spot(asset, accounts)?;
        let reject = |code| OrderError::Market {
            external,
            reason: (1_u64 << 63) | code,
        };
        if self.spot_orders.quote_halted.get(&pair.quote) != Some(&false) {
            return Err(reject(23));
        }

        let (bid, ask) = self
            .spot_orders
            .books
            .get(&asset)
            .map(|book| book.bbo())
            .unwrap_or_default();
        let opposite = match row.side {
            Side::Bid => ask,
            Side::Ask => bid,
        };
        let crosses = would_cross(row.side, Px(row.price), opposite);
        let prices = (bid.unwrap_or(Px(0)).0, ask.unwrap_or(Px(0)).0);
        let market = matches!(tif, Tif::FrontendMarket | Tif::LiquidationMarket);
        if tif == Tif::Alo && crosses {
            let (bid, ask) = self
                .spot_meta
                .raw_pair_prices_to_f64(asset, prices.0, prices.1)
                .map_err(OrderError::Metadata)?;
            return Err(OrderError::PostOnlyCross {
                external,
                bid_bits: bid.to_bits(),
                ask_bits: ask.to_bits(),
            });
        }
        if (tif == Tif::Ioc || market) && !crosses {
            return Err(reject(8));
        }
        if request.bid != 0 {
            match tif {
                Tif::Ioc => {}
                Tif::Alo if priority_alo => {
                    if row.reduce_only {
                        return Err(reject(26));
                    }
                }
                _ => return Err(reject(25)),
            }
        }
        if row.reduce_only {
            return Err(reject(5));
        }
        if row.price > 1_000_000_000_000_000 {
            return Err(reject(0));
        }
        // 0x3d1a200 uses reverse-index membership, even for a stale key.
        let index = self.spot_orders.token_outcomes.get(&pair.base);
        let tick = if index.is_some() {
            OUTCOME_TICK
        } else {
            let decimals = self
                .spot_meta
                .pair_price_decimals(asset)
                .map_err(OrderError::Metadata)?;
            let cap = 10_u64
                .checked_pow(u32::from(decimals))
                .ok_or(OrderError::InvalidLayout)?;
            tick_size_with_cap(row.price, cap)
        };
        if !row.price.is_multiple_of(tick) {
            return Err(reject(0));
        }
        if self.spot_orders.classified.contains(&pair.base)
            || index.is_some_and(|key| !accounts.outcomes.outcomes.contains_key(key))
        {
            return Err(reject(20));
        }
        if index.is_none()
            && !self.spot_notional_ok(row, request.user, accounts, prices, 10 * OUTCOME_UNIT)?
        {
            return Err(OrderError::MinimumNotional {
                external,
                quote: pair.quote,
                limit_bits: 10.0_f64.to_bits(),
            });
        }
        let oid = self.next_order_id;
        self.next_order_id = oid.saturating_add(1);
        Ok(SpotBookOrder {
            asset,
            order: InsertOrderRequest {
                oid,
                user: request.user,
                side: row.side,
                limit_px: Px(row.price),
                sz: Sz(row.lots),
                tif,
                reduce_only: row.reduce_only,
                timestamp: now.unix_millis(),
                cloid: row.client_id,
                builder: None,
            },
            priority: request.bid,
            market,
        })
    }
}
