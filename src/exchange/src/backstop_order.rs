//! The order that the backstop liquidator of borrow-lend places in node #115: the price and
//! size chosen by `0x2c75420` and its twins `0x560b5f0` and `0x560b7f0`.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use l1_shared::hyperliquidity::price_tick;
use node115_assets::{meta::MetaError, SpotAsset, Token};
use node115_element_builder::Reserve;

use crate::reserve_vote::SpotView;
use crate::set_bole::{backstop_order_size, LiquidatorToken, MAX_BACKSTOP_VALUE};

/// The part of the oracle price given up when selling, at `0x458e48`.
pub const SELL_SLIPPAGE: f64 = 0.01;

/// The part paid on top of the oracle price when buying, at `0x459ca8`.
pub const BUY_SLIPPAGE: f64 = 0.005;

/// What the order needs to know about its pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairMarket {
    /// From `0x3c11570`. The target would divide by zero without a price.
    pub px: NonZeroU64,
    /// The smallest order value, from `0x3d1a070`.
    pub min_value: u64,
    /// The base token is in the map at `+0xd8`, whose prices have a fixed tick.
    pub fixed_tick: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackstopOrder {
    pub pair: usize,
    pub size: u64,
    pub px: u64,
    pub sell: bool,
}

/// What the liquidator wants to trade.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BackstopRequest {
    pub token: u64,
    pub sell: bool,
    /// In the token's wei.
    pub amount: u64,
    pub interval_s: f64,
}

/// `0x3695f00`: the first listed pair quoted in token 0, and the oracle price with slippage
/// on the pair's tick. A sell price is moved to the next tick above even when it is on one.
fn limit_px(
    request: &BackstopRequest,
    reserve: &Reserve,
    spot: &SpotView<'_>,
    market: impl Fn(usize) -> PairMarket,
) -> Result<Option<(usize, u64)>, MetaError> {
    let token = request.token;
    let len = spot.token_spots.len();
    let listed = usize::try_from(token)
        .ok()
        .and_then(|token| spot.token_spots.get(token))
        .ok_or(MetaError::SpotTokenOutOfBounds { token, len })?;
    for &pair in listed {
        let row = spot.meta.universe.get(pair);
        let row = row.ok_or(MetaError::SpotPairOutOfBounds {
            pair: pair as u64,
            len: spot.meta.universe.len(),
        })?;
        if row.quote != Token(0) {
            continue;
        }
        let factor = if request.sell {
            -SELL_SLIPPAGE + 1.0
        } else {
            BUY_SLIPPAGE + 1.0
        };
        let px = ((factor * reserve.oracle_px as f64).round() as u64).max(1);
        let digits = spot.meta.pair_price_decimals(SpotAsset(pair as u64))?;
        let tick = price_tick(px, digits, market(pair).fixed_tick);
        let ticks = (px / tick).saturating_add(u64::from(request.sell));
        return Ok(Some((pair, ticks.saturating_mul(tick).max(1))));
    }
    Ok(None)
}

/// `0x2c75420`. Returns `None` when no order is placed. An amount too small for one lot
/// places no sell order, but a buy order is still raised to the smallest order value.
pub fn backstop_order(
    request: &BackstopRequest,
    time_constant: Option<f64>,
    bounds: &BTreeMap<u64, LiquidatorToken>,
    reserves: &BTreeMap<u64, Reserve>,
    spot: &SpotView<'_>,
    market: impl Fn(usize) -> PairMarket,
) -> Result<Option<BackstopOrder>, MetaError> {
    let &BackstopRequest {
        token,
        sell,
        amount,
        interval_s,
    } = request;
    let Some(reserve) = reserves.get(&token).filter(|_| amount != 0) else {
        return Ok(None);
    };
    let Some((pair, mut px)) = limit_px(request, reserve, spot, &market)? else {
        return Ok(None);
    };
    if let Some(bounds) = bounds.get(&token) {
        if sell {
            px = px.max(bounds.min_px);
        } else if bounds.max_px != 0 {
            px = px.min(bounds.max_px);
        }
    }
    let market = market(pair);
    // 0x2c7556e calls 0x434f580 with the requested token, which can differ
    // from the listed pair's base. Model its panic exits as metadata errors.
    let row = spot
        .meta
        .tokens
        .get(token as usize)
        .ok_or(MetaError::SpotTokenOutOfBounds {
            token,
            len: spot.meta.tokens.len(),
        })?;
    let lots = amount / row.wei_per_sz()?;
    let size = lots.min(MAX_BACKSTOP_VALUE / market.px);
    if sell && size == 0 {
        return Ok(None);
    }
    let px = NonZeroU64::new(px).expect("at least one tick");
    let size = backstop_order_size(time_constant, interval_s, size, px, market.min_value);
    Ok(size.map(|size| BackstopOrder {
        pair,
        size,
        px: px.get(),
        sell,
    }))
}
