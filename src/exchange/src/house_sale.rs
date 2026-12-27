//! The last part of node #115's risk step for a named DEX, `0x2bf75d3..0x2bf78f0`: what the DEX's own
//! account sells of the positions that it took over. The prices are made in `0x294e1d0` and each order in
//! `0x276e270`.
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! Evidence: `research/work-items/RE-007-node115-i3916-risk-step-whole`, which interprets the target's
//! bytes for the whole step. Names are inferred, but for `half_life` and `max_slippage` of `hil`.

use clearinghouse::margin_user_state::HIP3_PERP_ASSET_STRIDE;
use clearinghouse::oracle_close::{ClearinghouseFault, PerpClearinghouseState};
use node115_orderbook::mid_market_order_builder::tick_size;

use crate::takeover_step::dex_address;
use crate::trading::notional_cap;

/// Every order is for at least this notional at its price, rounded up to a lot: 12 USDC (`0x276e533`).
pub const LEAST_NOTIONAL: u64 = 12_000_000;

/// The part of `hil` (exchange `+0x3830`) that shapes the orders.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct HouseParams {
    /// Byte `+0x3850`. With 0 the DEX's own account takes over and sells, with 1 it only sells.
    pub mode: u8,
    /// `+0x3830`, in seconds. Without it a position is sold as a whole.
    pub half_life: Option<f64>,
    /// `+0x3840`
    pub max_slippage: f64,
}

/// A reduce-only order of the DEX's own account, good till cancelled (order byte `+0x19` is 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HouseSale {
    pub asset: u64,
    /// The position is long.
    pub sells: bool,
    pub px: u64,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SaleStop {
    State(ClearinghouseFault),
    /// The asset has no size decimals, or 7 and more.
    Decimals(u64),
    /// A position of `i64::MIN` (`0x276e476`).
    Size,
}

impl From<ClearinghouseFault> for SaleStop {
    fn from(fault: ClearinghouseFault) -> Self {
        Self::State(fault)
    }
}

/// The orders, by asset. All prices are made before the first order. `elapsed` is the time since the last
/// step of any kind (clearinghouse `+0x4f0`), in seconds.
pub fn house_sales(
    ch: &PerpClearinghouseState,
    params: &HouseParams,
    elapsed: f64,
    size_decimals: impl Fn(u64) -> Option<u8>,
) -> Result<Vec<HouseSale>, SaleStop> {
    if ch.is_main_dex || params.mode > 1 {
        return Ok(Vec::new());
    }
    let account = ch.accounts.get(&dex_address(ch.dex_id));
    let mut sales = Vec::new();
    for (&asset, position) in account.into_iter().flat_map(|account| &account.positions) {
        if position.szi == 0 {
            continue;
        }
        let sells = position.szi > 0;
        let decimals = size_decimals(asset).ok_or(SaleStop::Decimals(asset))?;
        let px = limit(ch.oracle_mark(asset)?, sells, params.max_slippage, decimals)
            .ok_or(SaleStop::Decimals(asset))?;
        let held = i64::try_from(position.szi.unsigned_abs()).map_err(|_| SaleStop::Size)?;
        let local = (asset % HIP3_PERP_ASSET_STRIDE as u64) as usize;
        let meta = ch
            .asset_metas
            .get(local)
            .ok_or(ClearinghouseFault::PerpMetaOutOfBounds { asset })?;
        let table = ch.margin_tables.resolve(meta.margin_table_id)?;
        let most = notional_cap(table.tiers.first().map(|tier| tier.max_leverage), false, 1) / px;
        let part = (held as f64 * share(params.half_life, elapsed)) as i64;
        let size = most
            .min(part.max(0) as u64)
            .max(LEAST_NOTIONAL.div_ceil(px));
        sales.push(HouseSale {
            asset,
            sells,
            px,
            size,
        });
    }
    Ok(sales)
}

/// `0x294e314..`: the mark with the slippage, on a tick. As for other market prices a seller's price goes to
/// the next tick, also from an exact one.
fn limit(mark: i64, sells: bool, slippage: f64, decimals: u8) -> Option<u64> {
    let factor = 1.0 + if sells { -slippage } else { slippage };
    let rounded = (mark as u64 as f64 * factor).round();
    // 0x294e3b2: also an infinite price becomes 0.
    let rounded = if rounded.is_finite() {
        (rounded as u64).max(1)
    } else {
        1
    };
    let tick = tick_size(rounded, decimals)?;
    Some(
        // 0x294e458..0x294e462: the step up saturates as well.
        (rounded / tick)
            .saturating_add(u64::from(sells))
            .saturating_mul(tick)
            .max(1),
    )
}

/// `0x276e33f..0x276e3f7`: the first three terms of `1 - exp(-elapsed / half_life)`, or everything after more
/// than one half-life. After exactly one it is a half.
fn share(half_life: Option<f64>, elapsed: f64) -> f64 {
    let Some(half_life) = half_life.filter(|&half_life| half_life >= elapsed) else {
        return 1.0;
    };
    let x = -elapsed / half_life;
    let share = 1.0 - (x + 1.0 + x * x * 0.5);
    // 0 / 0
    if share.is_nan() {
        1.0
    } else {
        share.clamp(0.0, 1.0)
    }
}
