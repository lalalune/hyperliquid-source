//! State changes at #115 0x38bc000 after validation.
//! See RE-001-node115-hyperliquidity-seed-38bc000/registry.py.

use super::{validate_hyperliquidity_seed, SeedCheckInput};
use std::collections::BTreeMap;
use std::num::NonZeroU64;

/// Six request words read by the seed function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedOrder {
    pub start_price: u64,
    pub spot: u64,
    pub order_size: u64,
    pub levels: u64,
    pub seeded_levels: u64,
    pub funding_cap: u64,
}

/// Resolved spot and base-token data. An absent balance supplies two zero words.
#[derive(Clone, Copy, Debug)]
pub struct SeedMarket<'a> {
    pub total: u64,
    pub hold: u64,
    pub quote_token: u64,
    pub max_supply: Option<u64>,
    /// Validated 10^(base wei decimals - base size decimals).
    pub base_wei_per_sz: NonZeroU64,
    /// Quote wei decimals minus base size decimals.
    pub tick_exponent: u8,
    pub special_tick: bool,
    pub token_name: &'a str,
}

impl SeedMarket<'_> {
    // 0x434f660 divides supply first only when the full product overflows.
    fn market_cap(&self, price: u64) -> Option<u64> {
        let supply = self.max_supply?;
        let scale = self.base_wei_per_sz;
        match supply.checked_mul(price) {
            Some(product) => Some(product / scale),
            None => (supply / scale).checked_mul(price),
        }
    }
}

/// At insertion all level order slots are empty. Only the prices and size persist here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedRange {
    pub prices: Vec<u64>,
    pub order_size: u64,
}

/// Logical contents of the seed map. A present key with no range is an empty seed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedRegistry {
    pub by_spot: BTreeMap<u64, Option<SeedRange>>,
}

impl SeedRegistry {
    /// On success write the requested starting price to the caller's context
    /// word (+0x108), register the spot and return the funding cost.
    pub fn seed(
        &mut self,
        order: SeedOrder,
        market: SeedMarket<'_>,
        context_price: &mut u64,
    ) -> Result<u64, &'static str> {
        let input = SeedCheckInput {
            start_price: order.start_price,
            order_size: order.order_size,
            levels: order.levels,
            seeded_levels: order.seeded_levels,
            funding_cap: order.funding_cap,
            already_exists: self.by_spot.contains_key(&order.spot),
            held_balance: market.total,
            has_token_hold: market.hold != 0,
            quote_is_usdc: market.quote_token == 0,
            has_max_supply: market.max_supply.is_some(),
            base_wei_per_sz: market.base_wei_per_sz.get(),
            decimals_diff: market.tick_exponent,
            is_special_token: market.special_tick,
            token_name: market.token_name,
        };
        let seed = validate_hyperliquidity_seed(&input, |px| market.market_cap(px))?;
        let range = (!seed.levels.is_empty()).then_some(SeedRange {
            prices: seed.levels,
            order_size: order.order_size,
        });
        *context_price = order.start_price;
        self.by_spot.insert(order.spot, range);
        Ok(seed.cost)
    }
}
