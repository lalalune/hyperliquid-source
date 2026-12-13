//! Positive priority bids during perpetual order preparation on node #115.
//! See RE-010-node115-exchange-priority for the three batch layouts.
use crate::{
    builder_fees::OrderAccounts,
    orchestrator::Exchange,
    token_scaling::{mul_div_with_scale, scale_div_rounded, PERCENT_DIV_BOUND},
    trading::{OrderContext, OrderError, PerpOrder},
};
use action_dispatch::{accounts::AccountState, order_batch::Batch};
use dex_registry::registry::Pdi;
use node115_assets::{MetaError, PerpAsset, Token};
use std::num::NonZeroU64;

const OVERFLOW: OrderError = OrderError::Status(0x6d);
const CONVERSION: OrderError = OrderError::Status(0x154);

impl Exchange {
    /// 0x294c250 uses both sides even for a non-crossing order. The
    /// notional here is independent of the oracle and the margin tier.
    pub fn perp_priority_cost(&self, order: &PerpOrder) -> Result<u64, OrderError> {
        if order.lots == 0 {
            return Err(OrderError::Status(0x62));
        }
        let (bid, ask) = self.perp_books.bbo(&order.asset);
        let midpoint = match (bid, ask) {
            (Some(b), Some(a)) if b.0 != 0 && a.0 != 0 => b.0.midpoint(a.0),
            _ => {
                let external = match order.asset.0 {
                    n @ 0..10_000 => n as u32,
                    n @ 10_000..99_900_000 => n as u32 + 100_000,
                    _ => u32::MAX,
                };
                return Err(OrderError::MissingMidpoint { external });
            }
        };
        order
            .price
            .max(midpoint)
            .checked_mul(order.lots)
            .filter(|&cost| cost < i64::MAX as u64)
            .ok_or(OVERFLOW)
    }

    pub(crate) fn priority_price(&self, token: Token) -> Result<u64, OrderError> {
        if let Some(&price) = self.token_prices.get(&token) {
            return Ok(price);
        }
        self.spot_meta
            .usdc_wei_per_base_sz(token)
            .map_err(OrderError::Metadata)
    }

    pub(crate) fn priority_scale(&self, token: Token) -> Result<u64, OrderError> {
        let tokens = &self.spot_meta.tokens;
        tokens
            .get(token.0 as usize)
            .ok_or(MetaError::SpotTokenOutOfBounds {
                token: token.0,
                len: tokens.len(),
            })
            .and_then(|row| row.wei_per_sz())
            .map_err(OrderError::Metadata)
    }

    /// 0x3c49220 falls back to the original amount on failed scaling or
    /// a result at or above the percentage conversion bound.
    pub(crate) fn priority_quote(&self, token: Token, amount: u64) -> Result<u64, OrderError> {
        let price = self.priority_price(token)?;
        let scale = if token == Token(0) {
            1
        } else {
            self.priority_scale(token)?
        };
        Ok(mul_div_with_scale(amount, price, scale)
            .filter(|&v| v < PERCENT_DIV_BOUND)
            .unwrap_or(amount))
    }

    /// 0x2c2ebc0 takes a materialized vector of asset and cost pairs. All
    /// book checks precede even the missing HYPE token error.
    pub fn priority_requirement(
        &self,
        costs: &[(PerpAsset, u64)],
        bid: u32,
    ) -> Result<u64, OrderError> {
        let hype = Token(
            self.end_state
                .special_token
                .ok_or(OrderError::Status(0x10a))?,
        );
        let mut total = 0_u64;
        for &(asset, cost) in costs {
            let dex = self
                .dex_registry
                .get(Pdi(asset.pdi().0 as usize))
                .map_err(|_| OrderError::InvalidLayout)?;
            if cost > u64::MAX / 10_000 {
                return Err(OVERFLOW);
            }
            let quote = self.priority_quote(dex.clearinghouse.quote_token, cost * 100)?;
            total = total.checked_add(quote).ok_or(OVERFLOW)?;
        }
        self.required_balance(hype, total, bid)
    }

    // Common tail of 0x2c2ebc0 (perpetuals) and 0x2c2e7e0 (spot).
    pub(crate) fn required_balance(
        &self,
        hype: Token,
        total: u64,
        bid: u32,
    ) -> Result<u64, OrderError> {
        let price = NonZeroU64::new(self.priority_price(hype)?).ok_or(OrderError::InvalidLayout)?;
        let wei =
            scale_div_rounded(total, self.priority_scale(hype)?, price, true).ok_or(CONVERSION)?;
        let fraction = f64::from(bid) / 100_000_000.0;
        if fraction > 1.01 {
            return Err(CONVERSION);
        }
        // Preserve the two distinct conversions through unsigned integers.
        let charge = (fraction * wei as f64).ceil() as u64;
        Ok(((charge as f64 * 1.001) as u64).saturating_add(1_000_000))
    }

    /// Finish admission for a dispatcher-checked order batch. The staking
    /// records are shared with the withdrawal handler. 0x3c3b8e0 reads
    /// liquid balance less pending withdrawals, excluding delegations.
    pub fn validate_perp_orders(
        &self,
        batch: &Batch,
        context: &OrderContext,
        accounts: &OrderAccounts<'_>,
        state: &AccountState,
    ) -> Result<Vec<PerpOrder>, OrderError> {
        self.prepare_perp_orders(batch, context, accounts, |owner, rows, bid| {
            let costs = rows
                .iter()
                .map(|row| self.perp_priority_cost(row).map(|cost| (row.asset, cost)))
                .collect::<Result<Vec<_>, _>>()?;
            let required = self.priority_requirement(&costs, bid)?;
            if required > state.staking.available_to_delegate(&owner) {
                return Err(OrderError::Status(0xb8));
            }
            Ok(())
        })
    }
}
