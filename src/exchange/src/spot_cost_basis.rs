//! Participant entry notionals at 0x241acaf and 0x241accf on Linux #115.
//! RE-010-node115-exchange-spot-cost-basis.
use crate::{
    orchestrator::Exchange, spot_fill::SpotFill, token_scaling::mul_div_with_scale,
    trading::OrderError,
};
use action_dispatch::accounts::AccountState;
use clearinghouse::spot_clearinghouse::ENTRY_NTL_PROPORTIONAL_SCALE_LIMIT;
use node115_assets::{Side, Token};

/// 0x3c201e0. A zero quotient is absent. On overflow divide an
/// exact operand first, or the larger operand if neither divides evenly.
fn base_price(rate: u64, price: u64, scale: u64) -> Option<u64> {
    let amount = if let Some(product) = rate.checked_mul(price) {
        product / scale
    } else if rate.is_multiple_of(scale) {
        (rate / scale).checked_mul(price)?
    } else if price.is_multiple_of(scale) {
        (price / scale).checked_mul(rate)?
    } else {
        (rate.max(price) / scale).checked_mul(rate.min(price))?
    };
    (amount != 0).then_some(amount)
}

fn update(entry: &mut u64, before: u64, delta: u64, price: u64, scale: u64, debit: bool) {
    if debit {
        let left = before.saturating_sub(delta);
        if *entry == 0 {
            *entry = mul_div_with_scale(left, price, scale).unwrap_or(0);
        } else if *entry < ENTRY_NTL_PROPORTIONAL_SCALE_LIMIT {
            // 0x3c0e101 and 0x3c0e44d divide before multiplying.
            let fraction = if before == 0 {
                0.0
            } else {
                left as f64 / before as f64
            };
            *entry = (*entry as f64 * fraction) as u64;
        }
    } else if price != 0 {
        let amount = if *entry == 0 {
            before.checked_add(delta).unwrap_or(delta)
        } else {
            delta
        };
        if let Some(value) =
            mul_div_with_scale(amount, price, scale).and_then(|n| entry.checked_add(n))
        {
            *entry = value;
        }
    }
}

impl Exchange {
    /// A tag-eight event uses the participant's pre-trade totals even
    /// after the settlement pass has changed the live balances. Return
    /// the base cost basis captured before either notional write.
    pub fn update_spot_cost_basis(
        &self,
        accounts: &mut AccountState,
        fill: &SpotFill,
        side: Side,
    ) -> Result<u64, OrderError> {
        let trade = fill.placement;
        let pair = self
            .spot_meta
            .universe
            .get(trade.asset.0 as usize)
            .ok_or(OrderError::InvalidLayout)?;
        let participant = &fill.sides[side.as_u8() as usize];
        let user = participant.user;
        let states = &mut accounts.rewards.spot.user_states;
        let prior = states
            .get(&user)
            .and_then(|balances| balances.get(&(pair.base.0 as usize)))
            .map_or(0, |balance| balance.entry_ntl);
        let [base_before, quote_before] = participant.before;
        if pair.base != Token(0) {
            let scale = self.priority_scale(pair.base)?;
            if let Some(delta) = trade.lots.checked_mul(scale) {
                // A literal zero trade price skips the conversion but
                // can still reduce an existing basis on the ask side.
                let price = if fill.price == 0 {
                    Some(0)
                } else {
                    base_price(
                        self.priority_price(pair.quote)?,
                        fill.price,
                        self.priority_scale(pair.quote)?,
                    )
                };
                if let Some(price) = price {
                    let balance = states
                        .entry(user)
                        .or_default()
                        .entry(pair.base.0 as usize)
                        .or_default();
                    update(
                        &mut balance.entry_ntl,
                        base_before,
                        delta,
                        price,
                        scale,
                        side == Side::Ask,
                    );
                }
            }
        }
        if pair.quote != Token(0) {
            let price = self.priority_price(pair.quote)?;
            let scale = self.priority_scale(pair.quote)?;
            let balance = states
                .entry(user)
                .or_default()
                .entry(pair.quote.0 as usize)
                .or_default();
            update(
                &mut balance.entry_ntl,
                quote_before,
                trade.notional,
                price,
                scale,
                side == Side::Bid,
            );
        }
        Ok(prior)
    }
}
