//! Spot balance writes and fee collection, Linux #115 at 0x3c0c8b0.
//! RE-010-node115-exchange-spot-settlement.
use crate::{
    orchestrator::Exchange, spot_fees::SpotCharge, spot_match_size::SpotFeeRequest,
    trading::OrderError, Address,
};
use action_dispatch::accounts::AccountState;
use action_wire::user::orders::Builder;
use clearinghouse::spot_clearinghouse::{SpotFillDeltaAccumulator, SpotFillDeltaInput};
use node115_assets::{OverflowSink, Side, SpotAsset, Token, Wei};
use OrderError::InvalidLayout;

/// 0x288-byte fill, restricted to settlement inputs. The caller has
/// already reserved the taker's spend alongside the maker's resting hold.
#[derive(Clone, Copy, Debug)]
pub struct SpotTrade<'a> {
    pub asset: SpotAsset,
    pub price: u64,
    pub lots: u64,
    pub taker_side: Side,
    /// Bid then ask.
    pub sides: [(Address, Option<&'a Builder>); 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpotSettlement {
    /// Bid then ask. The outcome path writes two empty fee records.
    pub charges: [SpotCharge; 2],
    /// Base then quote. The two reports at 0x3c0d6ca precede any
    /// subtraction from the collected fees for the corresponding token.
    pub fee_deficits: [bool; 2],
}

// 0x3d4e560. The clearinghouse field named is_bid takes the raw
// side byte here, which is one on an ask. Its credit and debit fields
// refer to the fee pool. A charge reduces the user's incoming token,
// and a rebate credits the token the user spent.
pub(super) fn fee_delta(
    totals: &mut SpotFillDeltaAccumulator,
    side: Side,
    charge: SpotCharge,
    scale: u64,
    price: u64,
) -> Result<(u64, Option<u64>), OrderError> {
    let before = *totals;
    let flags = totals
        .record_fill(&SpotFillDeltaInput {
            is_bid: side == Side::Ask,
            credit_raw: charge.fees.debit,
            debit_raw: charge.fees.rebate,
            mul_scale: scale,
            div_scale: price,
            primary_fee: charge.fees.referral.map(|(_, amount)| amount),
            secondary_fee: charge.builder_amount,
            builder_fee: charge.fees.trial,
        })
        .map_err(|_| InvalidLayout)?;
    let (fee, rebate) = match side {
        Side::Bid => (
            totals.base_credit - before.base_credit,
            totals.quote_debit - before.quote_debit,
        ),
        Side::Ask => (
            totals.quote_credit - before.quote_credit,
            totals.base_debit - before.base_debit,
        ),
    };
    Ok((fee, flags.debited.then_some(rebate)))
}

pub(super) fn credit(accounts: &mut AccountState, user: Address, token: Token) -> &mut u64 {
    let index = token.0 as usize;
    accounts
        .rewards
        .credited_tokens
        .entry(user)
        .or_default()
        .insert(index);
    &mut accounts
        .rewards
        .spot
        .user_states
        .entry(user)
        .or_default()
        .entry(index)
        .or_default()
        .total
}

impl Exchange {
    /// 0x3d4e900 preserves a present recipient even for a zero payment.
    fn spot_deployer_payment(&self, token: Token, net: u64) -> Option<(Address, u64)> {
        let &(user, units) = self.spot_orders.deployer_shares.get(&token)?;
        let rate = units as f64 / 100_000.;
        let amount = if self.spot_orders.quote_halted.contains_key(&token) || rate > 1.01 {
            0
        } else {
            (rate * net as f64) as u64
        };
        Some((user, amount))
    }

    pub(super) fn collect_spot_fee(
        &self,
        accounts: &mut AccountState,
        token: Token,
        incoming: u64,
        outgoing: u64,
        sink: &mut impl OverflowSink,
    ) -> bool {
        let key = token.0 as usize;
        let Some(mut net) = incoming.checked_sub(outgoing) else {
            let collected = accounts
                .rewards
                .spot
                .token_fees_collected
                .entry(key)
                .or_default();
            *collected = Wei(*collected).sat_sub(Wei(outgoing - incoming), sink).0;
            return true;
        };
        if let Some((user, payment)) = self.spot_deployer_payment(token, net) {
            let balance = credit(accounts, user, token);
            *balance = Wei(*balance).sat_add(Wei(payment), sink).0;
            net = Wei(net).sat_sub(Wei(payment), sink).0;
        }
        let collected = accounts
            .rewards
            .spot
            .token_fees_collected
            .entry(key)
            .or_default();
        *collected = Wei(*collected).sat_add(Wei(net), sink).0;
        false
    }

    /// The two gross products and both spend totals are checked first.
    /// None indicates the early exit with no balance or fee writes.
    pub fn settle_spot_fill(
        &self,
        accounts: &mut AccountState,
        trade: SpotTrade<'_>,
        mode: u8,
        sink: &mut impl OverflowSink,
    ) -> Result<Option<SpotSettlement>, OrderError> {
        let SpotTrade {
            asset,
            price,
            lots,
            taker_side,
            sides,
        } = trade;
        if price == 0 || lots == 0 || sides[0].0 == sides[1].0 {
            return Err(InvalidLayout);
        }
        let pair = self
            .spot_meta
            .universe
            .get(asset.0 as usize)
            .ok_or(InvalidLayout)?;
        let tokens = [pair.base, pair.quote];
        if pair.base == pair.quote || pair.quote.0 as usize >= self.spot_meta.tokens.len() {
            return Err(InvalidLayout);
        }
        let scale = self
            .spot_meta
            .tokens
            .get(pair.base.0 as usize)
            .ok_or(InvalidLayout)?
            .wei_per_sz()
            .map_err(OrderError::Metadata)?;
        let (Some(base), Some(quote)) = (scale.checked_mul(lots), price.checked_mul(lots)) else {
            return Ok(None);
        };
        let gross = [base, quote];
        for (i, (user, _)) in sides.iter().enumerate() {
            let spent = tokens[1 - i];
            let total = accounts
                .rewards
                .spot
                .user_states
                .get(user)
                .and_then(|b| b.get(&(spent.0 as usize)))
                .map_or(0, |b| b.total);
            if total < gross[1 - i] {
                return Ok(None);
            }
        }
        let mut charges = [SpotCharge {
            fees: Default::default(),
            builder_amount: None,
        }; 2];
        let mut totals = SpotFillDeltaAccumulator::default();
        // 0x3c0d096 skips the quote for class two, including a
        // reverse index whose outcome row is absent.
        let order_state = &self.spot_orders;
        let exempt = !order_state.quote_halted.contains_key(&pair.base)
            && (order_state.classified.contains(&pair.base)
                || order_state.token_outcomes.contains_key(&pair.base));
        let mut plans = [(false, 0u64, 0u64); 2];
        for (i, (user, builder)) in sides.into_iter().enumerate() {
            let side = Side::from_raw_byte(i as u8);
            if !exempt {
                charges[i] = self.spot_fee_quote(
                    SpotFeeRequest {
                        asset,
                        user,
                        builder,
                        side,
                        mode,
                        taker: side == taker_side,
                        amount: quote,
                    },
                    accounts,
                )?;
            }
            let (charge, rebate) = fee_delta(&mut totals, side, charges[i], scale, price)?;
            let received = gross[i].checked_sub(charge).ok_or(InvalidLayout)?;
            let spent = tokens[1 - i];
            let user_balances = accounts.rewards.spot.user_states.get(&user);
            let spent_total = user_balances
                .and_then(|b| b.get(&(spent.0 as usize)))
                .ok_or(InvalidLayout)?
                .total;
            let spent_after_rebate = match rebate {
                Some(amount) => spent_total.checked_add(amount).ok_or(InvalidLayout)?,
                None => spent_total,
            };
            let new_spent = spent_after_rebate
                .checked_sub(gross[1 - i])
                .ok_or(InvalidLayout)?;
            let received_total = user_balances
                .and_then(|b| b.get(&(tokens[i].0 as usize)))
                .map_or(0, |b| b.total);
            let new_received = received_total.checked_add(received).ok_or(InvalidLayout)?;
            plans[i] = (rebate.is_some(), new_received, new_spent);
        }
        for (i, (user, _)) in sides.into_iter().enumerate() {
            let (has_rebate, new_received, new_spent) = plans[i];
            let spent = tokens[1 - i];
            if has_rebate {
                let _ = credit(accounts, user, spent);
            }
            *credit(accounts, user, tokens[i]) = new_received;
            let row = accounts
                .rewards
                .spot
                .user_states
                .get_mut(&user)
                .and_then(|b| b.get_mut(&(spent.0 as usize)))
                .ok_or(InvalidLayout)?;
            row.total = new_spent;
            row.hold = Wei(row.hold).sat_sub(Wei(gross[1 - i]), sink).0;
        }
        let fee_deficits = [
            self.collect_spot_fee(
                accounts,
                pair.base,
                totals.base_credit,
                totals.base_debit,
                sink,
            ),
            self.collect_spot_fee(
                accounts,
                pair.quote,
                totals.quote_credit,
                totals.quote_debit,
                sink,
            ),
        ];
        Ok(Some(SpotSettlement {
            charges,
            fee_deficits,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_assets::{NoopOverflowSink, SpotPairMeta, SpotTokenMeta};

    #[test]
    fn settle_spot_fill_leaves_state_unchanged_when_ask_credit_overflows() {
        let mut ex = Exchange::new();
        ex.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: 2,
                wei_decimals: 8,
            },
            SpotTokenMeta {
                sz_decimals: 2,
                wei_decimals: 8,
            },
        ];
        ex.spot_meta.universe = vec![SpotPairMeta {
            base: Token(1),
            quote: Token(0),
        }];
        // Mark base token classified so settlement runs without fee table setup.
        ex.spot_orders.classified.insert(Token(1));

        let buyer = [0x11; 20];
        let seller = [0x22; 20];
        let mut accounts = AccountState::default();
        {
            let buyer_quote = accounts
                .rewards
                .spot
                .user_states
                .entry(buyer)
                .or_default()
                .entry(0)
                .or_default();
            buyer_quote.total = 500_000;
            buyer_quote.hold = 500_000;

            let seller_state = accounts.rewards.spot.user_states.entry(seller).or_default();
            let seller_base = seller_state.entry(1).or_default();
            seller_base.total = 10_000_000;
            seller_base.hold = 10_000_000;
            let seller_quote = seller_state.entry(0).or_default();
            seller_quote.total = u64::MAX;
        }
        let before_states = accounts.rewards.spot.user_states.clone();
        let before_credited = accounts.rewards.credited_tokens.clone();

        let trade = SpotTrade {
            asset: SpotAsset(0),
            price: 100,
            lots: 1,
            taker_side: Side::Bid,
            sides: [(buyer, None), (seller, None)],
        };
        let err = ex
            .settle_spot_fill(&mut accounts, trade, 0, &mut NoopOverflowSink)
            .unwrap_err();
        assert_eq!(err, InvalidLayout);
        assert_eq!(
            accounts.rewards.spot.user_states, before_states,
            "buyer balances must not be partially mutated when ask side fails"
        );
        assert_eq!(
            accounts.rewards.credited_tokens, before_credited,
            "credited_tokens must not be dirtied when settlement fails"
        );
    }
}
