//! Final priority debit in node #115. See RE-010-node115-exchange-priority-debit.

use crate::{
    builder_fees::OrderAccounts,
    orchestrator::Exchange,
    placement::{Placement, PlacementBatch, PlacementGroup, PlacementRequest},
    placement_accounts::PlacementState,
    resting_priority::RestingAsset,
    token_scaling::{percent_div_with_scale, PERCENT_DIV_BOUND},
    trading::OrderError,
    Address,
};
use action_dispatch::accounts::AccountState;
use node115_assets::Token;

/// Four words per submitting address, in the order updated by 0x2c289b0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PriorityTotals {
    pub paid: u64,
    pub quote: u64,
    pub alias_net: i64,
    pub perp: i64,
}

impl Exchange {
    /// Return the amount actually debited. The admission check accounts
    /// for pending withdrawals. This step uses the full liquid balance.
    pub fn debit_priority(
        &mut self,
        user: Address,
        amount: u64,
        spot: bool,
        accounts: &OrderAccounts<'_>,
        state: &mut AccountState,
    ) -> Result<u64, OrderError> {
        let Some(token) = self.end_state.special_token else {
            return Ok(0);
        };
        let price = self.priority_price(Token(token))?;
        let owner = accounts.owner(user)?;
        let scale = self.priority_scale(Token(token))?;
        let balance = state.staking.user_balances.entry(owner).or_default();
        let paid = amount.min(*balance);
        *balance -= paid;

        // 0x2c28c2f rounds up to hundreds. 0x2c28c3e applies a second
        // bound to the expanded amount. Failed conversion still pays.
        let quote = percent_div_with_scale(paid, price, scale, true)
            .map(|q| q * 100)
            .filter(|&v| v < PERCENT_DIV_BOUND)
            .unwrap_or(0);
        let fees = state
            .rewards
            .spot
            .token_fees_collected
            .entry(token as usize)
            .or_default();
        *fees = fees.saturating_add(paid);
        let totals = self.priority_totals.entry(user).or_default();
        totals.paid = totals.paid.saturating_add(paid);
        totals.quote = totals.quote.saturating_add(quote);
        // The second bound guarantees the cast fits.
        if !spot {
            totals.perp = totals.perp.saturating_add(quote as i64);
        }
        if user != owner {
            totals.alias_net = totals.alias_net.saturating_add(quote as i64);
            let other = self.priority_totals.entry(owner).or_default();
            other.alias_net = other.alias_net.saturating_sub(quote as i64);
        }
        Ok(paid)
    }

    /// Settle the aggregate once, after all ordinary or priority placements.
    /// The result retains the requested total even when the balance caps it.
    pub fn place_and_settle<A: RestingAsset, E, S: PlacementState>(
        &mut self,
        group: PlacementGroup<'_, A>,
        accounts: &OrderAccounts<'_>,
        state: &mut S,
        mut execute: impl FnMut(&mut Self, &mut S, &PlacementRequest<'_, A>) -> Result<Placement<A>, E>,
    ) -> Result<PlacementBatch<E>, OrderError> {
        let (user, bid) = (group.user, group.bid);
        let batch =
            self.collect_book_placements(group, |ex, request| execute(ex, state, request))?;
        if bid != 0 {
            self.debit_priority(
                user,
                batch.priority_total,
                A::SPOT,
                accounts,
                state.accounts(),
            )?;
        }
        Ok(batch)
    }
}
