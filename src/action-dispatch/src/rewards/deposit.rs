//! 0x2c3d2e0, shared by both staking deposit forms. The +0xfb0
//! staking write precedes the second spot check and is not rolled back.
use super::scale;
use crate::{
    accounts::{staking_time, AccountState},
    admission::TIMED_ROUTER_MAX_CWITHDRAW_WORD as LIMIT,
    selection::{Admission, DispatchError, HandlerContext},
};
use action_wire::Address;
use DispatchError::{InvalidReference, Overflow, Rejected};

impl Admission<'_> {
    /// Enter directly or resume after 0x2a88af0. The caller of a wrapped
    /// deposit still owns restoration, including when this returns an error.
    pub fn after_stake_preparation(
        &mut self,
        user: Address,
        amount: u64,
        ctx: &HandlerContext,
    ) -> Result<(), DispatchError> {
        let counter = self.accounts.outcomes.split_count;
        self.accounts.outcomes.split_count = counter.saturating_add(1);
        let result = self
            .accounts
            .deposit_stake(user, self.selector.deposit_token, amount, ctx);
        let counter = &mut self.accounts.outcomes.split_count;
        *counter = counter.saturating_sub(1);
        result
    }
}

impl AccountState {
    fn deposit_stake(
        &mut self,
        user: Address,
        token: Option<usize>,
        amount: u64,
        ctx: &HandlerContext,
    ) -> Result<(), DispatchError> {
        if amount >= LIMIT {
            return Err(Overflow(amount));
        }
        let token = token.ok_or(Rejected(0x10a))?;
        if amount == 0 {
            return Err(Rejected(0x30));
        }
        let spot = &mut self.rewards.spot;
        let low = Rejected(0x2d);
        // 0x3bf4fa0 only probes. No user, balance or stake row is
        // allocated for an unfunded request.
        let balance = spot
            .user_states
            .get_mut(&user)
            .and_then(|rows| rows.get_mut(&token))
            .ok_or(low)?;
        let held = balance
            .hold
            .checked_add(amount)
            .filter(|&n| n <= balance.total)
            .ok_or(low)?;

        let liquid = self.staking.user_balances.entry(user).or_default();
        if let Some(&until) = self.staking_locks.get(&user) {
            if staking_time(ctx)? < until {
                return Err(Rejected(0x141));
            }
            self.staking_locks.remove(&user);
        }
        *liquid = liquid.checked_add(amount).ok_or(Rejected(0xc3))?;

        // 0x3bf4b00 also checks the token count. There was no intervening
        // spot mutation, so the checked hold from the first probe is valid.
        let spec = spot.tokens.get(token).ok_or(low)?;
        let price = self
            .rewards
            .valuation_prices
            .get(&token)
            .copied()
            .unwrap_or_default();
        if token != 0 && price != 0 && balance.entry_ntl == 0 {
            spec.wei_per_lot().map_err(|_| InvalidReference(0x49))?;
        }
        balance.hold = held;
        balance
            .apply_delta(token, true, amount, price != 0, |wei| {
                scale::entry(wei, token, price, |_| (spec.sz_decimals, spec.wei_decimals))
            })
            .map_err(|_| low)?;
        Ok(())
    }
}
