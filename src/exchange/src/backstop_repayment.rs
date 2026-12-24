//! What the backstop liquidator of borrow-lend in node #115 does with its spot balances after its
//! own trading: `0x2c37ee0` with the arguments 4 and 6, its `0x2a88380` for each reserve, and the
//! operations repay and supply of `0x2a8bc40`.

use std::collections::BTreeMap;

use node115_element_builder::Reserve;

use crate::backstop_withdrawal::{
    account_value, accrue, least_amount, leave_least, wei_to_shares, WithdrawStop,
};
use crate::bole_position::{check_min_notional, LegFault, LegStatus, Position, UserPositions};
use crate::bole_reserve::{shares_to_wei_ceil, shares_to_wei_floor, BoleMathError, ReserveRecord};
use crate::liquidation_scan::{liquidator_margin, MarkFault};
use crate::liquidation_step::Accounts;
use crate::set_bole::{protocol_equity, SYSTEM_USER};
use crate::token_scaling::TokenDecimals;

/// The statuses with which an operation is refused. The pass drops them.
pub const SWITCHED_OFF: u8 = 10;
pub const NOT_POSSIBLE: u8 = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deposit {
    /// Operation 1.
    Supply,
    /// Operation 2.
    Repay,
}

/// The liquidator's spot balances.
pub trait SpotWallet {
    /// `0x269b140`: the total less what is on hold, or zero.
    fn available(&self, token: u64) -> u64;
    /// `0x3bfa910`.
    fn debit(&mut self, token: u64, amount: u64);
    /// `0x2a83ef0` from spot to spot. It moves nothing, but the exchange (`+0xab0`) and the user's
    /// row at `+0x9b0` both count it.
    fn count_move(&mut self, token: u64);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DepositStop {
    Status(u8),
    /// Where the target panics.
    Fault(MarkFault),
}

impl From<WithdrawStop> for DepositStop {
    /// The statuses of the calculations are all replaced by the same one.
    fn from(stop: WithdrawStop) -> Self {
        match stop {
            WithdrawStop::Status(_) => Self::Status(NOT_POSSIBLE),
            WithdrawStop::Fault(fault) => Self::Fault(MarkFault::Value(fault)),
        }
    }
}

impl From<BoleMathError> for DepositStop {
    fn from(_: BoleMathError) -> Self {
        Self::Status(NOT_POSSIBLE)
    }
}

impl From<LegFault> for DepositStop {
    fn from(fault: LegFault) -> Self {
        Self::Fault(MarkFault::Value(fault))
    }
}

use DepositStop::{Fault, Status};

/// `0x2bba100` for both operations: how much of `available` to use. A debt is repaid in full, or so
/// that at least the least amount stays. A supply keeps to the caps of the reserve and of the user,
/// and nothing is supplied if the user would then hold less than the least amount.
fn largest(
    deposit: Deposit,
    reserve: &Reserve,
    position: &Position,
    available: u64,
    least: u64,
) -> Result<u64, WithdrawStop> {
    if deposit == Deposit::Repay {
        let index = reserve.borrow_state.index;
        return leave_least(position.borrow.shares, index, available, least);
    }
    let side = &reserve.supply_state;
    let held = position.supply.shares;
    let mut amount = available;
    for (cap, used) in [
        (side.mint_cap, side.total_shares),
        (side.user_mint_cap, held),
    ] {
        let room = wei_to_shares(cap, side.index, false)?.saturating_sub(used);
        amount = amount.min(shares_to_wei_floor(room, side.index)?);
    }
    let after = held.saturating_add(wei_to_shares(amount, side.index, false)?);
    let enough = shares_to_wei_floor(after, side.index)? >= least;
    Ok(if enough { amount } else { 0 })
}

struct Plan {
    amount: u64,
    reserve: Reserve,
    position: Position,
}

/// One attempt, `0x2bb98a0` with `0x2bbf970`. The shares are rounded down. A repayment that covers
/// the debt becomes the debt, rounded up.
#[allow(clippy::too_many_arguments)]
fn plan(
    deposit: Deposit,
    token: u64,
    reserve: &Reserve,
    position: &Position,
    mut amount: u64,
    tokens: &[TokenDecimals],
    now: [u32; 3],
    fee_rate: u64,
) -> Result<Option<Plan>, DepositStop> {
    if amount == 0 {
        return Ok(None);
    }
    let repay = deposit == Deposit::Repay;
    let equity = protocol_equity(reserve)?;
    let (mut after, mut position) = (*reserve, *position);
    let (side, leg) = if repay {
        (&mut after.borrow_state, &mut position.borrow)
    } else {
        (&mut after.supply_state, &mut position.supply)
    };
    let (held, index) = (leg.shares, side.index);
    let mut shares = wei_to_shares(amount, index, false)?;
    let to_wei = if repay {
        if held <= shares {
            shares = held;
            amount = shares_to_wei_ceil(held, index)?;
        }
        leg.shares -= shares;
        let total = side.total_shares.checked_sub(shares);
        side.total_shares = total.ok_or(Status(NOT_POSSIBLE))?;
        shares_to_wei_ceil
    } else {
        leg.shares = held.saturating_add(shares);
        side.total_shares = side.total_shares.saturating_add(shares);
        // 0x2bbfb15 tests both caps again. The amount has been rounded down to fit them.
        shares_to_wei_floor
    };
    if amount == 0 {
        return Ok(None);
    }
    leg.carried = if repay {
        // The shares were not zero, or the amount would be.
        (u128::from(leg.carried) * u128::from(leg.shares) / u128::from(held)) as u64
    } else {
        leg.carried.saturating_add(amount)
    };
    let left = leg.shares;
    after.balances[0] = after.balances[0].saturating_add(amount);

    let mut record = ReserveRecord([0; 0xb0]);
    let words = [
        (0x10, after.oracle_px),
        (0x58, after.borrow_state.index),
        (0x78, after.supply_state.index),
    ];
    for (at, word) in words {
        record.0[at..at + 8].copy_from_slice(&word.to_le_bytes());
    }
    let mut positions = UserPositions::new();
    positions.insert(token, position);
    match check_min_notional(&positions, token, repay, &record, tokens)? {
        LegStatus::Accepted => {}
        refused => return Err(Status(refused as u8)),
    }
    // 0x36945b0 converts the leg on both sides of the change, then compares equity. Neither
    // conversion can be the only one to fail: `largest` and `check_value` do the same ones.
    to_wei(held, index)?;
    to_wei(left, index)?;
    if protocol_equity(&after)? < equity {
        return Err(Status(NOT_POSSIBLE));
    }

    accrue(&mut after, now, fee_rate);
    let funds = |reserve: &Reserve| reserve.balances[0].saturating_add(reserve.balances[1]);
    if funds(&after).checked_sub(funds(reserve)) != Some(amount) {
        return Err(Status(NOT_POSSIBLE));
    }
    Ok(Some(Plan {
        amount,
        reserve: after,
        position,
    }))
}

/// The part of the exchange state that a deposit changes or reads.
pub struct Pool<'a> {
    /// `+0x7bc`.
    pub enabled: bool,
    /// `+0x6c8`.
    pub reserves: &'a mut BTreeMap<u64, Reserve>,
    /// `+0x6f8`.
    pub accounts: &'a mut Accounts,
    /// `+0x6e8`.
    pub fee_rate: u64,
    pub tokens: &'a [TokenDecimals],
    pub now: [u32; 3],
}

impl Pool<'_> {
    fn position(&self, token: u64) -> Position {
        let positions = self.accounts.get(&SYSTEM_USER);
        let position = positions.and_then(|held| held.get(&token));
        position.copied().unwrap_or_default()
    }

    /// `0x2a8a360`, and `0x2a8a000` after the change: the liquidator's account must have a value.
    fn check_value(&self) -> Result<(), DepositStop> {
        let none = UserPositions::new();
        let positions = self.accounts.get(&SYSTEM_USER).unwrap_or(&none);
        let value = account_value(positions, self.reserves, self.tokens, None)?;
        liquidator_margin(&value).map_err(Fault)?;
        Ok(())
    }

    /// `0x2a8bc40` for the liquidator and no given amount. A refused attempt is repeated with 0.99
    /// and then 0.9 of the largest amount. The state stays as it was, except if the account has a
    /// value before the change but not after it.
    pub fn deposit(
        &mut self,
        deposit: Deposit,
        token: u64,
        wallet: &mut impl SpotWallet,
    ) -> Result<(), DepositStop> {
        if !self.enabled {
            return Err(Status(SWITCHED_OFF));
        }
        let position = self.position(token);
        let reserve = self.reserves.get(&token).ok_or(Status(NOT_POSSIBLE))?;
        let least = least_amount(reserve, token, self.tokens)?;
        let available = wallet.available(token);
        let largest = largest(deposit, reserve, &position, available, least)?;
        let attempt = |amount| {
            let (tokens, now, fee_rate) = (self.tokens, self.now, self.fee_rate);
            plan(
                deposit, token, reserve, &position, amount, tokens, now, fee_rate,
            )
        };
        let part = |factor: f64| attempt((largest as f64 * factor) as u64);
        let found = attempt(largest)
            .or_else(|_| part(0.99))
            .or_else(|_| part(0.9))?;
        let Some(plan) = found else {
            return Ok(());
        };
        self.check_value()?;
        wallet.debit(token, plan.amount);
        self.reserves.insert(token, plan.reserve);
        let positions = self.accounts.entry(SYSTEM_USER).or_default();
        positions.insert(token, plan.position);
        self.check_value()
    }

    /// `0x2c37ee0`. For each reserve, the liquidator repays what it owes. If it then owes nothing,
    /// it supplies the rest. The result is the statuses of refused operations, which the target
    /// drops.
    pub fn deposit_all(&mut self, wallet: &mut impl SpotWallet) -> Result<Vec<u8>, MarkFault> {
        let mut refused = Vec::new();
        let all: Vec<_> = self.reserves.keys().copied().collect();
        for token in all {
            wallet.count_move(token);
            for deposit in [Deposit::Repay, Deposit::Supply] {
                if deposit == Deposit::Supply && self.position(token).borrow.shares != 0 {
                    continue;
                }
                match self.deposit(deposit, token, wallet) {
                    Ok(()) => {}
                    Err(Status(status)) => refused.push(status),
                    Err(Fault(fault)) => return Err(fault),
                }
            }
        }
        Ok(refused)
    }
}
