//! How the backstop liquidator of borrow-lend in node #115 withdraws what it has supplied:
//! `0x2a890d0` with its calculation `0x27622f0`, `0x2bb52a0`, `0x2bba100` and its write-back
//! `0x2a89500`, and the account value `0x2bbc750`.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use node115_element_builder::Reserve;

use crate::backstop_trading::{NO_RESERVE, VALUE_OUT_OF_RANGE};
use crate::bole_position::{LegFault, Position, UserPositions};
use crate::bole_reserve::{
    shares_to_wei_ceil, shares_to_wei_floor, BoleMathError, ReserveRecord, BOLE_MIN_LEG_NTL,
    BOLE_SCALE,
};
use crate::set_bole::protocol_equity;
use crate::token_scaling::{scale_div_rounded, scaled_percent_div, token_scale, TokenDecimals};

/// The pool's shares or cash do not cover the withdrawal (`0x2bb5c65`, `0x2bb5ceb`).
pub const POOL_TOO_SMALL: u8 = 5;

/// Not exactly the amount asked for could be withdrawn (`0x2a892a9`).
pub const AMOUNT_NOT_MET: u8 = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WithdrawStop {
    /// The status byte returned instead of `0x11`.
    Status(u8),
    /// Where the target panics, or divides by a price of zero.
    Fault(LegFault),
}

impl From<BoleMathError> for WithdrawStop {
    fn from(error: BoleMathError) -> Self {
        Self::Status(error as u8)
    }
}

use WithdrawStop::{Fault, Status};

/// An account's borrow-lend positions in token 0. Sums saturate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccountValue {
    /// Rounded up.
    pub borrowed: u64,
    /// Supplied tokens that have an LTV.
    pub collateral: u64,
    /// The collateral weighted with its LTV, with `(1 + ltv) / 2` and with `(2 + ltv) / 3`.
    /// Below an LTV of one half the last two are `2 ltv / (1 + ltv)` and `3 ltv / (1 + 2 ltv)`.
    pub weighted: [u64; 3],
    /// Supplied tokens without an LTV.
    pub other: u64,
}

/// `0x2bbc750`. The collateral in `unweighted` is left out of the weighted sums only.
pub fn account_value(
    positions: &UserPositions,
    reserves: &BTreeMap<u64, Reserve>,
    tokens: &[TokenDecimals],
    unweighted: Option<u64>,
) -> Result<AccountValue, WithdrawStop> {
    let mut sum = AccountValue::default();
    for (&token, position) in positions.iter() {
        let reserve = reserves.get(&token).ok_or(Status(NO_RESERVE))?;
        let value = |amount, round_up| {
            scaled_percent_div(amount, token as usize, reserve.oracle_px, round_up, tokens)
                .map_err(|error| Fault(LegFault::Metadata(error)))?
                .ok_or(Status(VALUE_OUT_OF_RANGE))
        };
        let supplied = shares_to_wei_floor(position.supply.shares, reserve.supply_state.index)?;
        let side = match reserve.ltv {
            Some(_) => &mut sum.collateral,
            None => &mut sum.other,
        };
        *side = side.saturating_add(value(supplied, false)?);
        let borrowed = shares_to_wei_ceil(position.borrow.shares, reserve.borrow_state.index)?;
        sum.borrowed = sum.borrowed.saturating_add(value(borrowed, true)?);
        if let Some(ltv) = reserve.ltv.filter(|_| unweighted != Some(token)) {
            for (sum, extra) in sum.weighted.iter_mut().zip(0..) {
                let amount = shares_to_wei_floor(supplied, weight(ltv, extra))?;
                *sum = sum.saturating_add(value(amount, false)?);
            }
        }
    }
    Ok(sum)
}

/// `(extra + ltv) / (extra + 1)`, or `(extra + 1) ltv / (1 + extra ltv)` below one half.
pub(crate) fn weight(ltv: u64, extra: u128) -> u64 {
    let (ltv, one) = (u128::from(ltv), u128::from(BOLE_SCALE));
    let weight = if ltv >= one / 2 {
        (ltv + extra * one) / (extra + 1)
    } else {
        ltv * (extra + 1) * one / (one + extra * ltv)
    };
    weight as u64 // at most the larger of the LTV and one
}

pub(crate) fn wei_to_shares(wei: u64, index: u64, round_up: bool) -> Result<u64, BoleMathError> {
    let index = NonZeroU64::new(index).ok_or(BoleMathError::DivisionByZero)?;
    scale_div_rounded(wei, BOLE_SCALE, index, round_up).ok_or(BoleMathError::Overflow)
}

/// [`BOLE_MIN_LEG_NTL`] in the token's own units, rounded up.
pub(crate) fn least_amount(
    reserve: &Reserve,
    token: u64,
    tokens: &[TokenDecimals],
) -> Result<u64, WithdrawStop> {
    let scale =
        token_scale(tokens, token as usize).map_err(|error| Fault(LegFault::Metadata(error)))?;
    let px = NonZeroU64::new(reserve.oracle_px).ok_or(Fault(LegFault::ZeroOraclePrice))?;
    let least = scale_div_rounded(BOLE_MIN_LEG_NTL, scale, px, true);
    Ok(least.ok_or(BoleMathError::Overflow)?)
}

/// How much of `amount` to take from `held` shares: all of it if nothing or at least `least`
/// would remain, otherwise what leaves `least`.
pub(crate) fn leave_least(
    held: u64,
    index: u64,
    amount: u64,
    least: u64,
) -> Result<u64, WithdrawStop> {
    if held <= wei_to_shares(amount, index, false)? {
        return Ok(amount);
    }
    let left = held.saturating_sub(wei_to_shares(amount, index, true)?);
    if shares_to_wei_floor(left, index)? >= least {
        return Ok(amount);
    }
    let spare = held.saturating_sub(wei_to_shares(least, index, true)?);
    Ok(shares_to_wei_floor(spare, index)?)
}

/// `0x2bba100` as `0x2bb52a0` calls it: what is supplied, rounded up, bounded by the pool's
/// cash. If less than [`BOLE_MIN_LEG_NTL`] would remain, the amount is lowered to leave that.
/// The account's value decides nothing here, but a value that fails is still refused.
fn largest(
    positions: &UserPositions,
    reserves: &BTreeMap<u64, Reserve>,
    token: u64,
    tokens: &[TokenDecimals],
) -> Result<u64, WithdrawStop> {
    let reserve = reserves.get(&token).ok_or(Status(NO_RESERVE))?;
    let held = positions.get(&token).map_or(0, |held| held.supply.shares);
    let index = reserve.supply_state.index;
    account_value(positions, reserves, tokens, None)?;
    let amount = shares_to_wei_ceil(held, index)?.min(reserve.balances[0]);
    let least = least_amount(reserve, token, tokens)?;
    leave_least(held, index, amount, least)
}

struct Plan {
    amount: u64,
    reserve: Reserve,
    position: Position,
}

/// One attempt of `0x2bb52a0`. The shares are rounded up. If that is all there are, the
/// amount becomes what they are worth, rounded down, and nothing is withdrawn if that is zero.
fn plan(
    reserve: &Reserve,
    position: &Position,
    mut amount: u64,
    now: [u32; 3],
    fee_rate: u64,
) -> Result<Option<Plan>, u8> {
    if amount == 0 {
        return Ok(None);
    }
    let code = |error| error as u8;
    let funds = |reserve: &Reserve| reserve.balances[0].saturating_add(reserve.balances[1]);
    let equity = protocol_equity(reserve).map_err(code)?;
    let (held, index) = (position.supply.shares, reserve.supply_state.index);
    let mut shares = wei_to_shares(amount, index, true).map_err(code)?;
    if shares >= held {
        shares = held;
        amount = shares_to_wei_floor(held, index).map_err(code)?;
    }

    let mut after = *reserve;
    for (total, part) in [
        (&mut after.supply_state.total_shares, shares),
        (&mut after.balances[0], amount),
    ] {
        *total = total.checked_sub(part).ok_or(POOL_TOO_SMALL)?;
    }
    if amount == 0 {
        return Ok(None);
    }
    let mut position = *position;
    position.supply.shares -= shares;
    let carried = u128::from(position.supply.carried) * u128::from(position.supply.shares);
    position.supply.carried = (carried / u128::from(held)) as u64;
    // 0x36945b0 converts the supply on both sides of the withdrawal, then compares equity.
    shares_to_wei_floor(held, index).map_err(code)?;
    let insolvent = BoleMathError::Insolvency as u8;
    if protocol_equity(&after).map_err(code)? < equity {
        return Err(insolvent);
    }

    accrue(&mut after, now, fee_rate);
    if funds(reserve).checked_sub(funds(&after)) != Some(amount) {
        return Err(insolvent);
    }
    Ok(Some(Plan {
        amount,
        reserve: after,
        position,
    }))
}

/// `0x36a0200` on the fields it reads.
pub(crate) fn accrue(reserve: &mut Reserve, now: [u32; 3], fee_rate: u64) {
    let mut record = ReserveRecord([0; 0xb0]);
    let (borrow, supply) = (reserve.borrow_state, reserve.supply_state);
    let words = reserve.balances.into_iter().zip([0x18, 0x20, 0x28]);
    let words = words.chain(reserve.rate_curve.into_iter().zip([0x80, 0x88, 0x90, 0x98]));
    for (word, at) in words.chain([
        (borrow.total_shares, 0x40),
        (borrow.index, 0x58),
        (supply.total_shares, 0x60),
        (supply.index, 0x78),
    ]) {
        record.0[at..at + 8].copy_from_slice(&word.to_le_bytes());
    }
    for (word, at) in reserve.last_accrual.into_iter().zip([0xa0, 0xa4, 0xa8]) {
        record.0[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    record.accrue_interest(now, fee_rate);
    reserve.balances = [0x18, 0x20, 0x28].map(|at| record.word(at));
    reserve.borrow_state.index = record.word(0x58);
    reserve.supply_state.index = record.word(0x78);
    reserve.last_accrual = record.time_words();
}

/// `0x2a890d0`. Withdraws `amount`, or as much as possible if there is none. An amount must
/// be met exactly. The result is what to credit to the user's spot balance, if anything; the
/// target does that itself, with `0x3bfa910`. A refusal changes nothing.
#[allow(clippy::too_many_arguments)]
pub fn withdraw(
    reserves: &mut BTreeMap<u64, Reserve>,
    users: &mut BTreeMap<[u8; 20], UserPositions>,
    user: &[u8; 20],
    token: u64,
    amount: Option<u64>,
    tokens: &[TokenDecimals],
    now: [u32; 3],
    fee_rate: u64,
) -> Result<Option<u64>, WithdrawStop> {
    if amount == Some(0) {
        return Ok(None);
    }
    let empty = UserPositions::new();
    let positions = users.get(user).unwrap_or(&empty);
    let position = positions.get(&token).copied().unwrap_or_default();
    let attempt = |amount| {
        let reserve = reserves.get(&token).ok_or(Status(NO_RESERVE))?;
        plan(reserve, &position, amount, now, fee_rate).map_err(Status)
    };
    let found = match amount {
        Some(amount) => attempt(amount)?,
        None => {
            // A refused attempt is repeated with 0.99 and then 0.9 of the largest amount.
            let largest = largest(positions, reserves, token, tokens)?;
            let part = |factor: f64| attempt((largest as f64 * factor) as u64);
            attempt(largest)
                .or_else(|_| part(0.99))
                .or_else(|_| part(0.9))?
        }
    };
    let Some(plan) = found else {
        return Ok(None);
    };
    if amount.is_some_and(|amount| amount != plan.amount) {
        return Err(Status(AMOUNT_NOT_MET));
    }
    reserves.insert(token, plan.reserve);
    let held = users.get_mut(user).and_then(|held| held.get_mut(&token));
    *held.expect("something was withdrawn from it") = plan.position;
    Ok(Some(plan.amount))
}
