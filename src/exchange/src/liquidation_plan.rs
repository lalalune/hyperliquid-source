//! How node #115 plans the liquidation of one borrow-lend account: `0x36961e0`.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use node115_element_builder::Reserve;

use crate::backstop_trading::{NO_RESERVE, VALUE_OUT_OF_RANGE};
use crate::backstop_withdrawal::{account_value, wei_to_shares, weight, WithdrawStop};
use crate::bole_position::{Leg, LegFault, UserPositions};
use crate::bole_reserve::{shares_to_wei_ceil, shares_to_wei_floor, BoleMathError, BOLE_SCALE};
use crate::liquidation_scan::LEAST_PLANNED_DEBT;
use crate::liquidation_transfer::{SplitLeg, SplitPosition};
use crate::set_bole::{LiquidatorToken, SYSTEM_USER};
use crate::token_scaling::{scale_div_rounded, scaled_percent_div, token_scale, TokenDecimals};

/// Borrow-lend is switched off at `+0x7bc`.
pub const DISABLED: u8 = 0;

/// A supply has an LTV above one (`0x369854c`), or there is no debt (`0x369863d`).
pub const UNEXPECTED: u8 = 8;

/// The account is the backstop liquidator (`0x3696351`).
pub const IS_LIQUIDATOR: u8 = 11;

/// The debt is below [`LEAST_PLANNED_DEBT`] (`0x3696500`), or more debt than
/// [`MOST_DEBT_TAKEN`] of the supply would be taken (`0x3698b89`).
pub const NOT_PLANNED: u8 = 14;

/// The account has no row (`0x369640c`).
pub const NO_ACCOUNT: u8 = 15;

/// The part of each supply that is taken (`0x4592d8`).
pub const TAKEN_PART: f64 = 0.2;

/// The part of the distance to the last weight that a supply is discounted by, scaled by `10^14`.
const HAIRCUT_PART: u64 = 99 * BOLE_SCALE / 100;

/// What a discount is not lowered below.
const LEAST_HAIRCUT: u64 = BOLE_SCALE / 100;

/// The debt that can be taken, as a part of the supply at its full price (`0x459c18`).
pub const MOST_DEBT_TAKEN: f64 = 0.995;

/// The largest repayment that is converted (`0x3698349`).
const MOST_REPAID: u64 = u64::MAX / 10_000;

/// What is taken of a supply that has an LTV, and the price paid for it as a part of the oracle
/// price.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Seizure {
    pub leg: Leg,
    pub price: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LiquidationPlan {
    /// `+0x00`: each debt the liquidator takes over, in wei, rounded down.
    pub debts: Vec<(u64, u64)>,
    /// `+0x18`: each supply it takes, in wei, rounded down.
    pub supplies: Vec<(u64, u64)>,
    /// `+0x30`. None if everything is taken.
    pub seized: Option<BTreeMap<u64, Seizure>>,
    /// `+0x50`, for [`crate::liquidation_transfer::transfer_positions`].
    pub split: BTreeMap<u64, SplitPosition>,
}

use WithdrawStop::{Fault, Status};

struct Market<'a> {
    reserves: &'a BTreeMap<u64, Reserve>,
    tokens: &'a [TokenDecimals],
}

impl Market<'_> {
    fn reserve(&self, token: u64) -> Result<&Reserve, WithdrawStop> {
        self.reserves.get(&token).ok_or(Status(NO_RESERVE))
    }

    /// `0x434f790`: the value of `wei` in token 0.
    fn value(&self, token: u64, wei: u64, round_up: bool) -> Result<u64, WithdrawStop> {
        let px = self.reserve(token)?.oracle_px;
        scaled_percent_div(wei, token as usize, px, round_up, self.tokens)
            .map_err(|error| Fault(LegFault::Metadata(error)))?
            .ok_or(Status(VALUE_OUT_OF_RANGE))
    }
}

/// `0x36961e0`. `balance` is the liquidator's spot balance of a token, including what is on hold.
/// `planned` is the flag from [`crate::liquidation_scan::liquidation_scan`]. Without it, the
/// liquidator takes every debt and every supply that has an LTV.
#[allow(clippy::too_many_arguments)]
pub fn plan_liquidation(
    enabled: bool,
    liquidator_tokens: &BTreeMap<u64, LiquidatorToken>,
    reserves: &BTreeMap<u64, Reserve>,
    users: &BTreeMap<[u8; 20], UserPositions>,
    user: &[u8; 20],
    planned: bool,
    balance: impl Fn(u64) -> u64,
    tokens: &[TokenDecimals],
) -> Result<LiquidationPlan, WithdrawStop> {
    if !enabled {
        return Err(Status(DISABLED));
    }
    if *user == SYSTEM_USER {
        return Err(Status(IS_LIQUIDATOR));
    }
    let positions = users.get(user).ok_or(Status(NO_ACCOUNT))?;
    let market = Market { reserves, tokens };
    if !planned {
        return split(positions, None, &market);
    }

    let borrowed = account_value(positions, reserves, tokens, None)?.borrowed;
    if borrowed < LEAST_PLANNED_DEBT {
        return Err(Status(NOT_PLANNED));
    }
    let liquidator = users.get(&SYSTEM_USER);
    let (seized, proceeds) = seize(positions, &market, |token, taken| {
        let supplied = liquidator.and_then(|held| held.get(&token));
        let supplied = supplied.map_or(0, |held| held.supply.shares);
        let index = market.reserve(token)?.supply_state.index;
        let held = balance(token).saturating_add(shares_to_wei_floor(supplied, index)?);
        let value = market.value(token, held.saturating_add(taken), true)?;
        let cap = liquidator_tokens.get(&token).and_then(|limits| limits.cap);
        Ok(cap.filter(|&cap| value < cap).map(|cap| (value, cap)))
    })?;
    let repaid = repay(positions, &market, borrowed, proceeds)?;
    check(&repaid, &seized, &market)?;
    split(
        positions,
        Some((repaid.into_iter().collect(), seized)),
        &market,
    )
}

/// `0x3696511..0x3697ae5`: what is taken of each supply that has an LTV, and its discounted
/// value. `room` is given the wei taken, and returns what the liquidator would then own of the
/// token with the cap, if that is below the cap.
#[allow(clippy::type_complexity)]
fn seize(
    positions: &UserPositions,
    market: &Market,
    room: impl Fn(u64, u64) -> Result<Option<(u64, u64)>, WithdrawStop>,
) -> Result<(BTreeMap<u64, Seizure>, u64), WithdrawStop> {
    let (mut seized, mut proceeds) = (BTreeMap::new(), 0_u64);
    for (&token, position) in positions.iter() {
        let reserve = market.reserve(token)?;
        let Some(ltv) = reserve.ltv.filter(|_| position.supply.shares != 0) else {
            continue;
        };
        let part = |word: u64| (word as f64 * TAKEN_PART) as u64;
        let leg = Leg {
            carried: part(position.supply.carried),
            shares: part(position.supply.shares),
        };
        let index = reserve.supply_state.index;
        let wei = shares_to_wei_floor(leg.shares, index)?;
        let room = room(token, shares_to_wei_ceil(leg.shares, index)?)?;

        let distance = BOLE_SCALE.checked_sub(weight(ltv, 2));
        let distance = distance.ok_or(Status(UNEXPECTED))?;
        let mut haircut = shares_to_wei_ceil(distance, HAIRCUT_PART)?;
        if let Some((value, cap)) = room.filter(|_| haircut >= LEAST_HAIRCUT) {
            // In proportion to how much of the cap is used.
            let used = u128::from(value) * u128::from(BOLE_SCALE) / u128::from(cap);
            haircut = shares_to_wei_floor(haircut, used as u64)?.max(LEAST_HAIRCUT);
        }
        let price = BOLE_SCALE - haircut;
        let value = market.value(token, shares_to_wei_floor(wei, price)?, false)?;
        proceeds = proceeds.saturating_add(value.saturating_sub(1));
        let price = price as f64 / BOLE_SCALE as f64;
        seized.insert(token, Seizure { leg, price });
    }
    Ok((seized, proceeds))
}

/// `0x3697df0..0x369849d`: what of each debt the proceeds repay, from the least to the largest by
/// value. Each gets its share of the proceeds, rounded down, and the largest what is left. A
/// debt whose share is zero is not in the result.
fn repay(
    positions: &UserPositions,
    market: &Market,
    borrowed: u64,
    proceeds: u64,
) -> Result<Vec<(u64, Leg)>, WithdrawStop> {
    let mut debts = Vec::new();
    for (&token, position) in positions.iter() {
        let index = market.reserve(token)?.borrow_state.index;
        if position.borrow.shares != 0 {
            let wei = shares_to_wei_ceil(position.borrow.shares, index)?;
            debts.push((token, position.borrow, market.value(token, wei, true)?));
        }
    }
    debts.sort_by_key(|&(_, _, value)| value);
    let last = debts.len().checked_sub(1).ok_or(Status(UNEXPECTED))?;

    let (mut left, mut repaid) = (proceeds, Vec::new());
    for (at, (token, debt, value)) in debts.into_iter().enumerate() {
        let mut amount = left;
        if at != last {
            let share = u128::from(value) * u128::from(proceeds) / u128::from(borrowed);
            amount = amount.min(share as u64); // a debt is not more than all of them
        }
        if amount == 0 {
            continue;
        }
        left -= amount;
        if amount > MOST_REPAID {
            return Err(Status(VALUE_OUT_OF_RANGE));
        }
        let reserve = market.reserve(token)?;
        let scale = token_scale(market.tokens, token as usize)
            .map_err(|error| Fault(LegFault::Metadata(error)))?;
        let px = NonZeroU64::new(reserve.oracle_px).ok_or(Fault(LegFault::ZeroOraclePrice))?;
        let wei = scale_div_rounded(amount * 100, scale, px, false);
        let wei = wei.ok_or(BoleMathError::Overflow)?;
        let shares = wei_to_shares(wei, reserve.borrow_state.index, false)?.min(debt.shares);
        let carried = u128::from(debt.carried) * u128::from(shares);
        let carried = carried.div_ceil(u128::from(debt.shares)) as u64;
        repaid.push((token, Leg { carried, shares }));
    }
    Ok(repaid)
}

/// `0x3698677..0x3698c22`: the debts taken may be worth up to [`MOST_DEBT_TAKEN`] of the supplies
/// at their full price. The target tests 0.99 first, with the same result.
fn check(
    repaid: &[(u64, Leg)],
    seized: &BTreeMap<u64, Seizure>,
    market: &Market,
) -> Result<(), WithdrawStop> {
    let (mut debt, mut supply) = (0_i64, 0_i64);
    for &(token, leg) in repaid {
        let wei = shares_to_wei_ceil(leg.shares, market.reserve(token)?.borrow_state.index)?;
        debt = debt.saturating_add(market.value(token, wei, true)? as i64);
    }
    for (&token, taken) in seized {
        let wei = shares_to_wei_floor(taken.leg.shares, market.reserve(token)?.supply_state.index)?;
        supply = supply.saturating_add(market.value(token, wei, false)? as i64);
    }
    if debt > (supply as f64 * MOST_DEBT_TAKEN) as i64 {
        return Err(Status(NOT_PLANNED));
    }
    Ok(())
}

/// What is taken of each debt and of each supply.
type Amounts = (BTreeMap<u64, Leg>, BTreeMap<u64, Seizure>);

/// `0x369661f..0x3696fde`. Without `amounts` all is taken. A debt that has no amount is in no
/// part of the plan, so the transfer drops it. The first word of what is taken is its value in
/// wei, not a part of the word that the account carried.
fn split(
    positions: &UserPositions,
    amounts: Option<Amounts>,
    market: &Market,
) -> Result<LiquidationPlan, WithdrawStop> {
    let all = |held: Leg| Some(held).filter(|held| *held != Leg::default());
    let (mut debts, mut supplies, mut split) = (Vec::new(), Vec::new(), BTreeMap::new());
    for (&token, position) in positions.iter() {
        let reserve = market.reserve(token)?;
        let mut parts = SplitPosition::default();
        let taken = match &amounts {
            None => all(position.supply),
            Some((_, seized)) => seized.get(&token).map(|seized| seized.leg),
        };
        if reserve.ltv.is_none() {
            parts.supply = Some(SplitLeg {
                taken: Leg::default(),
                kept: Some(position.supply),
            });
        } else if let Some(taken) = taken {
            let wei = shares_to_wei_floor(taken.shares, reserve.supply_state.index)?;
            parts.supply = Some(split_leg(position.supply, taken, wei)?);
            supplies.push((token, wei));
        }
        let taken = match &amounts {
            None => all(position.borrow),
            Some((repaid, _)) => repaid.get(&token).copied(),
        };
        if let Some(taken) = taken {
            let index = reserve.borrow_state.index;
            let wei = shares_to_wei_ceil(taken.shares, index)?;
            parts.borrow = Some(split_leg(position.borrow, taken, wei)?);
            debts.push((token, shares_to_wei_floor(taken.shares, index)?));
        }
        if parts != SplitPosition::default() {
            split.insert(token, parts);
        }
    }
    Ok(LiquidationPlan {
        debts,
        supplies,
        seized: amounts.map(|(_, seized)| seized),
        split,
    })
}

fn split_leg(held: Leg, taken: Leg, wei: u64) -> Result<SplitLeg, WithdrawStop> {
    let left = |held: u64, taken| held.checked_sub(taken).ok_or(Status(NOT_PLANNED));
    let kept = Leg {
        carried: left(held.carried, taken.carried)?,
        shares: left(held.shares, taken.shares)?,
    };
    Ok(SplitLeg {
        taken: Leg {
            carried: wei,
            shares: taken.shares,
        },
        kept: Some(kept).filter(|kept| *kept != Leg::default()),
    })
}
