//! One BOLE reserve change for a copy of the user, with the caps and the health test: 0x2bb98a0.
//! Names are inferred. Offsets, error values and the order of the steps are observed.
use crate::bole::health::{health, Health, Level};
use crate::bole::types::*;
use base::*;
use std::hint::black_box;

fn level(h: &Health) -> Level {
    if h.used > h.liquidation {
        Level::Liquidatable
    } else if h.used > h.relaxed {
        Level::Relaxed
    } else if h.used > h.margin {
        Level::Margin
    } else {
        Level::Healthy
    }
}

fn status(user: &UserBole, reserves: &Reserves, meta: &Meta) -> Result<Level, MathError> {
    let h = health(user, reserves, meta, None)?;
    Ok(level(&h))
}

fn with_equity(reserves: &Reserves, token: u64) -> Result<(&Reserve, u64), Error> {
    let reserve = reserves.reserve(token).ok_or(Error::E12)?;
    let previous = equity(reserve)?;
    Ok((reserve, previous))
}

fn leg_mut(position: &mut Position, borrow: bool) -> &mut Leg {
    let [borrowed, supplied] = &mut position.legs;
    if borrow { borrowed } else { supplied }
}

fn scaled(amount: Units, part: Units, whole: Units) -> Result<Units, MathError> {
    if part > whole {
        return Err(MathError::Overflow);
    }
    mul_div(amount, part.0, whole.0, false)
}

fn over(reserve: &Reserve, target: Level) -> Result<bool, MathError> {
    let cap = match target {
        Level::Liquidatable => SCALE / 100 * 95,
        Level::Margin => SCALE / 100 * 90,
        _ => return Ok(false),
    };
    Ok(utilization(reserve)? > cap)
}

fn within(reserve: &Reserve, borrow: bool, reduce: bool, reserves: &Reserves, target: Level) -> Result<(), Error> {
    if borrow == reduce || !reserves.target_check {
        return Ok(());
    }
    if over(reserve, target)? {
        return Err(Error::E4);
    }
    Ok(())
}

/// 0x2bb98a0. `Ok((None, 0))` when the amount is zero before or after the reserve change.
#[inline(never)]
pub(crate) fn apply(user: &UserBole, req: Req<'_>) -> Result<(Option<Applied>, Units), Error> {
    let Req { address, token, borrow, reduce, mut amount, reserves, checks } = req;
    if amount == Units(0) {
        return Ok((None, Units(0)));
    }
    let (reserve, previous) = with_equity(reserves, token)?;
    // Inside the closure `user` is a pointer loaded from the environment. That decides the order in which the copy
    // is written: map body, extra words, map tag. The optional equity takes the error value of the result.
    let copy = || -> Result<(Option<u64>, UserBole), Error> { Ok((Some(previous), user.clone())) };
    let (Some(previous), mut after) = copy()? else {
        return Err(Error::E12);
    };

    let leg = leg_mut(after.pos_mut().entry(token).or_default(), borrow);
    let held = leg.shares;
    let reserve = change(reserve.clone(), borrow, reduce, &checks, &mut amount, &mut leg.shares)?;
    if amount == Units(0) {
        return Ok((None, Units(0)));
    }
    if reduce {
        if held == Units(0) {
            return Err(Error::E12);
        }
        leg.amount = scaled(leg.amount, leg.shares, held)?;
    } else {
        leg.amount = leg.amount.plus_reported(amount);
    }
    within(&reserve, borrow, reduce, reserves, checks.target)?;

    let skip = || if borrow { reduce } else { !reduce | reserve.ltv.is_none() };
    let verdict = || -> Result<(), Error> {
        if !skip() && status(&after, reserves, checks.meta)? < checks.level {
            return Err(Error::E1);
        }
        min_leg(after.pos(), token, borrow, &reserve, checks.meta)?;
        direction(&after, user, previous, token, borrow, reduce, &reserve)?;
        Ok(())
    };
    match verdict() {
        Ok(()) => Ok((Some(Applied { reserve, user: after, token, address }), amount)),
        Err(e) => Err(e),
    }
}

fn move_cash(cash: &mut Units, add: bool, n: Units) -> Result<(), MathError> {
    if add {
        cash.add_reported(n);
        Ok(())
    } else {
        cash.sub_checked(n)
    }
}

fn caps(side: &Side, held: Units, index: u64, skip: bool) -> Result<(), Error> {
    let (cap, user_cap) = (side.cap, side.user_cap);
    let total = mul_div(side.total, index, SCALE, true)?;
    if total > cap {
        return Err(Error::E3);
    }
    if !skip {
        let own = mul_div(held, index, SCALE, true)?;
        if own > user_cap {
            return Err(Error::E3);
        }
    }
    Ok(())
}

/// Capped reserve update, from the packet RE-001-bole-reserve-update-5a0b300. It stands in the same module here,
/// so that the link step passes the one flag it needs instead of the pointer to the checks.
#[inline(never)]
fn change(mut reserve: Reserve, borrow: bool, reduce: bool, checks: &Checks<'_>, amount: &mut Units, held: &mut Units) -> Result<Reserve, Error> {
    let side = reserve.side(borrow);
    let index = side.index;
    let mut shares = mul_div(*amount, SCALE, index, borrow != reduce)?;
    let add = if reduce {
        if shares >= *held {
            shares = *held;
            *amount = mul_div(shares, index, SCALE, borrow)?;
        }
        held.sub_checked(shares)?;
        side.total.sub_checked(shares)?;
        borrow
    } else {
        held.add_reported(shares);
        side.total.add_reported(shares);
        caps(side, *held, index, checks.skip_user_cap == Kind::Special)?;
        !borrow
    };
    move_cash(&mut reserve.cash, add, *amount).map_err(|_| Error::E2)?;
    Ok(reserve)
}

/// Two callers, so that `apply` stays a function (build device).
#[inline(never)]
pub fn first(user: &UserBole, address: &Address, token: u64, flags: [bool; 3], amount: Units, reserves: &Reserves, meta: &Meta, now: &Time) -> Option<(Applied, Units)> {
    let checks = Checks { meta, level: Level::Healthy, target: Level::Margin, skip_user_cap: if flags[2] { Kind::Special } else { Kind::Plain } };
    match apply(user, Req { address: *address, token, borrow: flags[0], reduce: flags[1], amount, reserves, checks }) {
        Ok((Some(mut done), n)) => {
            accrue(&mut done.reserve, now, reserves.param);
            Some((done, n))
        }
        _ => None,
    }
}

#[inline(never)]
pub fn second(user: &UserBole, address: &Address, token: u64, flags: [bool; 2], levels: [Level; 2], amount: Units, reserves: &Reserves, meta: &Meta, now: &Time) -> Result<(Option<Applied>, Units), Error> {
    let checks = Checks { meta, level: levels[0], target: levels[1], skip_user_cap: Kind::Plain };
    let mut done = apply(user, Req { address: *address, token, borrow: flags[0], reduce: flags[1], amount, reserves, checks })?;
    if let Some(applied) = &mut done.0 {
        accrue(&mut applied.reserve, now, reserves.param);
    }
    Ok(done)
}

#[inline(never)]
pub fn anchor() {
    black_box((first as *const (), second as *const ()));
}
