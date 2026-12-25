//! BOLE single operation preview, node #115 0x548ebd0. Names are ours.
use super::change::change;
use super::checks::*;
use super::reserve::{Reserve, Reserves};
use crate::Address;
use bv_base::l1_map::L1Map;
use bv_qtys::{MathError, Units};

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Failure {
    F0,
    Unhealthy,
    Cash,
    Cap,
    Utilization,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    Math,
}
impl From<MathError> for Failure {
    fn from(_: MathError) -> Self {
        Self::Math
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Liquidatable,
    Relaxed,
    Margin,
    Healthy,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Target {
    High,
    Off,
    Low,
    Other,
}
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Flags {
    pub limit: u64,
    pub required: Level,
    pub target: Target,
    pub skip_user_cap: bool,
}
#[derive(Clone, Copy)]
pub struct Leg {
    pub amount: Units,
    pub shares: Units,
}
impl Default for Leg {
    fn default() -> Self {
        Leg {
            amount: Units(0),
            shares: Units(0),
        }
    }
}
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Position {
    pub borrow: Leg,
    pub supply: Leg,
}
impl Position {
    pub fn leg(&mut self, borrow: bool) -> &mut Leg {
        if borrow {
            &mut self.borrow
        } else {
            &mut self.supply
        }
    }
}
#[derive(Clone, Copy)]
pub struct Counter {
    pub n: u64,
    pub at: super::reserve::Time,
}
#[derive(Clone)]
pub struct UserBole {
    pub positions: L1Map<u64, Position>,
    pub o: Counter,
}
#[repr(C)]
pub struct Op<'a> {
    pub token: u64,
    pub amount: Units,
    pub reserves: &'a Reserves,
    pub flags: Flags,
    pub user: Address,
    pub borrow: bool,
    pub reduce: bool,
}
#[repr(C)]
pub struct Changed {
    pub reserve: Reserve,
    pub next: UserBole,
    pub token: u64,
    pub user: Address,
}

fn scale(amount: Units, num: Units, den: Units) -> Result<Units, MathError> {
    bv_qtys::mul_div(amount, num.0, den.0, false)
}
fn get_level(next: &UserBole, reserves: &Reserves, limit: u64) -> Result<Level, Failure> {
    let h = health(next, reserves, limit, None).map_err(|_| Failure::Math)?;
    Ok(level(&h))
}
fn applied(
    r: &Reserve,
    borrow: bool,
    reduce: bool,
    flags: &Flags,
    amount: &mut Units,
    held: &mut Units,
) -> Result<Reserve, Failure> {
    change(r.clone(), borrow, reduce, flags, amount, held)
}
fn find(reserves: &Reserves, token: u64) -> Result<&Reserve, Failure> {
    reserves.get(token).map_err(|_| Failure::Math)
}
fn over(changed: &Reserve, target: Target) -> Result<bool, Failure> {
    let cap = match target {
        Target::High => 95_000_000_000_000,
        Target::Low => 90_000_000_000_000,
        _ => return Ok(false),
    };
    Ok(utilization(changed).map_err(|_| Failure::Math)? > cap)
}
fn check_util(
    changed: &Reserve,
    borrow: bool,
    reduce: bool,
    reserves: &Reserves,
    flags: &Flags,
) -> Result<(), Failure> {
    if borrow != reduce && reserves.capped && over(changed, flags.target)? {
        return Err(Failure::Utilization);
    }
    Ok(())
}
fn level(h: &Health) -> Level {
    if h.used > h.t3 {
        Level::Liquidatable
    } else if h.used > h.t2 {
        Level::Relaxed
    } else if h.used > h.t1 {
        Level::Margin
    } else {
        Level::Healthy
    }
}
fn healthy(
    next: &UserBole,
    reserves: &Reserves,
    changed: &Reserve,
    borrow: bool,
    reduce: bool,
    flags: &Flags,
) -> Result<(), Failure> {
    let ltv = changed.ltv.is_some();
    if if borrow { !reduce } else { reduce & ltv } {
        if get_level(next, reserves, flags.limit)? < flags.required {
            return Err(Failure::Unhealthy);
        }
    }
    Ok(())
}
fn late(
    user: &UserBole,
    next: &UserBole,
    reserves: &Reserves,
    changed: &Reserve,
    eq: u64,
    token: u64,
    borrow: bool,
    reduce: bool,
    flags: &Flags,
) -> Result<(), Failure> {
    healthy(next, reserves, changed, borrow, reduce, flags)?;
    min_leg(next, token, borrow, changed, flags.limit)?;
    direction(next, user, eq, token, borrow, reduce, changed).map_err(|_| Failure::Math)?;
    Ok(())
}
fn preview(user_bole: &UserBole, op: Op<'_>) -> Result<(Option<Changed>, Units), Failure> {
    let Op {
        user,
        token,
        borrow,
        reduce,
        mut amount,
        reserves,
        flags,
    } = op;
    if amount.0 == 0 {
        return Ok((None, Units(0)));
    }
    let reserve = find(reserves, token)?;
    let eq = equity(reserve).map_err(|_| Failure::Math)?;
    let next = UserBole {
        o: user_bole.o,
        positions: user_bole.positions.clone(),
    };
    let mut next = next;
    let leg = next.positions.entry(token).or_default().leg(borrow);
    let held = leg.shares;
    let changed = applied(
        reserve,
        borrow,
        reduce,
        &flags,
        &mut amount,
        &mut leg.shares,
    )?;
    let amount = amount;
    if amount.0 == 0 {
        return Ok((None, Units(0)));
    }
    if reduce {
        if held.0 == 0 {
            return Err(Failure::Math);
        }
        if leg.shares > held {
            return Err(Failure::Math);
        }
        leg.amount = scale(leg.amount, leg.shares, held)?;
    } else {
        leg.amount.add_reported(amount);
    }
    check_util(&changed, borrow, reduce, reserves, &flags)?;
    match late(
        user_bole, &next, reserves, &changed, eq, token, borrow, reduce, &flags,
    ) {
        Ok(()) => Ok((
            Some(Changed {
                reserve: changed,
                next,
                token,
                user,
            }),
            amount,
        )),
        Err(e) => Err(e),
    }
}
#[inline(never)]
pub(crate) fn one(u: &UserBole, op: Op<'_>) -> bool {
    matches!(preview(u, op), Ok((Some(_), _)))
}
#[inline(never)]
pub(crate) fn two(u: &UserBole, op: Op<'_>) -> Result<(Option<Changed>, Units), Failure> {
    std::hint::black_box(1);
    preview(u, op)
}
