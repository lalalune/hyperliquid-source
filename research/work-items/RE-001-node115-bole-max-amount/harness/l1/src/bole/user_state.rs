//! The largest amount of one change of a lending position (0x2bba100, 0x548f430).
use super::health::{a2, summary, Level};
use super::reserve::*;
use crate::meta::{usd_to_wei, Meta};
use crate::qtys::{mul_div, MathError, Wei, SCALE};
use base::l1_map::L1Map;
use std::hint::black_box;

pub struct Leg { pub carried: u64, pub shares: u64 }
/// Borrowed leg, supplied leg.
pub struct Position { pub legs: [Leg; 2] }
pub struct UserBole { pub positions: L1Map<u64, Position>, pub extra: [u64; 3] }

#[derive(Clone, Copy)]
pub enum Op { Borrow, Supply(u64), Repay(u64), Withdraw }

pub struct Limits { pub class: Level, pub skip_user_cap: bool, pub target: Option<u64> }

const MIN_NOTIONAL: u64 = 100_000_000;
const MAX_FREE: u64 = 1_000_000_000_000_000;

/// The part of an amount that whole shares can carry.
#[inline]
fn whole(amount: u64, index: u64) -> Result<u64, MathError> { mul_div(mul_div(amount, SCALE, index, false)?, index, SCALE, false) }

#[inline(always)]
fn level<R: Reserves>(bole: &UserBole, pools: &R, meta: &Meta, skip: Option<u64>) -> Result<Level, MathError> { Ok(summary(bole, pools, meta, skip)?.level()) }

/// What health and the pool's cash leave for a borrow or a withdrawal.
fn free_amount<R: Reserves>(bole: &UserBole, token: u64, borrow: bool, shares: u64, class: Level, target: Option<u64>, first: &Reserve, meta: &Meta, pools: &R) -> Result<u64, MathError> {
    let h = summary(bole, pools, meta, None)?;
    let r = pools.get(token).ok_or(MathError::Missing)?;
    let index = r.side(borrow).index;
    let limit = match class {
        Level::Liquidatable => None,
        Level::Relaxed => return Err(MathError::Underflow),
        Level::Margin => Some(h.b),
        Level::Healthy => Some(h.a),
    };
    let ltv = match r.ltv { Some(l) => Some(if class == Level::Margin { a2(l) } else { l }), None => None };
    let max = match limit {
        None => {
            if borrow { return Err(MathError::Underflow); }
            mul_div(shares, index, SCALE, true)?
        }
        Some(limit) => {
            let free = usd_to_wei(limit.0.saturating_sub(h.borrowed.0).min(MAX_FREE) * 100, token, r.price, false, meta).ok_or(MathError::Overflow)?;
            if borrow { whole(free, index)? } else {
                match ltv {
                    Some(ltv) => if level(bole, pools, meta, Some(token))? < class { whole(mul_div(free, SCALE, ltv, false)?, index)? } else { mul_div(shares, index, SCALE, true)? },
                    None => mul_div(shares, index, SCALE, true)?,
                }
            }
        }
    };
    let max = max.min(r.cash);
    Ok(match target { Some(target) => max.min(first.target_delta(borrow, target)?), None => max })
}

#[inline(always)]
fn grow(s: &Side, amount: u64, shares: u64, index: u64, min: u64, skip_user_cap: bool) -> Result<u64, MathError> {
    Ok({
        let (total, cap, user_cap) = (s.total, s.cap, s.user_cap);
        let cap = mul_div(cap, SCALE, index, false)?;
        let mut amount = amount.min(mul_div(cap.saturating_sub(total), index, SCALE, false)?);
        if !skip_user_cap {
            let cap = mul_div(user_cap, SCALE, index, false)?;
            amount = amount.min(mul_div(cap.saturating_sub(shares), index, SCALE, false)?);
        }
        let after = (Wei(shares) + Wei(mul_div(amount, SCALE, index, false)?)).0;
        if mul_div(after, index, SCALE, false)? < min { 0 } else { amount }
    })
}

#[inline(always)]
fn settle(amount: u64, shares: u64, r: &Reserve, borrow: bool, min: u64, reduce: bool, skip_user_cap: bool) -> Result<u64, MathError> {
    let s = r.side(borrow);
    let index = s.index;
    let adds = !reduce;
    Ok(match adds { true => match grow(s, amount, shares, index, min, skip_user_cap) { Ok(v) => v, Err(e) => return Err(e) }, false => {
        if shares <= mul_div(amount, SCALE, index, false)? { amount } else {
            let left = shares.saturating_sub(mul_div(amount, SCALE, index, true)?);
            if mul_div(left, index, SCALE, false)? >= min { amount } else {
                let keep = mul_div(min, SCALE, index, true)?;
                mul_div(shares.saturating_sub(keep), index, SCALE, false)?
            }
        }
    } })
}

/// 0x2bba100, 0x548f430.
pub fn max_amount<R: Reserves>(bole: &UserBole, token: u64, op: Op, limits: Limits, meta: &Meta, pools: &R) -> Result<u64, MathError> {
    let borrow = match op { Op::Borrow => true, Op::Supply(_) => false, Op::Repay(_) => true, Op::Withdraw => false };
    let reduce = !matches!(op, Op::Borrow | Op::Supply(_));
    let Limits { class, skip_user_cap, target } = limits;
    let first = pools.get(token).ok_or(MathError::Missing)?;
    let shares = bole.positions.get(&token).map_or(0, |p| if borrow { p.legs[0].shares } else { p.legs[1].shares });
    let amount = match op {
        Op::Supply(amount) | Op::Repay(amount) => amount,
        Op::Borrow | Op::Withdraw => {
            free_amount(bole, token, borrow, shares, class, target, first, meta, pools)?
        }
    };
    let min = usd_to_wei(MIN_NOTIONAL, token, first.price, true, meta).ok_or(MathError::Overflow)?;
    settle(amount, shares, first, borrow, min, reduce, skip_user_cap)
}

// Callers in the module of `max_amount`: they keep it private to one codegen unit.
#[inline(never)] pub fn probe_max<R: Reserves>(bole: &UserBole, t: u64, op: Op, l: Limits, m: &Meta, r: &R) { black_box(max_amount(bole, t, op, l, m, r).is_ok()); }
#[inline(never)] pub fn probe_max_b<R: Reserves>(bole: &UserBole, t: u64, op: Op, l: Limits, m: &Meta, r: &R) { black_box(max_amount(bole, t, op, l, m, r).is_ok()); black_box(3); }

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    const M: u64 = 100_000_000;
    fn side(total: u64, cap: u64, user_cap: u64) -> Side { Side { total, cap, user_cap, index: SCALE } }
    fn world(borrowed: u64, supplied: u64, ltv: Option<u64>, big: bool) -> (UserBole, Registry) {
        let r = Reserve { ltv, price: 1, cash: 900 * M, fee: 0, pending: 0, w30: 0, w38: 0, sides: [side(100 * M, 500 * M, 50 * M), side(400 * M, 600 * M, 450 * M)], curve: [0; 4], updated: (0, 0, 0) };
        let p = Position { legs: [Leg { carried: 0, shares: borrowed }, Leg { carried: 0, shares: supplied }] };
        let (positions, reserves) = if big {
            (L1Map::Large(BTreeMap::from([(7, p)])), L1Map::Large(BTreeMap::from([(Token(7), r)])))
        } else {
            (L1Map::Small(VecDeque::from([(7, p)])), L1Map::Small(VecDeque::from([(Token(7), r)])))
        };
        (UserBole { positions, extra: [0; 3] }, Registry { reserves, param: 0, target_check: false })
    }
    fn max(w: &(UserBole, Registry), token: u64, op: Op, class: Level, skip: bool, target: Option<u64>) -> Result<u64, MathError> {
        max_amount(&w.0, token, op, Limits { class, skip_user_cap: skip, target }, &Meta(0), &w.1)
    }

    #[test]
    fn supply_stops_at_both_caps() {
        for big in [false, true] {
            let w = world(0, 300 * M, Some(SCALE / 2), big);
            assert_eq!(max(&w, 7, Op::Supply(10 * M), Level::Healthy, false, None), Ok(10 * M));
            assert_eq!(max(&w, 7, Op::Supply(900 * M), Level::Healthy, false, None), Ok(150 * M));
            assert_eq!(max(&w, 7, Op::Supply(900 * M), Level::Healthy, true, None), Ok(200 * M));
            assert_eq!(max(&w, 8, Op::Supply(M), Level::Healthy, false, None), Err(MathError::Missing));
        }
    }
    #[test]
    fn a_new_leg_below_the_minimum_gives_zero() {
        let w = world(0, 0, None, false);
        assert_eq!(max(&w, 7, Op::Supply(M - 1), Level::Healthy, false, None), Ok(0));
        assert_eq!(max(&w, 7, Op::Supply(M), Level::Healthy, false, None), Ok(M));
    }
    #[test]
    fn a_reduction_leaves_nothing_or_the_minimum() {
        let w = world(10 * M, 0, None, false);
        assert_eq!(max(&w, 7, Op::Repay(20 * M), Level::Healthy, false, None), Ok(20 * M));
        assert_eq!(max(&w, 7, Op::Repay(9 * M), Level::Healthy, false, None), Ok(9 * M));
        assert_eq!(max(&w, 7, Op::Repay(9 * M + 1), Level::Healthy, false, None), Ok(9 * M));
    }
    #[test]
    fn borrow_and_withdraw_follow_health_and_target() {
        let w = world(20 * M, 100 * M, Some(SCALE / 2), false);
        // half of 100 minus 20 is free for a borrow, but the user cap of 50 leaves 30
        assert_eq!(max(&w, 7, Op::Borrow, Level::Healthy, true, None), Ok(30 * M));
        assert_eq!(max(&w, 7, Op::Borrow, Level::Healthy, true, Some(5 * M)), Ok(5 * M));
        assert_eq!(max(&w, 7, Op::Withdraw, Level::Healthy, true, None), Ok(60 * M));
        assert_eq!(max(&w, 7, Op::Borrow, Level::Relaxed, true, None), Err(MathError::Underflow));
        assert_eq!(max(&w, 7, Op::Borrow, Level::Liquidatable, true, None), Err(MathError::Underflow));
        assert_eq!(max(&w, 7, Op::Withdraw, Level::Liquidatable, true, None), Ok(100 * M));
        assert_eq!(max(&world(0, 100 * M, None, true), 7, Op::Withdraw, Level::Healthy, true, None), Ok(100 * M));
    }
}
