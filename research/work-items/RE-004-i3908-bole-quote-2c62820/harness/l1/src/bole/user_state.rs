//! Borrow-lend quote for one user leg, node #115 0x2c62820 (l1/src/bole/user_state.rs).
//! Offsets, constants, call order and error values are observed; names are inferred.
use crate::bole::health::{apply, health, Health};
use crate::meta::rounded;
use crate::qtys::{Carried, Wei};
use crate::Address;
use base::{
    accrue, direction, equity, min_leg, target_delta, utilization, Meta, Pools, Refusal, Reserve, Time,
    UserBole,
};
use std::hint::black_box;

pub const SCALE: u64 = 100_000_000_000_000;
const MIN_NOTIONAL: u64 = 100_000_000;
const MAX_FREE: u64 = 1_000_000_000_000_000;

#[derive(Clone, Copy)]
pub enum Op {
    Borrow,
    Supply(u64),
    Repay(u64),
    Withdraw,
}

pub struct Req<'a> {
    pub user: Address,
    pub token: u64,
    pub op: Op,
    pub flag: bool,
    pub bole: &'a UserBole,
    pub pools: &'a Pools<'a>,
}

#[repr(C)]
pub struct State {
    pub head: [u64; 12],
    pub now: Time,
    pub mid: [u64; 4],
    pub meta: Meta,
}

pub struct Applied {
    pub reserve: Reserve,
    pub bole: UserBole,
    pub token: u64,
    pub user: Address,
}

pub struct Attempt {
    pub applied: Applied,
    pub amount: u64,
    pub inflow: bool,
}

pub enum Outcome {
    Applied(Attempt),
    Nothing,
}

pub struct Quote {
    pub reserve: Reserve,
    pub bole: UserBole,
    pub token: u64,
    pub amount: u64,
}

pub enum Quoted {
    Applied(Quote),
    Nothing,
}

pub enum MathError {
    ZeroInput,
    Overflow,
    DivisionByZero,
}

impl From<MathError> for Refusal {
    #[inline(always)]
    fn from(_: MathError) -> Self {
        Refusal::Conversion
    }
}

#[inline(always)]
fn mul_div(input: u64, by: u64, divisor: u64, up: bool) -> Result<u64, MathError> {
    if divisor == 0 {
        return Err(MathError::DivisionByZero);
    }
    let product = input as u128 * by as u128;
    let divisor = divisor as u128;
    let quotient = if up { product.div_ceil(divisor) } else { product / divisor };
    u64::try_from(quotient).map_err(|_| MathError::Overflow).and_then(|out| {
        if input == 0 && out != 0 {
            return Err(MathError::ZeroInput);
        }
        Ok(out)
    })
}

#[inline(always)]
fn reserve<'a>(pools: &'a Pools<'a>, token: u64) -> Option<&'a Reserve> {
    pools.reserves.get(&token).or_else(|| pools.registry.reserve(token))
}

#[inline(always)]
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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Liquidatable,
    Relaxed,
    Margin,
    Healthy,
}

#[inline(always)]
fn threshold(ltv: u64) -> u64 {
    let (ltv, scale) = (ltv as u128, SCALE as u128);
    if ltv < scale / 2 {
        (ltv * 2 * scale / (ltv + scale)) as u64
    } else {
        ((ltv + scale) / 2) as u64
    }
}

#[inline(always)]
fn to_u64(v: f64) -> u64 {
    let x = if !v.is_finite() {
        0.0
    } else if v < 0.0 || v > u64::MAX as f64 {
        v.max(0.0).min(u64::MAX as f64)
    } else {
        v
    };
    x as u64
}

const CONV: Refusal = Refusal::Conversion;

impl State {
    #[inline(always)]
    fn attempt(&self, req: &Req<'_>, now: Time, scale: Option<f64>) -> Result<Outcome, Refusal> {
        let token = req.token;
        let pools = req.pools;
        let bole = req.bole;
        let meta = &self.meta;
        let is_borrow = matches!(req.op, Op::Borrow | Op::Repay(_));
        let side = !is_borrow as usize;
        let decrease = matches!(req.op, Op::Repay(_) | Op::Withdraw);
        let target = if req.flag { SCALE / 100 * 95 } else { SCALE / 100 * 90 };
        let required = if req.flag { Level::Margin } else { Level::Healthy };
        let first = reserve(pools, token).ok_or(CONV)?;
        let shares = bole.positions.get(&token).map_or(0, |p| p.legs[side].shares);
        let amount = match req.op {
            Op::Supply(amount) | Op::Repay(amount) => amount,
            Op::Borrow | Op::Withdraw => {
                let h = health(bole, pools, meta, None).map_err(|_| CONV)?;
                let r = reserve(pools, token).ok_or(CONV)?;
                let index = r.sides[side].index;
                let ltv = if req.flag { r.ltv.map(threshold) } else { r.ltv };
                let limit = if req.flag { h.relaxed } else { h.margin };
                let free = limit.saturating_sub(h.used).min(MAX_FREE) * 100;
                let free = rounded(free, token, r.price, false, meta).ok_or(CONV)?;
                let wei = if is_borrow {
                    Some(free)
                } else {
                    match ltv {
                        None => None,
                        Some(ltv) => {
                            if level(&health(bole, pools, meta, Some(token)).map_err(|_| CONV)?) >= required {
                                None
                            } else {
                                Some(mul_div(free, SCALE, ltv, false)?)
                            }
                        }
                    }
                };
                let max = match wei {
                    Some(wei) => mul_div(mul_div(wei, SCALE, index, false)?, index, SCALE, false)?,
                    None => mul_div(shares, index, SCALE, true)?,
                };
                let max = max.min(r.cash);
                if pools.registry.target_check {
                    max.min(target_delta(first, is_borrow, target).map_err(|_| CONV)?)
                } else {
                    max
                }
            }
        };
        let min = rounded(MIN_NOTIONAL, token, first.price, true, meta).ok_or(CONV)?;
        let s = &first.sides[side];
        let index = s.index;
        let amount = if !decrease {
            let cap = mul_div(s.cap, SCALE, index, false)?;
            let room = mul_div(cap.saturating_sub(s.total), index, SCALE, false)?;
            let amount = amount.min(room);
            let user_cap = mul_div(s.user_cap, SCALE, index, false)?;
            let user_room = mul_div(user_cap.saturating_sub(shares), index, SCALE, false)?;
            let amount = user_room.min(amount);
            let after = (Wei(shares) + Wei(mul_div(amount, SCALE, index, false)?)).0;
            let after = mul_div(after, index, SCALE, false)?;
            if after < min {
                0
            } else {
                amount
            }
        } else {
            let burn = mul_div(amount, SCALE, index, true)?;
            if shares > burn {
                let left = mul_div(shares.saturating_sub(burn), index, SCALE, false)?;
                if left < min {
                    let keep = mul_div(min, SCALE, index, true)?;
                    mul_div(shares.saturating_sub(keep), index, SCALE, false)?
                } else {
                    amount
                }
            } else {
                amount
            }
        };
        let amount = match scale {
            None => amount,
            Some(f) => {
                if !(f >= 0.0 && f <= 1.01) {
                    return Err(CONV);
                }
                to_u64(amount as f64 * f)
            }
        };
        let r = reserve(pools, token).ok_or(CONV)?;
        let before = (Wei(r.cash) + Wei(r.fee)).0;
        if amount == 0 {
            return Ok(Outcome::Nothing);
        }
        let r = reserve(pools, token).ok_or(CONV)?;
        let equity = equity(r).map_err(|_| CONV)?;
        let mut amount = amount;
        let mut bole_after = bole.clone();
        let leg = &mut bole_after.positions.entry(token).or_default().legs[side];
        let old = leg.shares;
        let reserve_after = apply(*r, is_borrow, decrease, false, &mut amount, &mut leg.shares)?;
        if amount == 0 {
            return Ok(Outcome::Nothing);
        }
        if decrease {
            if old == 0 || leg.shares > old {
                return Err(CONV);
            }
            leg.carried = mul_div(leg.carried, leg.shares, old, false)?;
        } else {
            leg.carried = (Carried(leg.carried) + Carried(amount)).0;
        }
        if matches!(req.op, Op::Borrow | Op::Withdraw) {
            if pools.registry.target_check {
                let u = utilization(&reserve_after).map_err(|_| CONV)?;
                if u > target {
                    return Err(Refusal::Utilization);
                }
            }
            let check = match req.op {
                Op::Borrow => true,
                Op::Withdraw => reserve_after.ltv.is_some(),
                _ => false,
            };
            if check && level(&health(&bole_after, pools, meta, None).map_err(|_| CONV)?) < required {
                return Err(Refusal::Unhealthy);
            }
        }
        min_leg(&bole_after.positions, token, is_borrow, &reserve_after, meta)?;
        direction(&bole_after, bole, equity, token, is_borrow, decrease, &reserve_after).map_err(|_| CONV)?;
        let mut applied = Applied { reserve: reserve_after, bole: bole_after, token, user: req.user };
        accrue(&mut applied.reserve, &now, pools.registry.param);
        let after = (Wei(applied.reserve.cash) + Wei(applied.reserve.fee)).0;
        if after.abs_diff(before) != amount {
            return Err(CONV);
        }
        if let Op::Supply(asked) | Op::Repay(asked) = req.op {
            if asked < amount {
                return Err(Refusal::Exceeds);
            }
        }
        Ok(Outcome::Applied(Attempt { applied, amount, inflow: after >= before }))
    }

    #[inline(never)]
    pub fn quote(&self, req: &Req<'_>) -> Option<Quoted> {
        if !req.pools.registry.has(req.token) {
            return Some(Quoted::Nothing);
        }
        let now = self.now;
        let mut last = None;
        for scale in [None, Some(0.99), Some(0.9)] {
            last = Some(self.attempt(req, now, scale));
            if let Some(Ok(_)) = last {
                break;
            }
        }
        match last? {
            Ok(Outcome::Applied(a)) => Some(Quoted::Applied(Quote {
                reserve: a.applied.reserve,
                bole: a.applied.bole,
                token: a.applied.token,
                amount: a.amount,
            })),
            Ok(Outcome::Nothing) => Some(Quoted::Nothing),
            Err(_) => None,
        }
    }
}

pub fn anchor() {
    let s: &State = black_box(None).unwrap();
    let r: &Req<'_> = black_box(None).unwrap();
    black_box(s.quote(r).is_some());
    black_box(s.quote(r).is_some());
}
