//! Up to three attempts of one lending change, each on a copy of the user: 0x2bb68e0 and 0x5490660.
//! Names are inferred. Offsets, codes and the order of the steps are observed.
use crate::bole::capped::apply;
use crate::bole::health::Level;
use crate::bole::types::*;
use crate::bole::retry::attempts;
use crate::qtys::impl_wei::Plus;
use base::*;
use std::hint::black_box;

#[derive(Clone, Copy)]
pub enum Op {
    Borrow,
    Supply(Units),
    Repay(Units),
    Withdraw,
}

pub struct State {
    pub head: [u64; 41],
    pub pad: [u8; 4],
    pub gate: Gate,
}
#[derive(Clone, Copy)]
pub struct Gate {
    pub enabled: bool,
    pub no_debt: bool,
}

#[repr(C)]
pub struct Clearinghouse {
    pub head: [u64; 2],
    pub meta: Meta,
}

/// The order of the fields in this pattern and in `simulate` decides register use in 0x5490660.
pub struct Request<'a> {
    pub time: Time,
    pub address: Address,
    pub token: u64,
    pub op: Op,
    pub skip_user_cap: Kind,
    pub ch: &'a Clearinghouse,
    pub reserves: &'a Reserves,
    pub amount: Option<Units>,
    pub user: Option<&'a UserBole>,
}

pub struct Attempt<'a> {
    pub time: Time,
    pub address: Address,
    pub token: u64,
    pub op: Op,
    pub skip_user_cap: Kind,
    pub reserves: &'a Reserves,
    pub amount: Option<Units>,
    pub meta: &'a Meta,
}

pub struct Done {
    pub applied: Applied,
    pub amount: Units,
    pub up: bool,
}

pub struct Limits {
    pub class: Level,
    pub skip_user_cap: Kind,
    pub target: Option<u64>,
}

/// Stands in for 0x2bba100 and its copy 0x548f430, which are matched in RE-001-node115-bole-max-amount.
#[inline(never)]
fn max_amount(user: &UserBole, token: u64, op: Op, limits: Limits, meta: &Meta, reserves: &Reserves) -> Result<Units, MathError> {
    black_box((user, token, op, &limits, meta, reserves));
    if black_box(token) > 99 {
        panic!("stand-in");
    }
    black_box(Err(MathError::D0))
}

/// Stands in for 0x451d1c0.
#[inline(never)]
pub fn allowed(skip: &Kind, op: Op, token: u64, state: &State) -> Result<(), Error> {
    black_box((skip, op, token, state));
    black_box(Err(Error::E1))
}

/// Stands in for 0x369a210.
#[inline(never)]
pub fn lookup<'a>(state: &'a State, address: &Address) -> &'a UserBole {
    black_box((state, address));
    black_box(None).unwrap()
}

/// Stands in for 0x3bf4fa0.
#[inline(never)]
pub fn hold_ok(ch: &Clearinghouse, address: &Address, token: u64, amount: Units) -> bool {
    black_box((ch, address, token, amount));
    if black_box(token) > 99 {
        panic!("stand-in");
    }
    black_box(true)
}

pub(crate) fn times(base: Units, factor: f64) -> Result<Units, MathError> {
    if !(0.0..=1.01).contains(&factor) {
        return Err(MathError::ZeroInput);
    }
    let x = base.0 as f64 * factor;
    let x = if x.is_finite() {
        if x < 0.0 || x > u64::MAX as f64 { x.clamp(0.0, u64::MAX as f64) } else { x }
    } else {
        0.0
    };
    Ok(Units(x as u64))
}

fn held(r: &Reserve) -> Units {
    r.cash.plus(r.fee)
}

#[inline]
fn attempt(user: &UserBole, req: Attempt<'_>, factor: Option<f64>) -> Result<Option<Done>, Error> {
    let amount = if let Some(a) = req.amount {
        a
    } else {
        max_amount(
            user,
            req.token,
            req.op,
            Limits {
                class: Level::Healthy,
                skip_user_cap: req.skip_user_cap,
                target: if req.reserves.target_check { Some(SCALE / 10 * 9) } else { None },
            },
            req.meta,
            req.reserves,
        )?
    };
    let amount = match factor {
        Some(f) => times(amount, f)?,
        None => amount,
    };
    let before = held(req.reserves.reserve(req.token).ok_or(Error::E12)?);
    let (reduce, borrow) = match req.op {
        Op::Borrow => (false, true),
        Op::Supply(_) => (false, false),
        Op::Repay(_) => (true, true),
        Op::Withdraw => (true, false),
    };
    let checks = Checks { meta: req.meta, level: Level::Healthy, target: Level::Margin, skip_user_cap: req.skip_user_cap };
    // The records for the two calls are written in place. A named local for each adds 0x60 bytes of stack.
    let (Some(mut applied), amount) = apply(
        user,
        Req { address: req.address, token: req.token, borrow, reduce, amount, reserves: req.reserves, checks },
    )?
    else {
        return Ok(None);
    };
    accrue(&mut applied.reserve, &req.time, req.reserves.param);
    let after = held(&applied.reserve);
    if after >= before {
        if after > before {
            if after.0 - before.0 != amount.0 {
                return Err(Error::E12);
            }
            if let Op::Supply(asked) | Op::Repay(asked) = req.op {
                if asked < amount {
                    return Err(Error::E8);
                }
            }
        } else {
            return Err(Error::E12);
        }
    } else if before.0 - after.0 != amount.0 {
        return Err(Error::E12);
    }
    Ok(Some(Done { applied, amount, up: after >= before }))
}

/// 0x2761cd0: the access check, the user's state, the attempts (0x2bb68e0) and the last check.
/// The user is looked up inside the argument list, so the address copy shares its slot with the captures.
#[inline(never)]
pub fn simulate(state: &State, req: Request<'_>) -> Result<Option<Done>, Error> {
    let Request { address, token, op, amount, skip_user_cap, ch, reserves, user, time } = req;
    allowed(&skip_user_cap, op, token, state)?;
    let out = attempts(
        match user {
            Some(u) => u,
            None => lookup(state, &{ address }),
        },
        {
        let meta = &ch.meta;
        move |user: &UserBole| -> Result<Option<Done>, Error> {
        // The flag stays a reference into the captures, the other fields are copied once before the loop.
        let (time, address, token, op) = (time, address, token, op);
        let flag = &skip_user_cap;
        let one = move |factor: Option<f64>| {
            attempt(user, Attempt { time, address, token, op, skip_user_cap: *flag, reserves, amount, meta }, factor)
        };
        let mut last = None;
        for factor in [None, Some(0.99), Some(0.9)] {
            let r = one(factor);
            last = Some(r);
            if amount.is_some() {
                break;
            }
            if let Some(Ok(_)) = last {
                break;
            }
        }
        last.unwrap_or(Err(Error::E12))
        }
        },
    )?;
    if let Some(Done { up: true, amount, .. }) = out {
        if !hold_ok(ch, &{ address }, token, amount) {
            return Err(Error::E12);
        }
    }
    Ok(out)
}

impl Gate {
    /// Borrowing and withdrawing need `enabled` without `no_debt`; the other two need only `enabled`.
    fn check(&self, op: Op) -> Result<(), Error> {
        match op {
            Op::Borrow => { if !self.enabled || self.no_debt { return Err(Error::E10); } }
            Op::Supply(_) => { if !self.enabled { return Err(Error::E10); } }
            Op::Repay(_) => { if !self.enabled { return Err(Error::E10); } }
            Op::Withdraw => { if !self.enabled || self.no_debt { return Err(Error::E10); } }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Skips { pub a: bool, pub b: bool }

pub struct PlainAttempt<'a> {
    pub time: Time,
    pub address: Address,
    pub token: u64,
    pub op: Op,
    pub skips: Skips,
    pub reserves: &'a Reserves,
    pub amount: Option<Units>,
    pub meta: &'a Meta,
}

pub struct PlainRequest<'a> {
    pub time: Time,
    pub address: Address,
    pub token: u64,
    pub op: Op,
    pub skips: Skips,
    pub ch: &'a Clearinghouse,
    pub reserves: &'a Reserves,
    pub amount: Option<Units>,
    pub user: Option<&'a UserBole>,
}

/// 0x2761fe0: the same steps without caps, with two request flags and the check of the switch.
#[inline(never)]
pub fn plain(state: &State, req: PlainRequest<'_>) -> Result<Option<Done>, Error> {
    let PlainRequest { address, token, op, amount, skips, ch, reserves, user, time } = req;
    state.gate.check(op)?;
    let out = attempts(
        match user {
            Some(u) => u,
            None => lookup(state, &{ address }),
        },
        {
        let meta = &ch.meta;
        move |user: &UserBole| -> Result<Option<Done>, Error> {
        let one = move |factor: Option<f64>| {
            plain_two(user, PlainAttempt { time, address, token, op, skips, reserves, amount, meta }, factor)
        };
        let mut last = None;
        for factor in [None, Some(0.99), Some(0.9)] {
            let r = one(factor);
            last = Some(r);
            if amount.is_some() { break; }
            if let Some(Ok(_)) = last { break; }
        }
        last.unwrap_or(Err(Error::E12))
        }
        },
    )?;
    if let Some(Done { up: true, amount, .. }) = out {
        if !hold_ok(ch, &{ address }, token, amount) {
            return Err(Error::E12);
        }
    }
    Ok(out)
}
/// Stands in for one attempt of 0x2bb48c0; only its captures are observed here.
#[inline(never)]
pub fn plain_two(user: &UserBole, req: PlainAttempt<'_>, factor: Option<f64>) -> Result<Option<Done>, Error> {
    black_box((user, &req, factor));
    black_box(Err(Error::E1))
}

#[inline(never)]
pub fn capped_too(user: &UserBole, t: u64, op: Op, l: Limits, m: &Meta, r: &Reserves) -> bool {
    max_amount(user, t, op, l, m, r).is_ok()
}
#[inline(never)]
pub fn anchor() {
    black_box(capped_too as *const ());
}
