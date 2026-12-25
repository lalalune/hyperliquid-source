//! BOLE user state and the single operation without caps, inlined in 0x5491190. Names are ours.
use super::change::change;
use super::checks::*;
use super::reserve::{Reserve, Reserves, Time};
use crate::Address;
use bv_base::l1_map::L1Map;
use bv_qtys::{MathError, Units};
/// No caps on this path.
pub struct Flags;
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
    pub at: Time,
}
#[derive(Clone)]
pub struct UserBole {
    pub positions: L1Map<u64, Position>,
    pub o: Counter,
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
fn applied(
    r: &Reserve,
    borrow: bool,
    reduce: bool,
    flags: &Flags,
    amount: &mut Units,
    held: &mut Units,
) -> Result<Reserve, MathError> {
    change(r.clone(), borrow, reduce, flags, amount, held)
}
fn find(reserves: &Reserves, token: u64) -> Result<&Reserve, MathError> {
    reserves.get(token).map_err(|_| MathError::Missing)
}
#[allow(clippy::too_many_arguments)]
fn apply(
    user_bole: &UserBole,
    reserve: &Reserve,
    eq: u64,
    token: u64,
    user: Address,
    borrow: bool,
    reduce: bool,
    amount: &mut Units,
) -> Result<Option<(Changed, Units)>, MathError> {
    let next = UserBole {
        o: user_bole.o,
        positions: user_bole.positions.clone(),
    };
    let mut next = next;
    let leg = next.positions.entry(token).or_default().leg(borrow);
    let held = leg.shares;
    let flags = Flags;
    let changed = {
        let c = match applied(reserve, borrow, reduce, &flags, amount, &mut leg.shares) {
            Ok(c) => c,
            Err(e) => return Err(e),
        };
        c
    };
    let amount = *amount;
    if amount.0 == 0 {
        return Ok(None);
    }
    if reduce {
        if held.0 == 0 {
            return Err(MathError::Mismatch);
        }
        if leg.shares > held {
            return Err(MathError::OutOfRange);
        }
        leg.amount = scale(leg.amount, leg.shares, held)?;
    } else {
        leg.amount.add_reported(amount);
    }
    match direction(&next, user_bole, eq, token, borrow, reduce, &changed) {
        Ok(()) => Ok(Some((
            Changed {
                reserve: changed,
                next,
                token,
                user,
            },
            amount,
        ))),
        Err(e) => Err(e),
    }
}
fn operate(
    user_bole: &UserBole,
    reserves: &Reserves,
    token: u64,
    user: Address,
    borrow: bool,
    reduce: bool,
    mut amount: Units,
) -> Result<Option<(Changed, Units)>, MathError> {
    if amount.0 == 0 {
        return Ok(None);
    }
    let reserve = find(reserves, token)?;
    let eq = equity(reserve)?;
    apply(
        user_bole,
        reserve,
        eq,
        token,
        user,
        borrow,
        reduce,
        &mut amount,
    )
}
pub struct State(pub [u64; 4]);
#[repr(C)]
pub struct Clearinghouse {
    head: [u64; 2],
    pub inner: Inner,
}
#[repr(C)]
pub struct Inner(pub [u64; 4]);
#[derive(Clone, Copy)]
pub enum Op {
    Borrow,
    Supply(Units),
    Repay(Units),
    Withdraw,
}
#[derive(Default)]
pub struct Opts {
    pub a: bool,
    pub b: bool,
    pub limit: Option<u64>,
}
#[repr(C)]
pub struct Request<'a> {
    pub amount: Option<Units>,
    pub op: Op,
    pub ch: &'a Clearinghouse,
    pub reserves: &'a Reserves,
    pub token: u64,
    pub user: Option<&'a UserBole>,
    pub time: Time,
    pub address: Address,
}
#[repr(C)]
pub struct Done {
    pub changed: Changed,
    pub amount: Units,
    pub up: bool,
}

fn times(base: Units, f: f64) -> Result<Units, MathError> {
    if !(0.0..=1.01).contains(&f) {
        return Err(MathError::ZeroInput);
    }
    let x = base.0 as f64 * f;
    let x = if x.is_finite() {
        if x < 0.0 || x > u64::MAX as f64 {
            x.clamp(0.0, u64::MAX as f64)
        } else {
            x
        }
    } else {
        0.0
    };
    Ok(Units(x as u64))
}
fn held(r: &Reserve) -> Units {
    r.cash + r.fee
}
fn simulate(state: &State, req: Request<'_>) -> Result<Option<Done>, MathError> {
    let Request {
        address,
        token,
        op,
        amount,
        time,
        ch,
        reserves,
        user,
    } = req;
    let user = match user {
        Some(u) => u,
        None => user_bole(state, &{ address }),
    };
    let inner = &ch.inner;
    let one = move |user: &UserBole, factor: Option<f64>| -> Result<Option<Done>, MathError> {
        let time = time;
        let amount = if let Some(a) = amount {
            a
        } else {
            max_amount(user, token, op, &Opts::default(), inner, reserves)?
        };
        let amount = match factor {
            Some(f) => times(amount, f)?,
            None => amount,
        };
        let before = held(find(reserves, token)?);
        let (borrow, reduce) = match op {
            Op::Borrow => (true, false),
            Op::Supply(_) => (false, false),
            Op::Repay(_) => (true, true),
            Op::Withdraw => (false, true),
        };
        let Some((mut changed, amount)) =
            operate(user, reserves, token, address, borrow, reduce, amount)?
        else {
            return Ok(None);
        };
        accrue(&mut changed.reserve, &time, reserves.rate);
        let after = held(&changed.reserve);
        if after >= before {
            if after > before {
                if after.0 - before.0 != amount.0 {
                    return Err(MathError::Mismatch);
                }
                if let Op::Supply(asked) | Op::Repay(asked) = op {
                    if asked < amount {
                        return Err(MathError::Underflow);
                    }
                }
            } else {
                return Err(MathError::Mismatch);
            }
        } else if before.0 - after.0 != amount.0 {
            return Err(MathError::Mismatch);
        }
        Ok(Some(Done {
            changed,
            amount,
            up: after >= before,
        }))
    };
    let run = move |user: &UserBole| -> Result<Option<Done>, MathError> {
        let mut last = None;
        for factor in [None, Some(0.99), Some(0.9)] {
            let r = one(user, factor);
            last = Some(r);
            if amount.is_some() {
                break;
            }
            if let Some(Ok(_)) = last {
                break;
            }
        }
        last.unwrap_or(Err(MathError::Underflow))
    };
    let out = run(user)?;
    if let Some(Done {
        up: true, amount, ..
    }) = out
    {
        if !hold_ok(ch, &{ address }, token, amount) {
            return Err(MathError::Underflow);
        }
    }
    Ok(out)
}
#[inline(never)]
pub(crate) fn one(s: &State, r: Request<'_>) -> bool {
    matches!(simulate(s, r), Ok(Some(_)))
}
#[inline(never)]
pub(crate) fn two(s: &State, r: Request<'_>) -> Result<Option<Done>, MathError> {
    std::hint::black_box(1);
    simulate(s, r)
}
