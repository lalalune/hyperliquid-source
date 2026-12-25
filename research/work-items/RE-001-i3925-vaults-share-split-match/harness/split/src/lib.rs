//! Reconstruction of the settlement of a share withdrawal, node #115 0x44af2f0. Callees are stubs with the calling
//! contract only.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use p01wg_base::amounts::*;
use p01wg_base::*;
use p01wg_step::next_child;
use std::{hint::black_box, sync::LazyLock};

static BUILD_MODE: LazyLock<String> = LazyLock::new(|| std::env::args().next().unwrap_or_default());

/// 0x44a9430 (value of one vault account); stub.
#[inline(never)]
pub(crate) fn vault_amount(context: &AmountContext, vault: &User) -> i64 {
    if black_box(false) {
        panic!();
    }
    black_box((context as *const _ as usize, *vault));
    black_box(0)
}

/// 0x4472ea0 (credit of an account); stub.
#[inline(never)]
pub(crate) fn credit(perps: &mut Perps, user: User, units: u64) {
    if black_box(false) {
        panic!();
    }
    black_box((perps as *mut _ as usize, &user, units));
}

/// 0x44ad9e0 (follower shares after a change of the vault's equity); stub.
#[inline(never)]
pub(crate) fn add_deposit(vault: &mut Vault, user: User, deposit: i64, equity: i64, time: &NaiveDateTime, context: &AmountContext) {
    if black_box(false) {
        panic!();
    }
    black_box((&user, deposit, equity, time, context as *const _ as usize));
    black_box(vault as *mut _ as usize);
}

pub struct DepositContext<'a> {
    pub perps: &'a mut Perps,
    pub a: u64,
    pub b: u64,
}

/// The checked amounts again, with the locations that the equity and the perp ledger have in the target, and the two
/// ledger calls.
mod money {
    use super::*;
    use std::panic::Location;

    pub fn add(a: i64, b: i64) -> i64 {
        match a.checked_add(b) {
            Some(sum) => sum,
            None => {
                report(0, Location::caller());
                a.saturating_add(b)
            }
        }
    }

    fn sub(a: i64, b: i64) -> i64 {
        match a.checked_sub(b) {
            Some(difference) => difference,
            None => {
                report(0, Location::caller());
                a.saturating_sub(b)
            }
        }
    }

    fn raise(a: &mut i64, b: i64) {
        *a = add(*a, b);
    }

    fn lower(a: &mut i64, b: i64) {
        *a = sub(*a, b);
    }

    fn signed(x: u64) -> i64 {
        i64::try_from(x).unwrap()
    }

    #[inline]
    pub fn pay_in(perps: &mut Perps, user: User, units: u64) {
        credit(perps, user, units);
        raise(&mut perps.balance, signed(units));
    }

    #[inline]
    pub fn pay_out(perps: &mut Perps, user: &User, amount: i64) -> Result<(), L1Err> {
        let source = *user;
        let have = withdrawable(perps, source);
        if amount > have {
            return Err(L1Err::U52);
        }
        let units = unsigned(amount);
        debit(perps, &source, units);
        lower(&mut perps.balance, signed(units));
        Ok(())
    }
}
use money::{pay_in, pay_out};

fn to_amount(x: f64) -> i64 {
    finite_clamp(x, i64::MIN as f64, i64::MAX as f64) as i64
}

fn negate(x: i64) -> i64 {
    if x == i64::MIN {
        i64::MAX
    } else {
        -x
    }
}

fn usd(x: i64) -> f64 {
    x as f64 / 1e6
}

fn unsigned_usd(x: u64) -> f64 {
    x as f64 / 1e6
}

const EPSILON: f64 = 1e-15;

#[inline]
fn checked_ratio(numerator: f64, denominator: f64) -> Option<f64> {
    if !numerator.is_finite() || !denominator.is_finite() {
        return None;
    }
    let ratio = if numerator < 0.0 && numerator > -EPSILON {
        if denominator < EPSILON {
            return None;
        }
        0.0 / denominator
    } else {
        if (numerator < 0.0) | (denominator < EPSILON) {
            return None;
        }
        numerator / denominator
    };
    ratio.is_finite().then_some(ratio)
}

/// The value of the vault and of its children.
#[inline]
fn equity(vault: &Vault, context: &AmountContext) -> i64 {
    let mut total = vault_amount(context, &vault.address);
    if let Relationship::Parent { children } = &vault.relationship {
        let mut children = children.iter();
        while let Some(child) = next_child(&mut children) {
            let child = *child;
            total = money::add(total, vault_amount(context, &child));
        }
    }
    total
}

pub struct Paid {
    pub event: DepositOutput,
    pub paid: i64,
}

pub struct Receipt {
    pub main: Paid,
    pub leader: Option<DepositOutput>,
}

/// 0x44af2f0. `ratio` is the part of the vault's equity that the user withdraws.
#[inline(never)]
pub fn settle(
    vault: &mut Vault,
    user: &User,
    ratio: f64,
    requested: i64,
    time: &NaiveDateTime,
    ctx: &mut DepositContext,
) -> Option<Receipt> {
    let total = equity(vault, &AmountContext { perps: &*ctx.perps, a: ctx.a, b: ctx.b });
    let mut rest = sub(total, to_amount(ratio * total as f64));
    let mut taken = sub(total, rest);
    let mut ratio = ratio;
    let row = vault.followers.get(user)?;
    let share = row.share;
    let have = withdrawable(ctx.perps, vault.address);
    let gap = sub(taken, have).max(0);
    if taken > have {
        let scale = checked_ratio(unsigned_usd(have as u64), unsigned_usd(taken as u64))?;
        raise(&mut rest, sub(taken, have));
        ratio *= scale;
        taken = have;
        let _ = &*BUILD_MODE;
    }
    if ratio > share {
        return None;
    }
    let basis = to_amount(signed(row.deposited) as f64 * checked_ratio(ratio, share)?);
    let _ = &*BUILD_MODE;
    let spent = u64::try_from(basis).ok()?;
    match pay_out(ctx.perps, &vault.address, taken) {
        Ok(()) => {}
        Err(_error) => return None,
    }
    let delta = negate(to_amount(ratio * total as f64));
    add_deposit(vault, *user, delta, total, time, &AmountContext { perps: &*ctx.perps, a: ctx.a, b: ctx.b });
    let row = vault.followers.get_mut(user).unwrap();
    row.deposited = decrease(row.deposited, spent);
    let commission = unsigned(to_amount(sub(taken, basis) as f64 * vault.commission));
    if commission > 0 {
        pay_in(ctx.perps, vault.leader, commission);
    }
    let paid = sub(taken, signed(commission));
    pay_in(ctx.perps, *user, unsigned(paid));
    lower(&mut row.net, paid);
    let address = vault.address;
    let requested_usd = usd(requested);
    let fee = usd(signed(commission));
    Some(Receipt {
        main: Paid {
            event: DepositOutput::V5 {
                vault: address,
                user: *user,
                requested: requested_usd,
                commission: fee,
                closing: usd(sub(sub(requested, taken), gap)),
                basis: usd(basis),
                paid: usd(paid),
            },
            paid,
        },
        leader: if commission > 0 { Some(DepositOutput::V7(fee, vault.leader)) } else { None },
    })
}

pub fn anchor() {
    black_box(settle as fn(&mut Vault, &User, f64, i64, &NaiveDateTime, &mut DepositContext) -> Option<Receipt>);
}
