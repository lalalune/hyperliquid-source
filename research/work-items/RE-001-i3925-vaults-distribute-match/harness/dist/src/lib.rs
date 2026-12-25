//! Reconstruction of `Vault::distribute`, node #115 0x44a97b0. Callees are stubs with the calling contract only.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use p01wg_base::*;
use std::{hint::black_box, panic::Location, sync::LazyLock};

static BUILD_MODE: LazyLock<String> = LazyLock::new(|| std::env::args().next().unwrap_or_default());

#[inline(never)]
pub(crate) fn vault_amount(context: &AmountContext, vault: &User) -> i64 {
    if black_box(false) {
        panic!();
    }
    black_box((context as *const _ as usize, *vault));
    black_box(0)
}

#[track_caller]
fn saturating_add(a: i64, b: i64) -> i64 {
    match a.checked_add(b) {
        Some(sum) => sum,
        None => {
            report(0, Location::caller());
            a.saturating_add(b)
        }
    }
}

fn to_amount(x: f64) -> i64 {
    finite_clamp(x, i64::MIN as f64, i64::MAX as f64) as i64
}

#[inline]
fn equity(vault: &Vault, context: &AmountContext) -> i64 {
    let mut total = vault_amount(context, &vault.address);
    if let Relationship::Parent { children } = &vault.relationship {
        for child in children.iter() {
            let child = *child;
            total = saturating_add(total, vault_amount(context, &child));
        }
    }
    total
}

/// 0x4472ea0 (credit of the vault account); stub.
#[inline(never)]
pub(crate) fn credit(perps: &mut Perps, user: User, units: u64) {
    if black_box(false) {
        panic!();
    }
    black_box((perps as *mut _ as usize, &user, units));
}

pub struct DepositContext<'a> {
    pub perps: &'a mut Perps,
    pub a: u64,
    pub b: u64,
}

/// Formats through a string, as the log text of the target does.
struct Shown<T>(T);

impl<T: std::fmt::Debug> std::fmt::Debug for Shown<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(&format!("{:?}", self.0))
    }
}

/// The checked amounts again, with the locations that the perp ledger has in the target, and the two ledger calls.
mod money {
    use super::*;

    fn add(a: i64, b: i64) -> i64 {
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

    pub fn pay_in(perps: &mut Perps, user: User, units: u64) {
        credit(perps, user, units);
        raise(&mut perps.balance, signed(units));
    }

    pub fn pay_out(perps: &mut Perps, user: &User, units: u64) -> Result<(), L1Err> {
        let source = *user;
        let have = withdrawable(perps, source);
        let amount = signed(units);
        if have < amount {
            return Err(L1Err::U52);
        }
        debit(perps, &source, units);
        lower(&mut perps.balance, amount);
        Ok(())
    }
}
use money::*;
use p01wg_base::amounts::*;

/// The checks for a given amount: at least 10 USD, and no more than the vault may distribute.
fn admit(vault: &Vault, units: u64, ctx: &DepositContext) -> Result<(), L1Err> {
    if units < 10_000_000 {
        return Err(L1Err::U19);
    }
    if units
        > max_distributable(
            vault,
            &AmountContext {
                perps: &*ctx.perps,
                a: ctx.a,
                b: ctx.b,
            },
        )
    {
        return Err(L1Err::U18);
    }
    Ok(())
}

#[inline(never)]
pub fn distribute(vault: &mut Vault, amount: Option<u64>, ctx: &mut DepositContext) -> Result<Map<User, i64>, L1Err> {
    let before = equity(
        vault,
        &AmountContext {
            perps: &*ctx.perps,
            a: ctx.a,
            b: ctx.b,
        },
    );
    let units = match amount {
        Some(units) => {
            admit(vault, units, ctx)?;
            if before <= 0 {
                return Err(L1Err::U18);
            }
            units
        }
        None => {
            let units = withdrawable(ctx.perps, vault.address);
            if before != units {
                return Err(L1Err::U20);
            }
            if before <= 0 {
                return Err(L1Err::U18);
            }
            units as u64
        }
    };
    let whole = before as f64;
    let paid = units as f64;
    let ratio = paid / whole;
    if !ratio.is_finite() {
        return Err(L1Err::U18);
    }
    pay_out(ctx.perps, &vault.address, units)?;
    let after = equity(
        vault,
        &AmountContext {
            perps: &*ctx.perps,
            a: ctx.a,
            b: ctx.b,
        },
    );
    if after == 0 {
        vault.closed = true;
    }
    let mut changes = Map::default();
    changes.insert(vault.address, -signed(units));
    let mut total = 0;
    for (&user, row) in vault.followers.iter_mut() {
        let ledger_change = to_amount(row.share * signed(units) as f64);
        let basis_change = to_amount(signed(row.deposited) as f64 * ratio);
        let commission = unsigned(to_amount(sub(ledger_change, basis_change) as f64 * vault.commission));
        let user_change = sub(ledger_change, signed(commission));
        if user_change <= 0 {
            let text = format!(
                "{:?} @@ [ledger_change: {:?}] @ [basis_change: {:?}] @ [commission_usd: {:?}] @ [user_ledger_change: {:?}] @ [user_state: {:?}]",
                Shown(format_args!("non-positive user_ledger_change when distributing from vault")),
                Shown(&ledger_change),
                Shown(&basis_change),
                Shown(&commission),
                Shown(&user_change),
                Shown(&row),
            );
            let _ = &*BUILD_MODE;
            drop(text);
        }
        lower(&mut row.net, user_change);
        row.deposited = decrease(row.deposited, unsigned(basis_change));
        raise(&mut total, ledger_change);
        pay_in(ctx.perps, user, unsigned(user_change));
        raise(changes.entry(user).or_default(), user_change);
        pay_in(ctx.perps, vault.leader, commission);
        raise(changes.entry(vault.leader).or_default(), signed(commission));
    }
    let rest = sub(total, signed(units));
    let size = rest.unsigned_abs();
    match rest.cmp(&0) {
        std::cmp::Ordering::Equal => {}
        std::cmp::Ordering::Greater => match pay_out(ctx.perps, &vault.leader, size) {
            Ok(()) => {
                lower(changes.get_mut(&vault.leader).unwrap(), rest);
                lower(&mut vault.followers.get_mut(&vault.leader).unwrap().net, rest);
            }
            Err(e) => drop(e),
        },
        std::cmp::Ordering::Less => {
            pay_in(ctx.perps, vault.address, size);
            lower(changes.get_mut(&vault.address).unwrap(), rest);
        }
    }
    Ok(changes)
}

use std::collections::BTreeMap;
/// Not in the target function. Its map clone makes rustc put the iterators of the children set into one codegen
/// unit, and only then is the walk over the children laid out as in the target.
pub fn ballast(m: &BTreeMap<User, u64>) -> BTreeMap<User, u64> {
    m.clone()
}
pub fn anchor4() {
    black_box(ballast as fn(&BTreeMap<User, u64>) -> BTreeMap<User, u64>);
}
pub fn anchor3() {
    anchor4();
    black_box(distribute as fn(&mut Vault, Option<u64>, &mut DepositContext) -> Result<Map<User, i64>, L1Err>);
}
