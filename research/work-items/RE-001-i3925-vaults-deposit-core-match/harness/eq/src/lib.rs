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

#[track_caller]
fn saturating_sub(a: i64, b: i64) -> i64 {
    match a.checked_sub(b) {
        Some(difference) => difference,
        None => {
            report(0, Location::caller());
            a.saturating_sub(b)
        }
    }
}

fn to_amount(x: f64) -> i64 {
    finite_clamp(x, i64::MIN as f64, i64::MAX as f64) as i64
}

fn usd(x: u64) -> f64 {
    x as f64 / 1e6
}

const EPSILON: f64 = 1e-15;
const MIN_RATIO: f64 = 1e-8;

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

mod lockup_h {
    use super::*;

    /// The follower's deposit time plus the vault lockup, saturating at NaiveDateTime::MAX.
    /// A separate module, so with several codegen units it is inlined only at ThinLTO.
    pub fn unlock_time(vault: &Vault, follower: &FollowerState) -> NaiveDateTime {
        follower
            .time
            .checked_add_signed(TimeDelta::nanoseconds(
                i64::try_from(duration_from_secs(vault.lockup).as_nanos()).unwrap_or(i64::MAX),
            ))
            .unwrap_or(NaiveDateTime::MAX)
    }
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

pub enum Amount {
    All,
    Exact(u64),
    Other,
}

pub enum Floor {
    None,
    Exact(i64),
    Other,
}

pub struct Withdrawal {
    pub close: Option<f64>,
    pub taken: i64,
    pub ratio: f64,
}

#[inline(never)]
pub fn withdraw_check(
    vault: &Vault,
    user: &User,
    amount: Amount,
    now: &NaiveDateTime,
    min_remaining: Floor,
    context: &AmountContext,
) -> Result<Withdrawal, L1Err> {
    let equity = equity(vault, context);
    if equity <= 0 {
        return Err(L1Err::U10);
    }
    let Some(follower) = vault.followers.get(user) else {
        return Err(L1Err::U11);
    };
    if !matches!(vault.relationship, Relationship::Child { .. }) {
        if *now < lockup_h::unlock_time(vault, follower) {
            return Err(L1Err::U12);
        }
    }
    let max = max_withdrawable(vault, context, *user) as u64;
    let share = follower.share;
    let (amount, ratio) = match amount {
        Amount::Exact(amount) => (amount, checked_ratio(usd(amount), usd(equity as u64)).unwrap()),
        _ => {
            let total = usd(equity as u64);
            let ratio = checked_ratio(usd(max), total).unwrap();
            let _ = &*BUILD_MODE;
            (max, ratio)
        }
    };
    if ratio > share || MIN_RATIO > ratio {
        let _ = &*BUILD_MODE;
        return Err(L1Err::U14);
    }
    let full = to_amount(share * equity as f64).max(0) as u64;
    let perps = context.perps;
    let left = full.saturating_sub(amount);
    if left > 0 && left < 5_000_000 {
        return Err(L1Err::U42);
    }
    if amount > max {
        return Err(L1Err::U13);
    }
    if *user == vault.leader {
        let remaining = share - ratio;
        if (1.0 - ratio) * 0.05 > MIN_RATIO + remaining {
            build_mode();
            return Err(L1Err::U15);
        }
        if to_amount(remaining * equity as f64) < 100_000_000 {
            return Err(L1Err::U16);
        }
    }
    let taken = to_amount(equity as f64 * ratio);
    if let Floor::Exact(min) = min_remaining {
        if saturating_sub(equity, taken) < min {
            return Err(L1Err::U287);
        }
    }
    let child = matches!(vault.relationship, Relationship::Child { .. });
    let close = if !child && taken > available(perps, vault.address) {
        Some(ratio.max(0.2))
    } else if !child && vault.flag {
        Some(ratio)
    } else {
        None
    };
    Ok(Withdrawal { close, taken, ratio })
}

pub fn anchor() {
    black_box(withdraw_check as fn(&Vault, &User, Amount, &NaiveDateTime, Floor, &AmountContext) -> Result<Withdrawal, L1Err>);
}

/// 0x4472ea0 (credit of the vault account); stub.
#[inline(never)]
pub(crate) fn credit(perps: &mut Perps, user: User, units: u64) {
    if black_box(false) {
        panic!();
    }
    black_box((perps as *mut _ as usize, &user, units));
}

/// 0x44ad9e0 (follower shares after a deposit); stub.
#[inline(never)]
pub(crate) fn add_deposit(vault: &mut Vault, user: User, deposit: i64, equity: i64, time: &NaiveDateTime, context: &AmountContext) {
    if black_box(false) {
        panic!();
    }
    black_box((&user, deposit, equity, time, context as *const _ as usize));
    vault.flag = black_box(vault.flag);
}

/// 0x44e0810 (L1Err drop); stub boundary.
#[inline(never)]
pub(crate) fn discard(e: L1Err) {
    drop(black_box(e));
}

pub struct DepositContext<'a> {
    pub perps: &'a mut Perps,
    pub a: u64,
    pub b: u64,
}

#[track_caller]
fn increase(a: u64, b: u64) -> u64 {
    match a.checked_add(b) {
        Some(sum) => sum,
        None => {
            report(0, Location::caller());
            a.saturating_add(b)
        }
    }
}

#[inline]
fn record(vault: &mut Vault, user: &User, units: u64, amount: i64, time: &NaiveDateTime) {
    let row = vault.followers.get_mut(user).unwrap();
    row.deposited = increase(row.deposited, units);
    row.net = saturating_add(row.net, amount);
    row.time = *time;
}

#[inline(never)]
pub fn deposit(
    vault: &mut Vault,
    user: &User,
    amount: i64,
    time: &NaiveDateTime,
    bypass: bool,
    ctx: &mut DepositContext,
) -> Result<DepositOutput, L1Err> {
    let child = matches!(vault.relationship, Relationship::Child { .. });
    if child && *user != vault.leader {
        return Err(L1Err::U22);
    }
    if !vault.allow_deposits && *user != vault.leader {
        return Err(L1Err::U23);
    }
    let equity = equity(vault, &AmountContext { perps: &*ctx.perps, a: ctx.a, b: ctx.b });
    if equity < 0 && !negative_exempt(&vault.address) {
        return Err(L1Err::U9);
    }
    if !bypass
        && *user != vault.leader
        && !child
        && !share_exempt(&vault.address)
    {
        let Some(leader) = vault.followers.get(&vault.leader) else {
            return Err(L1Err::U2);
        };
        let lead = to_amount(equity as f64 * leader.share) as f64 / 1e6;
        let total = increase(equity.max(0) as u64, amount as u64);
        let (valid, fraction) = if lead < 1e-7 { (0, 0.0) } else { ratio_pair(lead, total as f64 / 1e6) };
        if valid != 1 || fraction < 0.05 {
            return Err(L1Err::U2);
        }
    }
    transfer_out(ctx.perps, user, amount)?;
    let units = amount as u64;
    ctx.perps.balance = saturating_sub(ctx.perps.balance, amount);
    credit(ctx.perps, vault.address, units);
    ctx.perps.balance = saturating_add(ctx.perps.balance, amount);
    let context = AmountContext { perps: &*ctx.perps, a: ctx.a, b: ctx.b };
    add_deposit(vault, *user, amount, equity, time, &context);
    record(vault, user, units, amount, time);
    Ok(DepositOutput::V4(vault.address, amount as f64 / 1e6))
}

pub fn anchor2() {
    black_box(deposit as fn(&mut Vault, &User, i64, &NaiveDateTime, bool, &mut DepositContext) -> Result<DepositOutput, L1Err>);
}
