use crate::helpers::*;
use std::panic::Location;

// Only balance is backed by an observed offset. The trailing fields supply
// test inputs for the calls outside the deposit FDE.
#[repr(C)]
pub struct Ledger {
    pub prefix: [u64; 149],
    pub balance: i64,
    pub available: u64,
    pub amounts: BTreeMap<User, i64>,
}
pub struct Context<'a>(pub &'a mut Ledger, pub u64, pub u64);
struct View<'a>(&'a Ledger, u64, u64);

#[inline(never)]
fn vault_amount(view: &View, user: &User) -> i64 {
    black_box((view.1, view.2));
    view.0.amounts[user]
}
#[inline(never)]
fn credit(ledger: &mut Ledger, mut user: User, units: u64) {
    black_box((ledger, &mut user, units));
}
#[inline(never)]
fn diagnostic(e: L1Err) {
    black_box(&e);
}
#[inline(never)]
fn add_deposit(v: &mut Vault, mut user: User, amount: i64, equity: i64, time: &Time, view: &View) {
    black_box((v, &mut user, amount, equity, time, view));
    #[cfg(test)]
    crate::vectors::settled(equity);
}

#[track_caller]
fn add(a: i64, b: i64) -> i64 {
    a.checked_add(b).unwrap_or_else(|| {
        report(0, Location::caller());
        a.saturating_add(b)
    })
}
#[track_caller]
fn increase(a: u64, b: u64) -> u64 {
    a.checked_add(b).unwrap_or_else(|| {
        report(0, Location::caller());
        a.saturating_add(b)
    })
}
fn subtract(a: i64, b: i64) -> i64 {
    a.checked_sub(b).unwrap_or_else(|| {
        report(0, Location::caller());
        a.saturating_sub(b)
    })
}

impl Map<User, FollowerState> {
    #[inline(always)]
    fn lookup(&mut self, key: &User) -> Option<&mut FollowerState> {
        match self {
            Map::Small(q) => q
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|i| q.get_mut(i))
                .map(|p| &mut p.1),
            Map::Large(t) => t.get_mut(key),
        }
    }
}

fn position(product: f64) -> i64 {
    let lo = i64::MIN as f64;
    let hi = i64::MAX as f64;
    let bounded = if !product.is_finite() {
        0.0
    } else if product < lo || product > hi {
        product.clamp(lo, hi)
    } else {
        product
    };
    bounded as i64
}

fn equity(v: &Vault, view: &View) -> i64 {
    let mut equity = vault_amount(view, &v.vault_address);
    if let Relationship::Parent(children) = &v.relationship {
        for child in children.iter() {
            let child = *child;
            equity = add(equity, vault_amount(view, &child));
        }
    }
    equity
}
// Deposit admission and follower update at #115 0x44ae810.
#[inline(never)]
pub fn deposit(
    v: &mut Vault,
    user: &User,
    amount: i64,
    time: &Time,
    bypass: bool,
    ctx: &mut Context,
) -> Result<DepositOutput, L1Err> {
    if matches!(v.relationship, Relationship::Tagged) && user != &v.leader {
        return Err(L1Err::V22);
    }
    if !v.flag_b5 && user != &v.leader {
        return Err(L1Err::V23);
    }
    let view = View(ctx.0, ctx.1, ctx.2);
    let equity = equity(v, &view);
    if equity < 0 && !negative_exempt(&v.vault_address) {
        return Err(L1Err::V9);
    }
    if !bypass
        && user != &v.leader
        && !matches!(v.relationship, Relationship::Tagged)
        && !share_exempt(&v.vault_address)
    {
        let leader = v.followers.lookup(&v.leader).ok_or(L1Err::V2)?;
        let lead = position(equity as f64 * leader.share) as f64 / 1e6;
        let total = increase(equity.max(0) as u64, amount as u64);
        if lead < 1e-7 {
            return Err(L1Err::V2);
        }
        let (valid, fraction) = checked_ratio(lead, total as f64 / 1e6);
        if valid != 1 || fraction < 0.05 {
            return Err(L1Err::V2);
        }
    }
    let source = *user;
    let capacity = available(ctx.0, source);
    let units = u64::try_from(amount).unwrap();
    if capacity < units {
        diagnostic(L1Err::V52);
        return Err(L1Err::V45);
    }
    debit(ctx.0, source, units);
    ctx.0.balance = subtract(ctx.0.balance, amount);
    credit(ctx.0, v.vault_address, units);
    ctx.0.balance = add(ctx.0.balance, amount);
    add_deposit(v, *user, amount, equity, time, &View(ctx.0, ctx.1, ctx.2));
    let row = v.followers.lookup(user).unwrap();
    row.deposited = increase(row.deposited, units);
    row.net = add(row.net, amount);
    row.last = *time;
    Ok(DepositOutput::V4(amount as f64 / 1e6, v.vault_address))
}
