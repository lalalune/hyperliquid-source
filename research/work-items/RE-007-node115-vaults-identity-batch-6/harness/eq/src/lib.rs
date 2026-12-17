#![forbid(unsafe_code)]
#![allow(dead_code)]
//! The amount a vault leader can distribute (`0x44ac610`, lead
//! `l1/src/vault/mod.rs`).
//!
//! The match needs four codegen units: that decides whether std's B-tree
//! iterator helpers are inlined before or after ThinLTO.
use hl_i3925_b6_base::{may_panic, report, Map, MarginMode, PerpAccount, User};
use hl_i3925_b6_status::{decimal_from_f64, scale_decimal, Rounding, Status};
use std::{collections::BTreeSet, hint::black_box, panic::Location, sync::LazyLock};

static EMPTY_PERP: LazyLock<PerpAccount> = LazyLock::new(PerpAccount::default);

/// Address-keyed index map. Only the lookup call (`0x4716be0`) is part of the
/// matched function; the body here is a stub.
pub struct UserMap<V>([u64; 9], Option<Box<V>>);

impl<V> UserMap<V> {
    #[inline(never)]
    pub(crate) fn get(&self, user: &User) -> Option<&V> {
        may_panic();
        black_box((self as *const _ as usize, user));
        self.1.as_deref()
    }
}

/// Perpetuals state: accounts at +0x60, asset rows at +0x148.
#[repr(C)]
pub struct Perps {
    pad0: [u64; 12],
    accounts: UserMap<PerpAccount>,
    pad1: [u64; 0x13],
    assets: Vec<u64>,
}

impl Perps {
    fn account_value(&self, user: User) -> i64 {
        self.accounts
            .get(&user)
            .unwrap_or(&*EMPTY_PERP)
            .totals(true, MarginMode::Direct, &self.assets, self)
            .0
    }
}

/// Argument bundle for the per-vault amount. Its layout is not modelled.
pub struct AmountContext<'a> {
    perps: &'a Perps,
    rest: [u64; 2],
}

impl AmountContext<'_> {
    /// ABI boundary for `0x44a9430`; the body is a stub and is not compared.
    #[inline(never)]
    pub(crate) fn vault_amount(&self, vault: &User) -> i64 {
        if black_box(false) {
            panic!();
        }
        black_box((self, vault));
        black_box(0)
    }
}

/// 48-byte follower record. Only the share at +0x00 is read here.
#[repr(C)]
pub struct FollowerState {
    share: f64,
    unread: [u64; 5],
}

#[repr(u32)]
pub enum Relationship {
    Normal = 0,
    Child { parent: User } = 1,
    Parent { children: BTreeSet<User> } = 2,
}

/// Vault fields read here: relationship at +0x00 and address at +0x8c.
#[repr(C)]
pub struct Vault {
    relationship: Relationship,
    unread0: [u64; 6],
    followers: Map<User, FollowerState>,
    unread1: [u8; 0x1c],
    address: User,
    leader: User,
}

/// Checked addition that reports an overflow and then saturates.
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

/// Checked subtraction that reports an overflow and then saturates.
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

impl Vault {
    /// This vault's amount plus that of every child; `0x44aad40` is the
    /// separate copy of the same function.
    fn equity(&self, context: &AmountContext) -> i64 {
        let mut total = context.vault_amount(&self.address);
        if let Relationship::Parent { children } = &self.relationship {
            for child in children.iter() {
                let child = *child;
                total = saturating_add(total, context.vault_amount(&child));
            }
        }
        total
    }

    /// `0x44ac610..0x44acdb8`: the equity above what keeps the leader's share
    /// worth 100, limited by the vault's perps account value and never negative.
    /// Zero if the leader is not a follower or the conversion fails.
    #[inline(never)]
    pub fn max_distributable(&self, context: &AmountContext) -> u64 {
        let equity = self.equity(context);
        let Some(leader) = self.followers.get(&self.leader) else {
            return 0;
        };
        let perps = context.perps;
        let spare = match finite_ratio(100.0, leader.share) {
            Some(least) => to_units(least)
                .map(|keep| saturating_sub(equity, keep).max(0) as u64)
                .unwrap_or(0),
            None => 0,
        };
        spare.min(perps.account_value(self.address).max(0) as u64)
    }
}

/// `a / b`, or `None` if `b` is below 1e-15 or either value is not finite.
fn finite_ratio(a: f64, b: f64) -> Option<f64> {
    if !b.is_finite() || b < 1e-15 {
        return None;
    }
    let ratio = a / b;
    if ratio.is_finite() {
        Some(ratio)
    } else {
        None
    }
}

/// `value * 10^6` as a signed integer, rounded half to even.
fn to_units(value: f64) -> Result<i64, Status> {
    let decimal = decimal_from_f64(value)?;
    let units = scale_decimal(&decimal, Rounding::Always, 6)?;
    Ok(i64::try_from(units).unwrap())
}

pub fn anchor() {
    black_box(Vault::max_distributable as fn(&Vault, &AmountContext) -> u64);
}
