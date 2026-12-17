#![forbid(unsafe_code)]
#![allow(dead_code)]
//! The amount an account can withdraw from a vault (`0x44abfb0`, lead
//! `l1/src/vault/mod.rs`).
//!
//! The match needs four codegen units: that decides whether std's B-tree
//! iterator helpers are inlined before or after ThinLTO.
use hl_i3925_b5_base::{finite_clamp, may_panic, report, Map, MarginMode, PerpAccount, User};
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

fn to_amount(x: f64) -> i64 {
    finite_clamp(x, i64::MIN as f64, i64::MAX as f64) as i64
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

    /// `0x44abfb0..0x44ac60e`: the account's share of the equity, limited by the
    /// vault's perps account value and never negative. The leader must leave
    /// 5/95 of the other followers' equity in the vault, and at least 100_000_000.
    #[inline(never)]
    pub fn max_withdrawable(&self, context: &AmountContext, user: &User) -> i64 {
        let equity = self.equity(context);
        let Some(follower) = self.followers.get(user) else {
            return 0;
        };
        let perps = context.perps;
        let mut amount = to_amount(equity as f64 * follower.share);
        if *user == self.leader {
            let others = saturating_sub(equity, amount);
            let keep = to_amount(others as f64 * (0.05 / 0.95)).max(100_000_000);
            amount = saturating_sub(amount, keep);
        }
        amount.min(perps.account_value(self.address)).max(0)
    }
}

pub fn anchor() {
    black_box(Vault::max_withdrawable as fn(&Vault, &AmountContext, &User) -> i64);
}
