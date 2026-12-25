#![allow(dead_code)]
//! Follower shares after a deposit: reconstruction of node 115
//! 0x44ad9e0 (lead l1/src/vault/mod.rs).
//! The map module is a copy of src/node115-base/src/l1_map.rs with owned
//! iteration and FromIterator added and crate-private visibility; entry,
//! or_default, or_insert and from_iter are inline(never) boundaries because
//! the target calls them as separate functions.
use hl_i3925_dep_base::{ratio, report, User};
pub(crate) mod l1_map;
use l1_map::L1Map;
use std::{collections::BTreeSet, hint::black_box, panic::Location};

/// Argument bundle for the per-vault amount (stub boundary 0x44a9430).
pub struct AmountContext<'a> {
    perps: &'a [u64; 4],
    rest: [u64; 2],
}

impl AmountContext<'_> {
    #[inline(never)]
    pub(crate) fn vault_amount(&self, vault: &User) -> i64 {
        if black_box(false) {
            panic!();
        }
        black_box((self, vault));
        black_box(0)
    }
}

/// 12-byte, 4-aligned time value copied twice into a new follower.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time([u32; 3]);

/// 48-byte follower record.
#[repr(C)]
pub struct FollowerState {
    share: f64,
    a: u64,
    b: u64,
    first: Time,
    last: Time,
}

impl FollowerState {
    fn new(time: Time) -> Self {
        Self { share: 0.0, a: 0, b: 0, first: time, last: time }
    }
}

#[repr(u32)]
pub enum Relationship {
    Normal = 0,
    Child { parent: User } = 1,
    Parent { children: BTreeSet<User> } = 2,
}

#[repr(C)]
pub struct Vault {
    relationship: Relationship,
    unread0: [u64; 6],
    followers: L1Map<User, FollowerState>,
    unread1: [u8; 0x1c],
    address: User,
    leader: User,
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

fn to_f64(amount: i64) -> f64 {
    amount as f64 / 1e6
}

impl Vault {
    /// The value of the vault and of its children.
    fn equity(&self, context: &AmountContext) -> i64 {
        let mut total = context.vault_amount(&self.address);
        if let Relationship::Parent { children } = &self.relationship {
            for key in children.iter() {
                let child = *key;
                // Unused second copy: the partition into units that gives the target's layout needs it (build device).
                let other = *key;
                total = saturating_add(total, context.vault_amount(&child));
                let _ = other;
            }
        }
        total
    }

    /// The sum of all shares. Its result is not used by the target.
    #[inline]
    fn total_share(&self) -> f64 {
        self.followers.values().map(|follower| follower.share).sum()
    }
}

/// Follower shares after a deposit (0x44ad9e0).
impl Vault {
    #[inline(never)]
    pub fn add_deposit(
        &mut self,
        user: User,
        deposit: i64,
        equity: i64,
        time: &Time,
        context: &AmountContext,
    ) {
        let total = saturating_add(equity, deposit).max(0);
        if deposit > 0 {
            let _ = self.equity(context);
        }
        let total = if total > 0 { to_f64(total) } else { 0.0 };
        let before = to_f64(equity);
        let mut amounts: L1Map<User, f64> =
            self.followers.iter().map(|(user, follower)| (*user, follower.share * before)).collect();
        *amounts.entry(user).or_default() += to_f64(deposit);
        for (user, amount) in amounts {
            let share = ratio(amount, total);
            self.followers.entry(user).or_insert(FollowerState::new(*time)).share = share;
        }
        let _ = self.total_share();
    }
}

pub fn anchor() {
    black_box(Vault::add_deposit as fn(&mut Vault, User, i64, i64, &Time, &AmountContext));
}
