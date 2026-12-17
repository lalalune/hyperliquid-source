#![forbid(unsafe_code)]
#![allow(dead_code)]
//! A follower's part of a vault's equity (`0x44ab020`, lead `l1/src/vault/mod.rs`).
//!
//! The match needs four codegen units: that decides whether std's B-tree
//! iterator helpers are inlined before or after ThinLTO.
use hl_i3925_b4_base::{finite_clamp, report_overflow};
use std::{collections::{BTreeMap, BTreeSet, VecDeque}, hint::black_box, panic::Location, sync::atomic::{compiler_fence, Ordering}};

/// 20-byte account address.
pub type User = [u8; 20];

/// Argument bundle for the per-vault amount. Its layout is not modelled.
pub struct AmountContext([u64; 3]);

impl AmountContext {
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

/// Two-form map: a sorted deque, or a B-tree.
pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> Map<K, V> {
    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(v) => v
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|i| v.get(i))
                .map(|(_, value)| value),
            Self::Large(m) => m.get(key),
        }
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
}

/// Checked addition that reports an overflow and then saturates.
#[track_caller]
fn saturating_add(a: i64, b: i64) -> i64 {
    match a.checked_add(b) {
        Some(sum) => sum,
        None => {
            report_overflow(0, Location::caller());
            a.saturating_add(b)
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

    /// `0x44ab020..0x44ab49b`: the follower's share of the equity, never
    /// negative, and zero for an account that does not follow the vault.
    #[inline(never)]
    pub fn follower_equity(&self, user: &User, context: &AmountContext) -> i64 {
        let Some(follower) = self.followers.get(user) else {
            // The target keeps this path as its own block although it holds no
            // extra code. What the original source has here is unknown; the
            // fence emits no instruction and stands in for it.
            compiler_fence(Ordering::SeqCst);
            return 0;
        };
        let value = follower.share * self.equity(context) as f64;
        (finite_clamp(value, i64::MIN as f64, i64::MAX as f64) as i64).max(0)
    }
}

pub fn anchor() {
    black_box(Vault::follower_equity as fn(&Vault, &User, &AmountContext) -> i64);
}
