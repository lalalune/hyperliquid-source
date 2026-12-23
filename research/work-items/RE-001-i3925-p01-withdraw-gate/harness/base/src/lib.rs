#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Boundary crate: types, layout and the callees that the target reaches through GOT slots.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::panic::Location;
use std::sync::LazyLock;
use std::time::Duration;
pub use chrono::{NaiveDateTime, TimeDelta};
mod err;
pub use err::L1Err;

pub type User = [u8; 20];

static BUILD_MODE: LazyLock<String> = LazyLock::new(|| std::env::args().next().unwrap_or_default());

/// 0x1560a40: the build-mode string of a lazily initialised static (forced and unused at the log sites).
#[inline(never)]
pub fn build_mode() -> &'static str {
    &BUILD_MODE
}

#[inline(never)]
pub fn may_panic() {
    if black_box(false) {
        panic!()
    }
}

/// 0x4524e40.
#[inline(never)]
pub fn report(kind: u32, at: &'static Location<'static>) {
    may_panic();
    black_box((kind, at));
}

/// 0x15ed960.
#[inline(never)]
pub fn duration_from_secs(secs: f64) -> Duration {
    may_panic();
    black_box(secs);
    black_box(Duration::new(1, 2))
}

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
                .map(|(_, x)| x),
            Self::Large(m) => m.get(key),
        }
    }
}

#[repr(C)]
pub struct FollowerState {
    pub share: f64,
    pub a: i64,
    pub b: i64,
    pub t1: NaiveDateTime,
    pub time: NaiveDateTime,
}

#[repr(u64)]
pub enum Relationship {
    Normal = 0,
    Child { parent: User } = 1,
    Parent { children: BTreeSet<User> } = 2,
}

#[repr(C)]
pub struct Vault {
    pub relationship: Relationship,
    pub unread0: [u64; 6],
    pub followers: Map<User, FollowerState>,
    pub unread1: [u64; 1],
    pub lockup: f64,
    pub unread2: [u8; 12],
    pub address: User,
    pub leader: User,
    pub unread3: [u8; 2],
    pub flag: bool,
}

pub struct Perps([u64; 8]);

pub struct AmountContext<'a> {
    pub perps: &'a Perps,
    pub rest: [u64; 2],
}

/// 0x44abfb0 (matched separately, batch 5); stub.
#[inline(never)]
pub fn max_withdrawable(vault: &Vault, ctx: &AmountContext, user: User) -> i64 {
    may_panic();
    black_box((vault as *const _ as usize, ctx as *const _ as usize, &user));
    black_box(0)
}

/// 0x446bdd0; stub.
#[inline(never)]
pub fn available(perps: &Perps, user: User) -> i64 {
    may_panic();
    black_box((perps as *const _ as usize, &user));
    black_box(0)
}

/// Zero for a non-finite input, otherwise the input limited to [lo, hi].
pub fn finite_clamp(x: f64, lo: f64, hi: f64) -> f64 {
    if !x.is_finite() {
        0.0
    } else if x < lo || x > hi {
        x.clamp(lo, hi)
    } else {
        x
    }
}
