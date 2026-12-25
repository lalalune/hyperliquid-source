#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Boundary crate: types, layout and the callees that the target reaches through GOT slots.
pub use chrono::{NaiveDateTime, TimeDelta};
use std::collections::BTreeSet;
use std::hint::black_box;
use std::panic::Location;
use std::sync::LazyLock;
use std::time::Duration;
pub mod amounts;
mod err;
pub mod l1_map;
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

pub use l1_map::L1Map as Map;

#[repr(C)]
pub struct FollowerState {
    pub share: f64,
    pub deposited: u64,
    pub net: i64,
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
    pub commission: f64,
    pub lockup: f64,
    pub unread2: [u8; 12],
    pub address: User,
    pub leader: User,
    pub closed: bool,
    pub allow_deposits: bool,
    pub flag: bool,
}

#[repr(C)]
pub struct Perps {
    pub prefix: [u64; 149],
    pub balance: i64,
}

pub struct AmountContext<'a> {
    pub perps: &'a Perps,
    pub a: u64,
    pub b: u64,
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

/// 0x421a3c0; stub.
#[inline(never)]
pub fn negative_exempt(user: &User) -> bool {
    may_panic();
    black_box(*user);
    black_box(false)
}

/// 0x421a520; stub.
#[inline(never)]
pub fn share_exempt(user: &User) -> bool {
    may_panic();
    black_box(*user);
    black_box(false)
}

pub fn transfer_out(perps: &mut Perps, user: &User, amount: i64) -> Result<(), L1Err> {
    let source = *user;
    let capacity = available(perps, source) as u64;
    let units = u64::try_from(amount).unwrap();
    if capacity < units {
        drop(L1Err::U52);
        return Err(L1Err::U45);
    }
    debit(perps, &source, units);
    Ok(())
}

/// 0x447db40; stub.
#[inline(never)]
pub fn debit(perps: &mut Perps, user: &User, units: u64) {
    may_panic();
    black_box((perps as *mut _ as usize, user, units));
}

const EPSILON: f64 = 1e-15;

/// 0x14ca350 (matched separately, batch 7).
#[track_caller]
#[inline(never)]
pub fn ratio_pair(numerator: f64, denominator: f64) -> (u64, f64) {
    let unclamped = numerator;
    if !numerator.is_finite() || !denominator.is_finite() {
        return (0, numerator);
    }
    let ratio = if numerator < 0.0 && numerator > -EPSILON {
        let clamped = 0.0;
        if denominator < EPSILON {
            return (0, clamped);
        }
        clamped / denominator
    } else {
        if (unclamped < 0.0) | (denominator < EPSILON) {
            return (0, unclamped);
        }
        unclamped / denominator
    };
    (ratio.is_finite() as u64, ratio)
}

/// The 0xb0-byte deposit output (variants from RE-001-i3925-vaults-deposit-output-drop).
pub enum DepositOutput {
    V0,
    V1,
    V2,
    V3,
    V4(User, f64),
    V5,
    V6,
    V7,
    V8(String, String),
    V9(String, String),
    V10(String, Vec<(String, u64)>),
    V11(String),
    V12,
    V13,
    V14,
    V15(Option<u64>, String, String),
    V16(String),
    V17(String),
    V18(String),
    V19(String),
    V20(String),
    V21(String, String, String, String, [u64; 10]),
    V22(String),
    V23(String, String),
    V24(String),
}

impl std::fmt::Debug for FollowerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.net.fmt(f)
    }
}

/// Opaque work, so that a stub without `inline(never)` stays a call. ThinLTO then imports it, and with it the range
/// that LLVM infers for its result.
macro_rules! work {
    () => {
        may_panic();
        may_panic();
        may_panic();
        may_panic();
        may_panic();
        may_panic();
        may_panic();
        may_panic();
        may_panic();
        may_panic();
        may_panic();
        may_panic();
        may_panic();
        may_panic();
        may_panic();
        may_panic();
    };
}

/// 0x44ac610; stub with a result that is known not to be negative.
pub fn max_distributable(vault: &Vault, ctx: &AmountContext) -> u64 {
    work!();
    black_box((vault as *const _ as usize, ctx as *const _ as usize));
    black_box(0i64).max(0) as u64
}

/// 0x446bdd0 with a result that is known not to be negative.
pub fn withdrawable(perps: &Perps, user: User) -> i64 {
    work!();
    black_box((perps as *const _ as usize, &user));
    black_box(0i64).max(0)
}
