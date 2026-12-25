#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Boundary crate: types, layout and the callees that the target reaches through GOT slots.
pub use chrono::NaiveDateTime;
use std::collections::BTreeSet;
use std::hint::black_box;
use std::panic::Location;
pub mod amounts;
mod err;
pub mod l1_map;
pub use err::L1Err;

pub type User = [u8; 20];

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

/// 0x447db40; stub.
#[inline(never)]
pub fn debit(perps: &mut Perps, user: &User, units: u64) {
    may_panic();
    black_box((perps as *mut _ as usize, user, units));
}

/// The 0xb0-byte deposit output (variants from RE-001-i3925-vaults-deposit-output-drop).
pub enum DepositOutput {
    V0,
    V1,
    V2,
    V3,
    V4(User, f64),
    V5 { requested: f64, commission: f64, closing: f64, basis: f64, paid: f64, vault: User, user: User },
    V6,
    V7(f64, User),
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

/// 0x446bdd0 with a result that is known not to be negative.
pub fn withdrawable(perps: &Perps, user: User) -> i64 {
    work!();
    black_box((perps as *const _ as usize, &user));
    black_box(0i64).max(0)
}
