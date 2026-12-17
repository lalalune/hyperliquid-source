#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Independently authored node #115 `dex-registry` zipped `(perp_dexes, clearinghouses)`
//! per-user state scan closure (`l1/src/dex_registry/dex_registry.rs:37:48`), reproducing
//! the twin `.text` FDEs `0x2c774c0..0x2c77640` and `0x560f890..0x560fa10` (2 x 384 B)
//! with `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2021 --crate-type=bin
//! -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie -C codegen-units=1`).
//!
//! Field names below are neutral where the binary does not establish their meaning.
//! Callees are opaque stand-ins: only their call sites (relocation-masked) are compared.

use ext::soft_assert_report;
use std::hint::black_box;
use std::sync::LazyLock;

/// 20-byte user address, copied to the caller stack before every lookup (`movups` + `mov` of 4 B).
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Address(pub [u8; 20]);

/// `0x78`-byte per-user clearinghouse record; the `LazyLock` `Once` word sits at `+0x78`.
#[repr(C)]
#[derive(Default)]
pub struct UserState {
    _head: [u64; 4],
    /// Word at `+0x20`; the scan reports `true` when it is non-zero.
    pub field_20: u64,
    _tail: [u64; 10],
}

/// `Clearinghouse + 0x60` user map; lookup callee `0x4716be0` in both twins.
#[repr(C)]
pub struct ClearinghouseUsers(u64);
impl ClearinghouseUsers {
    #[inline(never)]
    pub fn get(&self, mut user: Address) -> Option<&UserState> {
        black_box(&mut user);
        black_box(self);
        black_box(None)
    }
}

/// `PerpDex + 0x188` per-user map; callee `0x2d357d0` (first twin) / `0x5a1d500` (second twin).
#[repr(C)]
pub struct PerpDexUsers(u64);
impl PerpDexUsers {
    #[inline(never)]
    pub fn get(&self, mut user: Address) -> Option<&u64> {
        black_box(&mut user);
        black_box(self);
        black_box(None)
    }
}

/// Third captured map; callee `0x2d35520` (first twin) / `0x5a1d230` (second twin).
#[repr(C)]
pub struct OtherUsers(u64);
impl OtherUsers {
    #[inline(never)]
    pub fn get(&self, mut user: Address) -> Option<&u64> {
        black_box(&mut user);
        black_box(self);
        black_box(None)
    }
}

/// `Clearinghouse`, stride `0x510`.
#[repr(C)]
pub struct Clearinghouse {
    _p0: [u8; 0x60],
    pub user_states: ClearinghouseUsers,
    _p1: [u8; 0x510 - 0x68],
}

static DEFAULT_USER_STATE: LazyLock<UserState> = LazyLock::new(UserState::default);

impl Clearinghouse {
    /// Missing users fall back to the shared default record (evaluated eagerly).
    pub fn user_state(&self, user: Address) -> &UserState {
        self.user_states.get(user).unwrap_or(&*DEFAULT_USER_STATE)
    }
}

/// `PerpDex`, stride `0x200`.
#[repr(C)]
pub struct PerpDex {
    _p0: [u8; 0x188],
    pub users: PerpDexUsers,
    _p1: [u8; 0x200 - 0x190],
}

/// Fifth capture: only its `+0x20` word is read.
#[repr(C)]
pub struct Tail {
    _p0: [u8; 0x20],
    pub field_20: u64,
}

/// Closure environment, in capture order: `+0x00` clearinghouses, `+0x08` perp DEXes
/// (both unique borrows: lengths are re-read after the soft-assert call), `+0x10` third map,
/// `+0x18` user, `+0x20` tail record.
#[repr(C)]
pub struct Env<'a> {
    pub clearinghouses: &'a mut Vec<Clearinghouse>,
    pub perp_dexes: &'a mut Vec<PerpDex>,
    pub other: &'a OtherUsers,
    pub user: &'a Address,
    pub tail: &'a Tail,
}

#[inline(never)]
pub fn dexreg_user_state_scan(env: &mut Env) -> bool {
    if env.perp_dexes.len() != env.clearinghouses.len() {
        soft_assert_report(5);
    }
    if env
        .perp_dexes
        .iter()
        .zip(env.clearinghouses.iter())
        .position(|(pd, ch)| ch.user_state(*env.user).field_20 != 0 || pd.users.get(*env.user).is_some())
        .is_some()
    {
        return true;
    }
    if env.other.get(*env.user).is_some() {
        return true;
    }
    env.tail.field_20 != 0
}

fn main() {
    let env: &mut Env = black_box(None::<&mut Env>).unwrap();
    black_box(dexreg_user_state_scan(env));
}
