//! Independently authored reconstruction of two node #115 `SpotClearinghouse`
//! balance guards (Linux x86-64 `hl-node` #115,
//! SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
//!
//! Units: every quantity here is an integer token amount in wei (the token's
//! smallest unit, `u64`). `total` and `hold` are per-user, per-token wei.
//! No price or size quantity is involved in these two functions.
#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::sync::LazyLock;

/// Two-representation ordered map observed throughout node #115: a ring buffer
/// of sorted pairs, or a B-tree selected by the `i64::MIN` capacity niche.
pub enum SmallMap<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> SmallMap<K, V> {
    #[inline(always)]
    fn get_with(
        &self,
        k: &K,
        search: fn(&VecDeque<(K, V)>, &K) -> Result<usize, usize>,
    ) -> Option<&V> {
        match self {
            SmallMap::Small(ring) => search(ring, k)
                .ok()
                .and_then(|idx| ring.get(idx))
                .map(|(_, v)| v),
            SmallMap::Large(tree) => tree.get(k),
        }
    }
}

/// Per-token spot balance in wei. `hold` is the reserved part of `total`.
#[derive(Copy, Clone, Default)]
#[repr(C)]
pub struct TokenBalance {
    pub total_wei: u64,
    pub hold_wei: u64,
    pub entry_ntl: u64,
}

/// 80-byte per-user spot state; only the leading balance map is used here.
#[repr(C)]
pub struct SpotUserState {
    pub balances: SmallMap<usize, TokenBalance>,
    pub rest: [u64; 6],
}

impl Default for SpotUserState {
    #[inline(never)]
    fn default() -> Self {
        black_box(Self { balances: SmallMap::Large(BTreeMap::new()), rest: [0; 6] })
    }
}


impl SpotUserState {
    #[inline]
    fn balance(&self, token: usize) -> TokenBalance {
        self.balances.get_with(&token, ring_search).copied().unwrap_or_default()
    }
}

static EMPTY_USER_STATE: LazyLock<SpotUserState> = LazyLock::new(SpotUserState::default);

/// `SpotClearinghouse` prefix up to the user-state map at `+0x370`.
#[repr(C)]
pub struct SpotClearinghouse {
    pub head: [u8; 0x370],
    pub user_states: u64,
}

/// Call boundary: user-state map lookup (node #115 `0x4716cc0`).
#[inline(never)]
fn user_state_lookup<'a>(map: &'a u64, user: &[u8; 20]) -> Option<&'a SpotUserState> {
    black_box((map, user));
    black_box(None)
}

/// Sorted ring search (node #115 `0x45584b0`, registered separately as a
/// foundation window). Kept out of line; it only reads memory.
#[inline(never)]
fn ring_search(ring: &VecDeque<(usize, TokenBalance)>, k: &usize) -> Result<usize, usize> {
    ring.binary_search_by(|(key, _)| key.cmp(k))
}

/// Error byte written by the available-balance guard.
#[repr(u8)]
pub enum SpotGuardError {
    InsufficientAvailable = 0x14,
}

/// Node #115 `0x3bf4fa0..0x3bf511a` (378 B): whether `hold + wei` still fits
/// inside the user's `total` for `token`. Missing user or token reads as zero.
#[inline(never)]
pub fn spot_hold_fits_total(
    sc: &SpotClearinghouse,
    user: &[u8; 20],
    token: usize,
    wei: u64,
) -> bool {
    let state = user_state_lookup(&sc.user_states, user).unwrap_or(&EMPTY_USER_STATE);
    let balance = state.balance(token);
    let (total, hold) = (balance.total_wei, balance.hold_wei);
    hold.checked_add(wei).map(|sum| sum <= total).unwrap_or(false)
}

/// Node #115 `0x3bf4950..0x3bf4af8` (424 B): available wei (`total - hold`,
/// reported and floored at zero on underflow) if it covers `wei`.
#[inline(never)]
fn spot_available_covering(
    sc: &SpotClearinghouse,
    user: &[u8; 20],
    token: usize,
    wei: u64,
) -> Result<u64, SpotGuardError> {
    let state = user_state_lookup(&sc.user_states, user).unwrap_or(&EMPTY_USER_STATE);
    let balance = state.balance(token);
    let (total, hold) = (balance.total_wei, balance.hold_wei);
    let available = match total.checked_sub(hold) {
        Some(v) => v,
        None => {
            opaque::report_invariant(0);
            0
        }
    };
    if wei > available {
        Err(SpotGuardError::InsufficientAvailable)
    } else {
        Ok(available)
    }
}

/// Same-unit caller that keeps the guard an internal function, as it is in
/// node #115 (its only callers are `0x3bf2be0` and `0x3bf4430`).
#[inline(never)]
pub fn spot_available_caller(sc: &SpotClearinghouse, user: &[u8; 20], token: usize, wei: u64) -> u64 {
    match spot_available_covering(sc, user, token, wei) {
        Ok(v) => v,
        Err(e) => e as u64,
    }
}

fn main() {
    black_box(user_state_lookup as for<'a> fn(&'a u64, &[u8; 20]) -> Option<&'a SpotUserState>);
    black_box(ring_search as fn(&VecDeque<(usize, TokenBalance)>, &usize) -> Result<usize, usize>);
    black_box(spot_hold_fits_total as fn(&SpotClearinghouse, &[u8; 20], usize, u64) -> bool);
    black_box(spot_available_caller as fn(&SpotClearinghouse, &[u8; 20], usize, u64) -> u64);
}
