#![forbid(unsafe_code)]
//! Per-user lookups that fall back to a lazily built default row.

use std::hint::black_box;
use std::ops::Sub;
use std::panic::Location;
use std::sync::LazyLock;

use crate::map::Map;
use crate::spot_meta::SpotMeta;

pub type User = [u8; 20];

/// Index-map owner; only its address and `get` call boundary are modelled
/// (`0x4716cc0`, `0x4716be0`).
#[repr(C)]
pub struct Users<V> {
    pub rows: Vec<V>,
    pub rest: [u64; 9],
}

impl<V> Users<V> {
    #[inline(never)]
    pub(crate) fn get(&self, user: &User) -> Option<&V> {
        black_box(user);
        self.rows.get(black_box(0))
    }
}

/// Balance row (24 B).
#[repr(C)]
pub struct Balance {
    pub total: u64,
    pub rest: [u64; 2],
}

#[repr(C)]
pub struct SpotUser {
    pub balances: Map<usize, Balance>,
    pub rest: [u64; 6],
}

static DEFAULT_SPOT_USER: LazyLock<SpotUser> = LazyLock::new(|| SpotUser {
    balances: Map::Small(Default::default()),
    rest: black_box([0; 6]),
});

/// Local callee boundary for `0x46de680`: totals of two tokens. Its semantics
/// are read from the target; its body is not claimed as a match.
#[inline(never)]
pub(crate) fn token_totals(tokens: [usize; 2], user: &SpotUser) -> [u64; 2] {
    tokens.map(|token| user.balances.get(&token).map_or(0, |balance| balance.total))
}

/// Exported (GOT-called) boundary for `0x434f580`, matched in batch 2.
#[inline(never)]
pub fn wei_to_sz(wei: u64, token: usize, meta: &SpotMeta) -> u64 {
    black_box((wei, token, meta as *const _ as usize)).0
}

#[repr(C)]
pub struct SpotState {
    pub pad00: [u64; 2],                 // +0x00
    pub meta: SpotMeta,                  // +0x10
    pub pad318: [u8; 0x370 - 0x318],     // +0x318
    pub users: Users<SpotUser>,          // +0x370
}

/// Target `0x3c0f570` (242 B): when `enabled`, whether the user's whole base
/// balance in size units is at most `limit`; otherwise `false`.
#[inline(never)]
pub fn base_balance_within_3c0f570(
    state: &SpotState,
    user: &User,
    spot: usize,
    limit: u64,
    enabled: bool,
) -> bool {
    enabled && {
        let info = state.meta.spot(spot);
        let base = info.tokens[0];
        let row = state.users.get(user).unwrap_or(&DEFAULT_SPOT_USER);
        let [base_wei, _] = token_totals(info.tokens, row);
        limit >= wei_to_sz(base_wei, base, &state.meta)
    }
}

#[repr(C)]
pub struct PerpUser {
    pub words: [u64; 14],
}

static DEFAULT_PERP_USER: LazyLock<PerpUser> = LazyLock::new(|| PerpUser { words: black_box([0; 14]) });

/// Returned by memory; only the first two words are read by the caller.
#[repr(C)]
pub struct Sums {
    pub value: i64,
    pub used: u64,
    pub rest: [u64; 2],
}

#[repr(C)]
pub struct PerpState {
    pub pad00: [u64; 12],                // +0x00
    pub users: Users<PerpUser>,          // +0x60
    pub pad_c0: [u8; 0x148 - 0xc0],      // +0xc0
    pub ctx: [u64; 4],                   // +0x148
}

/// Exported (GOT-called) boundary for `0x3beb980` (body not modelled).
#[inline(never)]
pub fn account_sums(user: &PerpUser, a: bool, b: bool, c: bool, ctx: &[u64; 4], state: &PerpState) -> Sums {
    black_box((user as *const _ as usize, a, b, c, ctx, state as *const _ as usize));
    Sums { value: black_box(0), used: black_box(0), rest: black_box([0; 2]) }
}

/// Exported (GOT-called) boundary for the arithmetic alert sink `0x4524e40`.
#[inline(never)]
pub fn quantity_alert(kind: u32, location: &'static Location<'static>) {
    black_box((kind, location));
}

/// Signed notional whose overflowing subtraction alerts, then saturates.
#[derive(Clone, Copy)]
pub struct SignedNtl(pub i64);

impl Sub for SignedNtl {
    type Output = Self;
    #[track_caller]
    fn sub(self, rhs: Self) -> Self {
        match self.0.checked_sub(rhs.0) {
            Some(value) => Self(value),
            None => {
                quantity_alert(0, Location::caller());
                Self(self.0.saturating_sub(rhs.0))
            }
        }
    }
}

fn signed(value: u64) -> SignedNtl {
    SignedNtl(i64::try_from(value).unwrap())
}

/// Target `0x4479470` (277 B): first sum minus second sum for a user; panics
/// when the second exceeds `i64::MAX`.
#[inline(never)]
pub fn net_account_value_4479470(state: &PerpState, user: &User, b: bool, c: bool) -> i64 {
    let row = state.users.get(user).unwrap_or(&DEFAULT_PERP_USER);
    let sums = account_sums(row, false, b, c, &state.ctx, state);
    (SignedNtl(sums.value) - signed(sums.used)).0
}

#[inline(never)]
pub fn anchor() {
    black_box(Users::<SpotUser>::get as for<'a> fn(&'a Users<SpotUser>, &User) -> Option<&'a SpotUser>);
    black_box(Users::<PerpUser>::get as for<'a> fn(&'a Users<PerpUser>, &User) -> Option<&'a PerpUser>);
    black_box(token_totals as fn([usize; 2], &SpotUser) -> [u64; 2]);
    black_box(wei_to_sz as fn(u64, usize, &SpotMeta) -> u64);
    black_box(base_balance_within_3c0f570 as fn(&SpotState, &User, usize, u64, bool) -> bool);
    black_box(account_sums as fn(&PerpUser, bool, bool, bool, &[u64; 4], &PerpState) -> Sums);
    black_box(quantity_alert as fn(u32, &'static Location<'static>));
    black_box(net_account_value_4479470 as fn(&PerpState, &User, bool, bool) -> i64);
}
