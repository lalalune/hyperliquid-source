//! Independently authored reconstruction of three node #115 `Clearinghouse`
//! per-user notional readers (Linux x86-64 `hl-node` #115,
//! SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
//!
//! Units: `Ntl` is the signed 64-bit notional quantity of
//! `l1/src/qtys/impl_ntl.rs` (the panic locations in the target name that
//! file). Its decimal scale is not established here. Unsigned operands are
//! converted with a checked `u64 -> i64` conversion (`l1/src/qtys/mod.rs:847`).
#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::hint::black_box;
use std::sync::LazyLock;

/// 120-byte per-user clearinghouse state. Only word 4 (`+0x20`) is read here,
/// as a non-zero test.
pub struct UserState(pub [u64; 15]);

impl Default for UserState {
    #[inline(never)]
    fn default() -> Self {
        black_box(Self([0; 15]))
    }
}

static EMPTY_USER_STATE: LazyLock<UserState> = LazyLock::new(UserState::default);

/// `Clearinghouse` prefix: user-state map `+0x60`, per-user entry map
/// `+0xa8`, row vector `+0x148`, one-byte option `+0x509`.
#[repr(C)]
pub struct Clearinghouse {
    pub head: [u8; 0x60],
    pub user_states: u64,
    pub f68: [u8; 0x40],
    pub entries: u64,
    pub fb0: [u8; 0x98],
    pub rows: [u64; 3],
    pub f160: [u8; 0x509 - 0x160],
    pub option: u8,
    pub tail: [u8; 6],
}

/// Call boundary: user-state map lookup (node #115 `0x4716be0`).
#[inline(never)]
fn user_state_lookup<'a>(map: &'a u64, user: &[u8; 20]) -> Option<&'a UserState> {
    black_box((map, user));
    black_box(None)
}

/// Entry of the map at `Clearinghouse + 0xa8`; only the unsigned 64-bit
/// amount at `+0x48` is read.
#[repr(C)]
pub struct Entry {
    pub head: [u64; 9],
    pub amount: u64,
}

/// Call boundary: lookup in the map at `+0xa8` (node #115 `0x47171f0`).
#[inline(never)]
fn entry_lookup<'a>(map: &'a u64, user: &[u8; 20]) -> Option<&'a Entry> {
    // The extra word keeps this placeholder distinct from `user_state_lookup`;
    // identical bodies would be merged into one symbol.
    black_box((map, user, 1u8));
    black_box(None)
}

/// `Ntl - Ntl`: on signed overflow the invariant reporter is called and the
/// saturated difference is used.
#[inline]
fn ntl_sub(a: i64, b: i64) -> i64 {
    match a.checked_sub(b) {
        Some(v) => v,
        None => {
            opaque::report_invariant(0);
            a.saturating_sub(b)
        }
    }
}

/// Checked `u64 -> Ntl` conversion; panics above `i64::MAX`.
#[inline]
fn ntl_from(v: u64) -> i64 {
    i64::try_from(v).unwrap()
}

/// Quantity helpers that node #115 compiled in a different codegen unit
/// from the readers: the reader at `0x447c3b0` carries its own copies of the
/// panic message, `Debug` vtable and `Location` objects for these two.
pub mod reserve {
    /// Checked `u64 -> Ntl` conversion; panics above `i64::MAX`.
    pub fn amount_to_ntl(v: u64) -> i64 {
        i64::try_from(v).unwrap()
    }

    /// `Ntl - Ntl` with the overflow report, as `ntl_sub`.
    pub fn ntl_sub(a: i64, b: i64) -> i64 {
        match a.checked_sub(b) {
            Some(v) => v,
            None => {
                opaque::report_invariant(0);
                a.saturating_sub(b)
            }
        }
    }
}

/// `amount * 1.01` in `f64`, zero when not finite, capped at `i64::MAX`,
/// truncated to an integer and floored at zero.
#[inline]
fn with_one_percent(v: i64) -> i64 {
    let f = v as f64 * 1.01;
    let f = if !f.is_finite() {
        0.0
    } else if f > i64::MAX as f64 {
        i64::MAX as f64
    } else {
        f
    };
    (f as i64).max(0)
}

impl Clearinghouse {
    #[inline]
    fn user_state(&self, user: [u8; 20]) -> &UserState {
        user_state_lookup(&self.user_states, &user).unwrap_or(&EMPTY_USER_STATE)
    }

    /// Summary notional minus the summary's unsigned debit.
    #[inline]
    fn net(&self, state: &UserState, mode: u8, option: u8) -> i64 {
        let s = opaque::user_summary(&state.0, false, mode, option, &self.rows, &self.head[0]);
        let debit = ntl_from(s.debit);
        ntl_sub(s.ntl, debit)
    }

    /// The user's entry amount, zero for users selected by the predicate or
    /// without an entry.
    #[inline]
    fn entry_amount(&self, user: &[u8; 20]) -> u64 {
        if opaque::address_predicate(user) {
            0
        } else {
            entry_lookup(&self.entries, user).map_or(0, |e| e.amount)
        }
    }
}

/// Node #115 `0x4479470..0x4479585` (277 B): summary notional minus debit for
/// `user` under `(mode, option)`.
#[inline(never)]
pub fn user_net_ntl(ch: &Clearinghouse, user: &[u8; 20], mode: u8, option: u8) -> i64 {
    let state = user_state_lookup(&ch.user_states, user).unwrap_or(&EMPTY_USER_STATE);
    ch.net(state, mode, option)
}

/// Node #115 `0x446bdd0..0x446bf59` (393 B): mode-4 net notional floored at
/// zero, minus the user's entry amount, saturating at zero.
#[inline(never)]
pub fn user_free_ntl(ch: &Clearinghouse, user: &[u8; 20]) -> u64 {
    let option = ch.option;
    let u = *user;
    let state = user_state_lookup(&ch.user_states, &u).unwrap_or(&EMPTY_USER_STATE);
    let net = ch.net(state, 4, option);
    let amount = ch.entry_amount(user);
    (net.max(0) as u64).saturating_sub(amount)
}

/// Node #115 `0x447c3b0..0x447c612` (610 B): net notional, less 1.01 times
/// the user's entry amount in mode 4, with whether user-state word `+0x20`
/// is non-zero.
#[inline(never)]
pub fn user_net_less_reserve(ch: &Clearinghouse, user: &[u8; 20], mode: u8, option: u8) -> (i64, bool) {
    let state = ch.user_state(*user);
    let net = ch.net(state, mode, option);
    let reserve = if mode == 4 {
        with_one_percent(reserve::amount_to_ntl(ch.entry_amount(user)))
    } else {
        0
    };
    (reserve::ntl_sub(net, reserve), state.0[4] != 0)
}

fn main() {
    black_box(user_state_lookup as for<'a> fn(&'a u64, &[u8; 20]) -> Option<&'a UserState>);
    black_box(entry_lookup as for<'a> fn(&'a u64, &[u8; 20]) -> Option<&'a Entry>);
    black_box(user_net_ntl as fn(&Clearinghouse, &[u8; 20], u8, u8) -> i64);
    black_box(user_free_ntl as fn(&Clearinghouse, &[u8; 20]) -> u64);
    black_box(user_net_less_reserve as fn(&Clearinghouse, &[u8; 20], u8, u8) -> (i64, bool));
}

// Packet-local MIT boundary tests: only the recovered arithmetic, never opaque lookup results.
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn subtraction_extremes() {
        for (a,b,want) in [(0,0,0),(i64::MAX,0,i64::MAX),(i64::MIN,0,i64::MIN),
            (i64::MAX,-1,i64::MAX),(i64::MIN,1,i64::MIN),(0,i64::MIN,i64::MAX),
            (-1,i64::MIN,i64::MAX),(i64::MIN,i64::MIN,0)] {
            assert_eq!(ntl_sub(a,b),want);
            assert_eq!(reserve::ntl_sub(a,b),want);
        }
    }
    #[test]
    fn unsigned_conversion_boundary() {
        for v in [0,1,i64::MAX as u64] { assert_eq!(ntl_from(v),v as i64); }
        for v in [1u64<<63,u64::MAX] {
            assert!(std::panic::catch_unwind(|| ntl_from(v)).is_err());
            assert!(std::panic::catch_unwind(|| reserve::amount_to_ntl(v)).is_err());
        }
    }
    #[test]
    fn reserve_floor_truncation_and_cap() {
        assert_eq!(with_one_percent(-1),0);
        assert_eq!(with_one_percent(0),0);
        assert_eq!(with_one_percent(1),1);
        assert_eq!(with_one_percent(100),101);
        assert_eq!(with_one_percent(i64::MAX),i64::MAX);
    }
}
