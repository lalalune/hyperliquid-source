//! Opaque call boundary for the node #115 notional value reader
//! reconstruction.
//!
//! These bodies are placeholders, not reconstructions. They exist so that the
//! reconstructed callers emit a call through the GOT, as node #115 does for
//! callees that live outside the caller's codegen unit.
#![forbid(unsafe_code)]

use core::hint::black_box;

/// Stand-in for the caller-located invariant reporter reached through GOT
/// slot `0x64e4ea8` in node #115.
#[inline(never)]
#[track_caller]
pub fn report_invariant(kind: u32) {
    black_box((kind, core::panic::Location::caller()));
}

/// 32-byte result of the per-user summary reached through GOT slot
/// `0x64e6d20`. Only the first two words are read by the reconstruction.
#[repr(C)]
pub struct UserSummary {
    pub ntl: i64,
    pub debit: u64,
    pub rest: [u64; 2],
}

/// Stand-in for the per-user summary routine (GOT slot `0x64e6d20`). Only
/// the call shape is established.
#[inline(never)]
pub fn user_summary(
    state: &[u64; 15],
    flag: bool,
    mode: u8,
    option: u8,
    rows: &[u64; 3],
    owner: &u8,
) -> UserSummary {
    black_box((state, flag, mode, option, rows, owner));
    black_box(UserSummary { ntl: 0, debit: 0, rest: [0; 2] })
}

/// Stand-in for the address predicate reached through GOT slot `0x64e5ae8`.
#[inline(never)]
pub fn address_predicate(user: &[u8; 20]) -> bool {
    black_box(user);
    black_box(false)
}
