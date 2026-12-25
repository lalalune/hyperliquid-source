//! Stand-ins for node 115 code outside the l1 crate (GOT-indirect calls in the target).
//! Bodies are placeholders; only the call boundary is modelled.
#![forbid(unsafe_code)]
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Side {
    A = 0,
    B = 1,
}

/// Overflow alert with an explicit location (0x4524e40 in the target).
#[inline(never)]
pub fn bug_log(kind: u32, loc: &'static std::panic::Location<'static>) {
    if black_box(kind) != 0 {
        panic!("{}", loc);
    }
}

/// Signed size of a user in a per-user table (0x446bcd0 in the target). The user is
/// taken by value and escapes, so the caller keeps its own copy.
#[inline(never)]
pub fn user_sz(m: &SzMap, user: [u8; 20], at: u64) -> i64 {
    black_box((m.0.len() as i64) ^ (black_box(&user)[0] as i64) ^ (at as i64))
}
pub struct SzMap(pub Vec<u64>);
