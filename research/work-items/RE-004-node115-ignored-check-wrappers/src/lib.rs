// SPDX-License-Identifier: MIT
//! Wrappers of node #115 that run a state check only when an Option<u64> argument is Some and discard
//! the Err of its Result<(), Error> (0x54e11c0 -> 0x54e03e0, 0x54e1260 -> 0x54df920).
//! The checks themselves are stand-ins: only their signature and the Error type matter to the wrappers.
mod galloc {
    #[global_allocator]
    static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}

/// Payload of one Error variant. #115 loads the error with aligned 16-byte moves, so the Error is 16-aligned;
/// the feature align8 builds the 8-aligned control.
#[cfg(not(feature = "align8"))]
pub type W = u128;
#[cfg(feature = "align8")]
pub type W = u64;

include!("tags.rs");

/// Stand-in for the state the checks read (only passed by reference).
pub struct State(pub [u64; 8]);

#[inline(never)]
pub fn check_a(st: &State, v: u64, d: &u64, strict: bool, e: u64) -> Result<(), Error> {
    if std::hint::black_box((st, v, d, e)).0 .0[2] == 0 && !strict { Err(Error::E176) } else { Ok(()) }
}

#[inline(never)]
pub fn check_b(st: &State, v: u64, d: &u64, strict: bool, e: u64) -> Result<(), Error> {
    if std::hint::black_box((st, v, d, e)).0 .0[3] == 0 && strict { Err(Error::E62(String::from("b"))) } else { Ok(()) }
}

#[no_mangle]
pub fn check_if_some_a(st: &State, v: Option<u64>, d: &u64, e: u64) {
    if let Some(v) = v {
        if let Err(err) = check_a(st, v, d, false, e) {
            drop(err);
        }
    }
}

#[no_mangle]
pub fn check_if_some_b(st: &State, v: Option<u64>, d: &u64, e: u64) {
    if let Some(v) = v {
        if let Err(err) = check_b(st, v, d, false, e) {
            drop(err);
        }
    }
}

/// Second callers: the checks are also called with a strict flag that is not a constant.
#[no_mangle]
pub fn strict_calls(st: &State, v: u64, d: &u64, e: u64) -> bool {
    let s = std::hint::black_box(true);
    check_a(st, v, d, s, e).is_ok() & check_b(st, v, d, s, e).is_ok()
}

/// Controls: other ways to discard the Result (feature variants).
#[cfg(feature = "variants")]
pub mod variants {
    use super::*;
    #[no_mangle]
    pub fn v_let_underscore(st: &State, v: Option<u64>, d: &u64, e: u64) {
        if let Some(v) = v { let _ = check_a(st, v, d, false, e); }
    }
    #[no_mangle]
    pub fn v_ok(st: &State, v: Option<u64>, d: &u64, e: u64) {
        if let Some(v) = v { check_a(st, v, d, false, e).ok(); }
    }
    #[no_mangle]
    pub fn v_err(st: &State, v: Option<u64>, d: &u64, e: u64) {
        if let Some(v) = v { let _ = check_a(st, v, d, false, e).err(); }
    }
}
