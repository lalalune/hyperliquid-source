#![forbid(unsafe_code)]
//! Boundary crate. The target reaches the event report through GOT slot
//! 0x64e4ea8, so it lives outside the vault crate. The body is a stub.
use std::hint::black_box;
use std::panic::Location;

/// 20-byte account address.
pub type User = [u8; 20];

/// Keeps an unwinding edge in a stub.
#[inline(never)]
pub fn may_panic() {
    if black_box(false) {
        panic!()
    }
}

/// Reports a checked-arithmetic event and returns (stub).
#[inline(never)]
pub fn report(kind: u32, at: &'static Location<'static>) {
    may_panic();
    black_box((kind, at));
}
