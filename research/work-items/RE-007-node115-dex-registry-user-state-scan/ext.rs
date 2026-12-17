#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Minimal external crate boundary for the node #115 non-diverging soft-assert recorder
//! `0x4524e40` (reached through GOT slot `0x64e4ea8` as `call *GOT`): arguments are a `u8`
//! kind in `edi` and the caller `Location` in `rsi`, i.e. a `#[track_caller]` function.

use std::panic::Location;

#[track_caller]
#[inline(never)]
pub fn soft_assert_report(kind: u8) {
    let loc = Location::caller();
    std::hint::black_box((kind, loc.file(), loc.line()));
}
