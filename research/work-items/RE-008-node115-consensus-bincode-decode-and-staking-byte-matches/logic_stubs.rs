#![forbid(unsafe_code)]
//! External GOT-dispatched host stubs for pure first-party `consensus` & `staking` business logic
//! compiled under `--crate-type=dylib` with zero external crates.io dependencies.

use core::hint::black_box;
use core::panic::Location;

pub struct TimeVal {
    pub a: u32,
    pub b: u32,
    pub c: u32,
}

#[inline(never)]
pub fn get_now() -> TimeVal {
    black_box(TimeVal { a: 0, b: 0, c: 0 })
}

#[inline(never)]
pub fn bug_log(kind: u32, loc: &'static Location<'static>) {
    black_box((kind, loc));
}
