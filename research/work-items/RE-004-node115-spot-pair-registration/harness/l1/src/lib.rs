//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]
pub mod err;
pub mod qtys;
pub mod register;
pub mod spot_meta;
pub mod state;

/// Never inlined: a small function would be compiled in the driver crate.
#[inline(never)]
pub fn keep() {
    register::keep();
    state::keep();
}
