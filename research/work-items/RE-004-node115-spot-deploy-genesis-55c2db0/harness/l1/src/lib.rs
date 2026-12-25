// SPDX-License-Identifier: MIT
//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]

pub mod err;
pub mod genesis;
pub mod rows;
pub mod small_map;
pub mod spot_meta;
pub mod state;

/// Never inlined: a small function would be compiled in the driver crate.
#[inline(never)]
pub fn keep() {
    genesis::keep();
    rows::keep();
    state::keep();
}
