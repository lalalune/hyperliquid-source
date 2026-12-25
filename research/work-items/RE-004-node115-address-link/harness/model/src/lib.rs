//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]
mod err;
pub mod evm;
mod l1_map;
#[macro_use]
mod link;
mod link_long;
mod link_short;
mod state;

use std::hint::black_box;

/// Never inlined: a small function would be compiled in the driver crate.
#[inline(never)]
pub fn keep() {
    black_box(link_short::link as fn(_, _) -> _);
    black_box(link_long::link as fn(_, _) -> _);
    black_box(state::registry_users as fn(_, _, _) -> _);
}
