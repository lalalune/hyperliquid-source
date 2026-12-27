// SPDX-License-Identifier: MIT
//! Independent model of the staking link step at 0x469fe90 of node #115. Only its machine code is compared; names are descriptive.
#![allow(dead_code)]
pub mod l1_map;
pub mod status;
pub mod tracker;

/// Keeps the compared function reachable without letting LLVM see its arguments.
#[inline(never)]
pub fn anchor() {
    std::hint::black_box(tracker::LinkTracker::confirm as fn(&mut tracker::LinkTracker, &tracker::Link) -> _);
}
