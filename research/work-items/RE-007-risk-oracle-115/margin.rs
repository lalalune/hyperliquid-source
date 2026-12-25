// SPDX-License-Identifier: MIT
//! RE-007 #3916 margin bound, based on node #115 0x447fac0.
//! The resolver contract follows the MIT RE-004 perp-meta wave 2 packet.
#![allow(dead_code)]
include!("state.rs");
include!("width.rs");
#[cfg(not(test))]
fn main() {
    std::hint::black_box(margin as *const ());
}
