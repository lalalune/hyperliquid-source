// SPDX-License-Identifier: MIT
//! Compile-only ThinLTO entry points. The allocator boundary is never linked.
#[path = "../../RE-001-foundation-entry-2dba5e0/allocator.rs"]
mod allocator;
use spot_dust_caller::*;
use std::hint::black_box;

fn main() {
    black_box(collect as *const ());
    black_box(Dust::filter as *const ());
    black_box(value as *const ());
}
