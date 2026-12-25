// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Collection of an owned set of 0x30-byte members into a vector (node #115). Compiled for comparison only, never executed.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::collections::BTreeSet;
use std::hint::black_box;

/// Set member of 0x30 bytes whose first word is a tag, 0 or 1.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Member {
    A([u64; 5]),
    B([u64; 5]),
}
#[inline(never)]
pub fn members(s: BTreeSet<Member>) -> Vec<Member> {
    s.into_iter().collect()
}
/// Walks an owned set, so that the owning iterator has a second user.
#[inline(never)]
pub fn walk_owned(s: BTreeSet<Member>) { for r in s { black_box(r); } }

fn main() {
    black_box(members as fn(BTreeSet<Member>) -> Vec<Member>);
    walk_owned(black_box(BTreeSet::new()));
}
