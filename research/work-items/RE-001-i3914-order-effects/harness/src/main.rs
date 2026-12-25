// SPDX-License-Identifier: MIT
//! Keeps the compared functions and the second users of their callees. Built and disassembled, never run.
#![allow(dead_code)]
mod effects;
use effects::*;
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::ptr::drop_in_place;

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

fn main() {
    black_box(Effects::reprice as fn(&mut Effects, u64, bool, f64));
    black_box(Questions::close as fn(&mut Questions, u64));
    black_box(drop_in_place::<Effect> as unsafe fn(*mut Effect));
    black_box(drop_in_place::<Fill> as unsafe fn(*mut Fill));
    black_box(drop_in_place::<Question> as unsafe fn(*mut Question));
    black_box(drop_in_place::<BTreeMap<Address, Vec<u64>>> as unsafe fn(_));
    black_box(drop_in_place::<BTreeSet<SettledId>> as unsafe fn(_));
    // Iterating by value gives `IntoIter::dying_next` of this set a second user, so the set's drop calls it.
    let walk: fn(BTreeSet<OutcomeId>) -> u64 = |s| s.into_iter().map(|o| o.0).fold(0, |a, b| a ^ b);
    black_box(walk);
}
