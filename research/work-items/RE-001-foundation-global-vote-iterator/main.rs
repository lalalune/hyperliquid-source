// MIT. Unit key and global vote state.
#![allow(dead_code, non_camel_case_types, non_snake_case)]
mod action;
mod allocator;
mod l1_map;
use action::VoteGlobalAction as Action;
use l1_map::L1Map;
use std::{collections::BTreeMap, hint::black_box};
type Votes = (L1Map<[u8; 20], u64>, L1Map<[u8; 20], ()>);
#[cfg(not(wide))]
type Record = (Option<Action>, L1Map<Action, Votes>);
#[cfg(wide)]
type Record = (Option<Action>, L1Map<Action, Votes>, u64);
fn main() {
    black_box(BTreeMap::<(), Record>::split_off::<()> as *const ());
    walk(black_box(Default::default()));
    black_box(collect as *const ());
}
#[inline(never)]
fn walk(m: BTreeMap<Action, Votes>) {
    for row in m {
        black_box(row);
    }
}
fn collect(rows: Vec<((), Record)>) -> BTreeMap<(), Record> {
    rows.into_iter().collect()
}
const _: () = {
    assert!(size_of::<Action>() == 240);
    assert!(size_of::<Record>() == if cfg!(wide) { 280 } else { 272 });
};
