//! Second users of helpers that the node calls out of line. They only steer inlining (build device).
use crate::l1_map::L1Map;
use crate::rounds::{Address, Round, Time};
use std::collections::btree_map::IntoIter;
use std::collections::BTreeMap;
use std::hint::black_box;

#[inline(never)]
fn drop_map(map: L1Map<u64, Round>) {
    drop(map)
}
#[inline(never)]
fn next_round(rows: &mut IntoIter<u64, Round>) -> Option<(u64, Round)> {
    rows.next()
}
#[inline(never)]
fn each_user(tree: BTreeMap<Address, Time>, visit: fn(Address, Time)) {
    for (user, at) in tree {
        visit(user, at)
    }
}

pub fn keep() {
    black_box(drop_map as fn(L1Map<u64, Round>));
    black_box(next_round as fn(&mut IntoIter<u64, Round>) -> Option<(u64, Round)>);
    black_box(each_user as fn(BTreeMap<Address, Time>, fn(Address, Time)));
}
