//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type User = [u8; 20];
pub struct Account {
    a: [u64; 5],
    b: Vec<u64>,
    c: Vec<u64>,
}
pub enum Map<V> {
    Short(VecDeque<(User, V)>),
    Tree(BTreeMap<User, V>),
}

#[inline(never)]
pub fn prune(map: &Map<Account>) -> Vec<User> {
    let pred = |(u, v): (&User, &Account)| {
        if v.b.is_empty() && v.c.is_empty() {
            Some(*u)
        } else {
            None
        }
    };
    match map {
        Map::Short(v) => v.par_iter().map(|(a, x)| (a, x)).filter_map(pred).collect(),
        Map::Tree(v) => v.par_iter().filter_map(pred).collect(),
    }
}
#[inline(never)]
pub fn prune_set(map: &Map<Account>, set: &mut BTreeSet<User>) {
    let pred = |(u, v): (&User, &Account)| {
        if v.b.is_empty() && v.c.is_empty() {
            Some(*u)
        } else {
            None
        }
    };
    match map {
        Map::Short(v) => set.par_extend(v.par_iter().map(|(a, x)| (a, x)).filter_map(pred)),
        Map::Tree(v) => set.par_extend(v.par_iter().filter_map(pred)),
    }
}

fn main() {
    black_box(prune as fn(_) -> _);
    black_box(prune_set as fn(_, _));
}
