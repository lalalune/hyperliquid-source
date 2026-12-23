//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
use rayon::prelude::*;
use std::collections::{BTreeSet, LinkedList};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use d1_base::{weight, Map, User};

/// 88 bytes with two table lengths at +0x38 and +0x50
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Account {
    w: [u64; 11],
}
impl Account {
    pub fn is_empty(&self) -> bool {
        self.w[10] == 0 && self.w[7] == 0
    }
}
#[inline(never)]
pub fn prune(map: &Map<User, Account>) -> Vec<User> {
    let pred = |(u, v): (&User, &Account)| if v.is_empty() { Some(*u) } else { None };
    match map {
        Map::Short(v) => v.par_iter().map(|(a, x)| (a, x)).filter_map(pred).collect(),
        Map::Tree(v) => v.par_iter().filter_map(pred).collect(),
    }
}
#[inline(never)]
pub fn prune_set(map: &Map<User, Account>, set: &mut BTreeSet<User>) {
    let pred = |(u, v): (&User, &Account)| if v.is_empty() { Some(*u) } else { None };
    match map {
        Map::Short(v) => set.par_extend(v.par_iter().map(|(a, x)| (a, x)).filter_map(pred)),
        Map::Tree(v) => set.par_extend(v.par_iter().filter_map(pred)),
    }
}

/// Fillers: rayon_core::job, rayon_core::registry (both hold copies of the closures) and alloc::collections::linked_list get
/// larger than the unit that holds everything else.
#[inline(never)]
fn extra(a: u64, b: u64) -> (u64, u64) {
    rayon::join(move || weight::<1>(a), move || weight::<2>(b))
}
pub struct Heavy(u64);
impl Drop for Heavy {
    #[inline]
    fn drop(&mut self) {
        black_box(weight::<2>(weight::<1>(self.0)));
    }
}
#[inline(never)]
pub fn drop_list(l: LinkedList<Heavy>) {
    drop(l)
}

/// The same for alloc::raw_vec.
#[inline(never)]
pub fn hold_vec<const N: usize>(v: Vec<[u8; N]>) {
    drop(v)
}

fn main() {
    black_box(prune as fn(_) -> _);
    black_box(prune_set as fn(_, _));
    black_box(extra as fn(_, _) -> _);
    black_box(drop_list as fn(_));
    macro_rules! many {
        ($($n:literal)*) => { $(black_box(hold_vec::<$n> as fn(_)); black_box(hold_vec::<{ $n + 100 }> as fn(_)); black_box(hold_vec::<{ $n + 200 }> as fn(_)); black_box(hold_vec::<{ $n + 300 }> as fn(_));)* };
    }
    many!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
}
