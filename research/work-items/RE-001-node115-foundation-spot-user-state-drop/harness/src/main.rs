// SPDX-License-Identifier: MIT
// drop_in_place::<Option<SpotUserState>>, node 115 0x2ac5760. SpotUserState is the spot user record of
// RE-008-alt-top-state-trackers book.rs (b: L1Map<Token, UserBalance>, D: DailyScaledVlms, S: ScaledAndRawVlm).
// Here the row types are layout stand-ins: 32-byte rows for b, 24-byte rows for D, plain words for S. The
// functions other than the drop are stand-in users that give the generic helpers the target's inlining:
// the Option drop has several callers, SpotUserState is dropped nowhere else (so its drop inlines into the
// Option drop), the D map and its BTreeMap are dropped elsewhere too (so they stay out of line), and the b
// BTreeMap is consumed by value elsewhere (so IntoIter::dying_next stays out of line).
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Deque rows, or a BTreeMap behind the capacity niche i64::MIN.
pub enum L1Map<K, V> {
    Deque(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

pub type Balances = L1Map<u64, [u64; 3]>; // b: 32-byte rows
pub type DailyScaledVlms = L1Map<u64, [u64; 2]>; // D: 24-byte rows

#[repr(C)]
pub struct SpotUserState {
    pub b: Balances,
    pub d: DailyScaledVlms,
    pub s: [u64; 4],
}

#[inline(never)]
pub fn drop_one(x: Option<SpotUserState>) {
    black_box(&x);
}

#[inline(never)]
pub fn drop_other(x: Option<SpotUserState>) {
    black_box(&x);
}

#[inline(never)]
pub fn drop_two(x: Option<SpotUserState>, y: Option<SpotUserState>) {
    black_box((&x, &y));
}

#[inline(never)]
pub fn drop_vlms(x: DailyScaledVlms) {
    black_box(&x);
}

#[inline(never)]
pub fn drop_two_vlms(x: DailyScaledVlms, y: DailyScaledVlms) {
    black_box((&x, &y));
}

#[inline(never)]
pub fn drop_vlm_tree(x: BTreeMap<u64, [u64; 2]>) {
    black_box(&x);
}

#[inline(never)]
pub fn sum_balances(x: BTreeMap<u64, [u64; 3]>) -> u64 {
    let mut t = 0;
    for (k, v) in x {
        t += k + v[0];
    }
    t
}

#[inline(never)]
pub fn xor_balances(x: BTreeMap<u64, [u64; 3]>) -> u64 {
    let mut t = 0;
    for (k, v) in x {
        t ^= k + v[1];
    }
    t
}

fn main() {
    drop_one(black_box(None));
    drop_other(black_box(None));
    drop_two(black_box(None), black_box(None));
    drop_vlms(black_box(L1Map::Tree(BTreeMap::new())));
    drop_two_vlms(black_box(L1Map::Tree(BTreeMap::new())), black_box(L1Map::Tree(BTreeMap::new())));
    drop_vlm_tree(black_box(BTreeMap::new()));
    println!("{} {}", sum_balances(black_box(BTreeMap::new())), xor_balances(black_box(BTreeMap::new())));
}
