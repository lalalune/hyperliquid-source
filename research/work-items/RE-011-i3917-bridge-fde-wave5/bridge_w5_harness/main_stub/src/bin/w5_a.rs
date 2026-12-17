#![forbid(unsafe_code)]

use base_stub::{Address, EthEventId, L1Map, Val32, maybe_shrink};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

enum DepositVotesEnum72 {
    A([u64; 8]),
    B([u64; 8]),
}

impl Drop for DepositVotesEnum72 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("unwind");
        }
        black_box(self);
    }
}

#[inline(never)]
fn retain_l1map<K: Ord, V, F: FnMut(&K, &mut V) -> bool>(map: &mut L1Map<K, V>, mut f: F) {
    match map {
        L1Map::Small(dq) => {
            dq.retain_mut(|(k, v)| f(k, v));
            maybe_shrink(map);
        }
        L1Map::Large(bt) => {
            bt.retain(f);
            maybe_shrink(map);
        }
    }
}

#[inline(never)]
fn retain_in_set(map: &mut L1Map<Address, Val32>, keep: &BTreeSet<Address>) {
    retain_l1map(map, |k, _| keep.contains(k));
}

#[inline(never)]
fn retain_not_in_set(map: &mut L1Map<Address, Val32>, drop_set: &BTreeSet<Address>) {
    retain_l1map(map, |k, _| !drop_set.contains(k));
}

#[inline(never)]
fn touch_iter_1(m: BTreeMap<Address, Val32>) {
    let mut it = m.into_iter();
    black_box(it.next());
}

#[inline(never)]
fn touch_iter_2(m: BTreeMap<Address, Val32>) {
    let mut it = m.into_iter();
    black_box(it.next());
    black_box(2u64);
}

#[inline(never)]
fn touch_vec_1(m: BTreeMap<Address, Val32>) -> Vec<(Address, Val32)> {
    m.into_iter().collect()
}

#[inline(never)]
fn touch_vec_2(m: BTreeMap<Address, Val32>, out: &mut Vec<Vec<(Address, Val32)>>) {
    out.push(m.into_iter().collect());
}

#[inline(never)]
fn touch_dv_vec_1(m: BTreeMap<EthEventId, DepositVotesEnum72>) -> Vec<(EthEventId, DepositVotesEnum72)> {
    m.into_iter().collect()
}

#[inline(never)]
fn touch_dv_vec_2(
    m: BTreeMap<EthEventId, DepositVotesEnum72>,
    out: &mut Vec<Vec<(EthEventId, DepositVotesEnum72)>>,
) {
    out.push(m.into_iter().collect());
}

#[inline(never)]
fn touch_dv_it_drop_1(it: std::collections::btree_map::IntoIter<EthEventId, DepositVotesEnum72>) {
    black_box(1u64);
    drop(it);
}

#[inline(never)]
fn touch_dv_it_drop_2(it: std::collections::btree_map::IntoIter<EthEventId, DepositVotesEnum72>) {
    black_box(2u64);
    drop(it);
}

#[inline(never)]
fn touch_dv_opt_drop_1(x: Option<DepositVotesEnum72>) {
    black_box(1u64);
    drop(x);
}

#[inline(never)]
fn touch_dv_opt_drop_2(x: Option<DepositVotesEnum72>) {
    black_box(2u64);
    drop(x);
}

fn main() {
    let mut m = black_box(L1Map::Small(VecDeque::<(Address, Val32)>::new()));
    let _ = black_box(L1Map::Large(BTreeMap::<Address, Val32>::new()));
    let s = black_box(BTreeSet::<Address>::new());
    retain_in_set(&mut m, &s);
    retain_not_in_set(&mut m, &s);
    touch_iter_1(black_box(BTreeMap::new()));
    touch_iter_2(black_box(BTreeMap::new()));
    let _ = black_box(touch_vec_1(black_box(BTreeMap::new())));
    let mut outs = black_box(Vec::new());
    touch_vec_2(black_box(BTreeMap::new()), &mut outs);

    let _ = black_box(DepositVotesEnum72::A([0; 8]));
    let _ = black_box(DepositVotesEnum72::B([0; 8]));
    let _ = black_box(touch_dv_vec_1(black_box(BTreeMap::new())));
    let mut dv_outs = black_box(Vec::new());
    touch_dv_vec_2(black_box(BTreeMap::new()), &mut dv_outs);
    touch_dv_it_drop_1(black_box(BTreeMap::new().into_iter()));
    touch_dv_it_drop_2(black_box(BTreeMap::new().into_iter()));
    touch_dv_opt_drop_1(black_box(None));
    touch_dv_opt_drop_2(black_box(None));
}
