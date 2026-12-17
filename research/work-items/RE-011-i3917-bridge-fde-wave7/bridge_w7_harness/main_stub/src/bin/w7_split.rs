#![forbid(unsafe_code)]
#![allow(dead_code)]

use base_stub::{Iter, L1Map, NoVoter};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

type FieldA = (Option<Box<u64>>, Option<Box<u64>>, u64, u64);

#[repr(C)]
struct Inner64A {
    a: FieldA,
    b: L1Map<NoVoter, [u64; 9]>,
}

enum Decided<T> {
    Decided(T),
    Undecided,
}

struct Entry40 {
    votes: L1Map<(), Inner64A>,
    decided: Decided<()>,
}

#[repr(C)]
struct EpochTracker {
    _pad0: [u64; 3],
    map: L1Map<u64, Entry40>,
}

fn keys_b<K: Copy, V>(m: &L1Map<K, V>) -> impl Iterator<Item = K> + '_ {
    match m {
        L1Map::Small(d) => Iter::Small(d.iter()),
        L1Map::Large(b) => Iter::Large(b.iter()),
    }
    .map(|(&k, _)| k)
}

#[inline(always)]
fn decided_novoters(entry: &Entry40) -> Option<BTreeSet<NoVoter>> {
    let Decided::Decided(key) = &entry.decided else {
        return None;
    };
    let inner = entry.votes.get(key)?;
    Some(keys_b(&inner.b).collect())
}

#[inline(always)]
fn maybe_warn_none(entry: Entry40) {
    let Some(voters) = decided_novoters(&entry) else {
        return;
    };
    drop(voters);
}

#[inline(never)]
fn prune_before(tracker: &mut EpochTracker, cutoff: u64) -> Vec<u64> {
    let kept = tracker.map.split_off(&cutoff);
    let removed = std::mem::replace(&mut tracker.map, kept);
    let mut keys = Vec::with_capacity(removed.len());
    for (k, entry) in removed {
        maybe_warn_none(entry);
        keys.push(k);
    }
    keys
}

#[inline(never)]
fn h_it_a1(it: std::collections::btree_map::IntoIter<(), Inner64A>) {
    black_box(101u64);
    drop(it);
}
#[inline(never)]
fn h_it_a2(it: std::collections::btree_map::IntoIter<(), Inner64A>) {
    black_box(102u64);
    drop(it);
}
#[inline(never)]
fn h_it_u1(it: std::collections::btree_map::IntoIter<u64, Entry40>) {
    black_box(104u64);
    drop(it);
}
#[inline(never)]
fn h_it_u2(it: std::collections::btree_map::IntoIter<u64, Entry40>) {
    black_box(105u64);
    drop(it);
}
#[inline(never)]
fn h_next_u1(
    it: &mut std::collections::btree_map::IntoIter<u64, Entry40>,
) -> Option<(u64, Entry40)> {
    black_box(106u64);
    it.next()
}
#[inline(never)]
fn h_next_u2(
    it: &mut std::collections::btree_map::IntoIter<u64, Entry40>,
) -> Option<(u64, Entry40)> {
    black_box(107u64);
    it.next()
}
#[inline(never)]
fn h_vd1(vd: VecDeque<((), Inner64A)>) {
    black_box(108u64);
    drop(vd);
}
#[inline(never)]
fn h_vd2(vd: VecDeque<((), Inner64A)>) {
    black_box(109u64);
    drop(vd);
}
#[inline(never)]
fn h_slice1(v: Vec<(u64, Entry40)>) {
    black_box(110u64);
    drop(v);
}
#[inline(never)]
fn h_l1_it1(it: base_stub::IntoIter<u64, Entry40>) {
    black_box(111u64);
    drop(it);
}
#[inline(never)]
fn h_pp1(dq: &VecDeque<(u64, Entry40)>, k: &u64) -> usize {
    black_box(112u64);
    dq.partition_point(|(x, _)| x < k)
}
#[inline(never)]
fn h_vds1(dq: &mut VecDeque<(u64, Entry40)>, at: usize) -> VecDeque<(u64, Entry40)> {
    black_box(113u64);
    dq.split_off(at)
}
#[inline(never)]
fn h_bts1(bt: &mut BTreeMap<u64, Entry40>, k: &u64) -> BTreeMap<u64, Entry40> {
    black_box(114u64);
    bt.split_off(k)
}

fn main() {
    black_box(base_stub::touch_vec_u64_push as fn(&mut Vec<u64>, u64));
    black_box(h_it_a1 as fn(_));
    black_box(h_it_a2 as fn(_));
    black_box(h_it_u1 as fn(_));
    black_box(h_it_u2 as fn(_));
    black_box(h_next_u1 as fn(_) -> _);
    black_box(h_next_u2 as fn(_) -> _);
    black_box(h_vd1 as fn(_));
    black_box(h_vd2 as fn(_));
    black_box(h_slice1 as fn(_));
    black_box(h_l1_it1 as fn(_));
    black_box(h_pp1 as fn(_, _) -> _);
    black_box(h_vds1 as fn(_, _) -> _);
    black_box(h_bts1 as fn(_, _) -> _);
    let mut tr = black_box(EpochTracker {
        _pad0: [0; 3],
        map: L1Map::Small(VecDeque::new()),
    });
    let f: fn(&mut EpochTracker, u64) -> Vec<u64> = prune_before;
    let _ = black_box(black_box(f)(&mut tr, black_box(10u64)));
    std::mem::forget(tr);
}
