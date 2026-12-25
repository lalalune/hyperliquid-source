#![forbid(unsafe_code)]
#![allow(dead_code)]

use base_k::Key;
use indexmap::IndexMap;
use rayon::prelude::*;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

enum Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
impl<K, V> Default for Map<K, V> {
    #[inline(always)]
    fn default() -> Self {
        Map::Ring(VecDeque::new())
    }
}
impl<K: PartialEq, V: PartialEq> PartialEq for Map<K, V> {
    #[inline(never)]
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Map::Ring(a), Map::Ring(b)) => a == b,
            (Map::Tree(a), Map::Tree(b)) => a == b,
            _ => false,
        }
    }
}
impl<K: Eq, V: Eq> Eq for Map<K, V> {}
impl<K, V> Map<K, V> {
    #[inline(always)]
    fn is_empty(&self) -> bool {
        match self {
            Map::Ring(q) => q.is_empty(),
            Map::Tree(t) => t.is_empty(),
        }
    }
}

#[repr(C)]
struct State {
    a: Map<u64, [u64; 3]>,
    b: Map<u32, [u64; 2]>,
    tail0: u64,
    tail1: u64,
}

#[repr(C)]
struct Row {
    prefix: [u64; 12],
    users: IndexMap<Key, [u64; 15]>,
    rest: [u64; (0x510 - 0xa8) / 8],
}
impl Row {
    #[inline(always)]
    fn has_user(&self, user: Key) -> bool {
        self.users.contains_key(&user)
    }
}
impl State {
    #[inline(never)]
    fn retain_nonzero(&mut self) {
        match &mut self.a {
            Map::Ring(q) => q.retain(|(_, v)| v[0] | v[1] != 0),
            Map::Tree(t) => {
                t.retain(|_, v| v[0] | v[1] != 0);
                if t.len() < 32 {
                    self.a = Map::Ring(std::mem::take(t).into_iter().collect());
                }
            }
        }
    }
    #[inline(always)]
    fn clean(&mut self) -> bool {
        self.retain_nonzero();
        self.a.is_empty() && self.b == Map::default() && self.tail0 == 0 && self.tail1 == 0
    }
}

#[inline(never)]
fn prune(users: &mut IndexMap<Key, State>, arg: &Vec<Row>) -> Vec<Key> {
    let ctx = &arg;
    users
        .par_iter_mut()
        .filter_map(move |(k, state)| {
            let rows = *ctx;
            (state.clean() && rows.iter().any(|row| row.has_user(*k))).then_some(*k)
        })
        .collect()
}

#[inline(never)]
fn peer_get(m: &IndexMap<Key, [u64; 15]>, k: &Key) -> bool {
    m.get(k).is_some()
}
#[inline(never)]
fn peer_insert(m: &mut IndexMap<Key, [u64; 15]>, k: Key, v: [u64; 15]) -> Option<[u64; 15]> {
    m.insert(k, v)
}
#[inline(never)]
fn peer_swap(m: &mut IndexMap<Key, [u64; 15]>, k: &Key) -> Option<[u64; 15]> {
    m.swap_remove(k)
}
#[inline(never)]
fn drop_tree1(t: BTreeMap<u32, [u64; 2]>) {
    black_box(t);
}
#[inline(never)]
fn drop_tree2(t: BTreeMap<u32, [u64; 2]>) {
    for e in t {
        black_box(e);
    }
}

fn main() {
    black_box(prune as fn(&mut IndexMap<Key, State>, &Vec<Row>) -> Vec<Key>);
    black_box(base_k::push_key_peer as fn(&mut Vec<Key>, Key));
    black_box(peer_get as fn(&IndexMap<Key, [u64; 15]>, &Key) -> bool);
    black_box(peer_insert as fn(&mut IndexMap<Key, [u64; 15]>, Key, [u64; 15]) -> Option<[u64; 15]>);
    black_box(peer_swap as fn(&mut IndexMap<Key, [u64; 15]>, &Key) -> Option<[u64; 15]>);
    black_box(drop_tree1 as fn(BTreeMap<u32, [u64; 2]>));
    black_box(drop_tree2 as fn(BTreeMap<u32, [u64; 2]>));
}
