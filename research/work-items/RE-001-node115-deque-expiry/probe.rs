#![allow(dead_code)]
#[cfg(not(local_growth))]
extern crate keys;
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map as Map;
use std::{
    collections::{BTreeMap, btree_map::IntoIter},
    hint::black_box,
    ptr::drop_in_place,
};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type User = [u8; 20];
type X = Map<User, [u64; 9]>;
type Y = Map<User, [u64; 10]>;
#[repr(C)]
struct Front(X, [u64; 9], Y);
#[repr(C)]
struct Detail(Front, u64, Option<X>, [u64; 22]);
#[repr(C)]
struct Brief(X, [u64; 2], u64);
enum Outer {
    Full(Detail),
    Short(Brief),
}
#[repr(C)]
struct Payload(Vec<[u8; 32]>, Outer);
type Entry = ([u8; 32], Payload);
use std::collections::VecDeque;

type Key = [u8; 32];
#[inline(never)]
fn prune(q: &mut VecDeque<Entry>, cutoff: std::cell::Cell<u64>, expired: &mut Vec<Key>) {
    retain(q, |k, v| pred::keep(k, v, &cutoff, expired));
}
mod pred {
    use super::*;
    pub(super) fn keep(
        k: &Key,
        v: &mut Payload,
        cutoff: &std::cell::Cell<u64>,
        expired: &mut Vec<Key>,
    ) -> bool {
        let when = match &v.1 {
            Outer::Full(d) => d.1,
            Outer::Short(b) => b.2,
        };
        if when.saturating_add(1) < cutoff.get() {
            expired.push(*k);
            false
        } else {
            true
        }
    }
}
fn retain<K, V, F: FnMut(&K, &mut V) -> bool>(q: &mut VecDeque<(K, V)>, mut f: F) {
    q.retain_mut(|(k, v)| f(k, v))
}
const _: () = assert!(std::mem::size_of::<Entry>() == 408);
mod set;
fn main() {
    set::keep();
    black_box(prune as *const ());
    black_box(drop_in_place::<Entry> as *const ());
    black_box(drop_in_place::<Payload> as *const ());
    black_box(drop_in_place::<Outer> as *const ());
    black_box(IntoIter::<User, [u64; 9]>::next as *const ());
    black_box(drop_in_place::<X> as *const ());
    black_box(drop_in_place::<Y> as *const ());
    black_box(drop_in_place::<BTreeMap<User, [u64; 10]>> as *const ());
}
