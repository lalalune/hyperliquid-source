// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::{btree_map::IntoIter, BTreeMap, VecDeque};
use std::hint::black_box;
use std::ptr::drop_in_place;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
type Voter = [u8; 20];
type Participants = Map<Voter, ()>;
struct State(Map<(), (Participants, Participants)>, u64);
#[inline(never)]
pub fn from_rows<K: Ord, V>(mut rows: Vec<(K, V)>) -> Option<Map<K, V>> {
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    if rows.array_windows().any(|[a, b]| a.0 == b.0) {
        return None;
    }
    if rows.len() > 64 {
        return Some(Map::Large(rows.into_iter().collect()));
    }
    let mut ring: VecDeque<_> = rows.into();
    ring.shrink_to_fit();
    Some(Map::Small(ring))
}
type Row = ((), State);
fn main() {
    black_box([
        from_rows::<(), State> as *const (),
        drop_in_place::<Row> as *const (),
        drop_in_place::<State> as *const (),
        drop_in_place::<IntoIter<(), (Participants, Participants)>> as *const (),
    ]);
}
