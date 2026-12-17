#![forbid(unsafe_code)]
#[path = "../../../src/node115-base/tests/timed_entries/rows.rs"]
mod rows;
use node115_base::l1_map::{Entry, L1Map, OccupiedEntry};
use rows::{CountedTime, RelativeDifference};
use std::collections::{BTreeMap, VecDeque, btree_map};
use std::hint::black_box;

#[inline(never)]
fn roots<K: Ord + 'static, V: 'static>() {
    black_box(Entry::<'static, K, V>::or_insert as fn(_, _) -> _);
    black_box(OccupiedEntry::<'static, K, V>::remove_entry as fn(_) -> _);
    black_box(L1Map::<K, V>::insert as fn(&mut _, _, _) -> _);
    black_box(L1Map::<K, V>::entry as for<'a> fn(&'a mut _, _) -> Entry<'a, K, V>);
    black_box(btree_map::VacantEntry::<'static, K, V>::insert as fn(_, _) -> _);
    black_box(btree_map::VacantEntry::<'static, K, V>::insert_entry as fn(_, _) -> _);
    black_box(BTreeMap::<K, V>::insert as fn(&mut _, _, _) -> _);
    black_box(VecDeque::<(K, V)>::insert as fn(&mut _, _, _) -> _);
    black_box(VecDeque::<(K, V)>::push_back as fn(&mut _, _) -> _);
    black_box(VecDeque::<(K, V)>::push_front as fn(&mut _, _) -> _);
}
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub fn retain() {
    roots::<[u8; 20], CountedTime>();
    roots::<u64, RelativeDifference>();
    black_box(Entry::<'static, [u8; 20], CountedTime>::or_default as fn(_) -> _);
    black_box(Entry::<'static, u64, RelativeDifference>::or_default as fn(_) -> _);
}
