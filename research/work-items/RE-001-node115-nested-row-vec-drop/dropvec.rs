#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::{collections::btree_map::IntoIter, hint::black_box, ptr::drop_in_place};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
struct Left([u64; 11]);
struct Right([u64; 11]);
fn keep<T>() {
    type Inner<V> = L1Map<u64, V>;
    type Pair<V> = ([u8; 20], Inner<V>);
    black_box(drop_in_place::<Pair<T>> as *const ());
    black_box(drop_in_place::<Vec<Pair<T>>> as *const ());
    black_box(drop_in_place::<Option<Vec<Pair<T>>>> as *const ());
    black_box(drop_in_place::<[Vec<Pair<T>>]> as *const ());
    black_box(drop_in_place::<Inner<T>> as *const ());
    black_box(discard::<T> as *const ());
    black_box(<IntoIter<u64, T> as Iterator>::next as *const ());
}
fn main() {
    keep::<Left>();
    keep::<Right>();
}
#[inline(never)]
fn discard<T>(
    v: Vec<([u8; 20], L1Map<u64, T>)>,
    n: usize,
) -> Result<Vec<([u8; 20], L1Map<u64, T>)>, ()> {
    if v.len() == n { Ok(v) } else { Err(()) }
}
