//! Outer and nested map layouts adapted from RE-002-node115-rust-core-p02-state-drops (MIT).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::{
    collections::{btree_map::IntoIter, BTreeMap, VecDeque},
    hint::black_box,
    ptr::drop_in_place,
    vec,
};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
enum Choice<K, V> {
    Tree(BTreeMap<K, V>),
    Small(VecDeque<(K, V)>),
}
type Inner = Choice<[u8; 20], [u64; 9]>;
type Pair = (Inner, Inner);
#[cfg(not(narrow))]
type Key = [u64; 6];
#[cfg(narrow)]
type Key = [u64; 5];
#[repr(C)]
struct Data(Option<u64>, [u64; 5], Choice<Key, Pair>);
type Row = (u64, Data);
const _: () = {
    assert!(size_of::<Row>() == 96 && std::mem::offset_of!(Row, 1) == 8);
    assert!(std::mem::offset_of!(Data, 2) == 56);
    assert!(size_of::<(Key, Pair)>() == if cfg!(narrow) { 104 } else { 112 });
};
#[inline(never)]
pub fn keep() {
    black_box(drop_in_place::<vec::IntoIter<Row>> as *const ());
    black_box(drop_in_place::<Row> as *const ());
    black_box(drop_in_place::<IntoIter<Key, Pair>> as *const ());
}
