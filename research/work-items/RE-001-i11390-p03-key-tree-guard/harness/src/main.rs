//! Rows of a u64-keyed tree whose value is (L1Map<[u8; 20], u64>, BTreeMap<[u8; 20], ()>), after the probe of
//! RE-001-node115-user-key-trees (layout representative; the original type names are unknown).
#![allow(dead_code)]
#[path = "../../../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map as Map;
use std::{
    collections::{btree_map::IntoIter, BTreeMap},
    hint::black_box,
    ptr::drop_in_place,
};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type User = [u8; 20];
type Row = (Map<User, u64>, BTreeMap<User, ()>);
fn keep<K, V>() {
    black_box(drop_in_place::<BTreeMap<K, V>> as *const ());
}
fn main() {
    black_box(IntoIter::<User, ()>::next as *const ());
    keep::<u64, Row>();
    keep::<User, u64>();
    keep::<User, ()>();
    black_box(IntoIter::<u64, Row>::next as *const ());
}
