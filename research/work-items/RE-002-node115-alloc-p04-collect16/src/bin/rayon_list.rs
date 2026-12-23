// SPDX-License-Identifier: MIT
//! rayon 1.10.0 unindexed collect (filter + map into Vec, through LinkedList<Vec<T>>) for the 56-byte row
//! ([u8; 20], Map<u64, u64>) of RE-001-node115-foundation-nested-row-cleanup, whose source this file repeats so that
//! <Vec<Row> as Drop>::drop keeps the shape that packet matched at 0x3da66a0. Built only; never run.
use rayon::prelude::*;
use std::{
    collections::{btree_map::IntoIter, BTreeMap, VecDeque},
    hint::black_box,
    ptr::drop_in_place,
};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
#[repr(C)]
pub struct Data<K, V, const N: usize>(Map<K, V>, [u64; N]);
type User = [u8; 20];
fn retain<Row, K, V>() {
    black_box([
        drop_in_place::<Vec<Row>> as *const (),
        std::mem::drop::<Vec<Row>> as *const (),
        drop_in_place::<Row> as *const (),
        drop_in_place::<IntoIter<K, V>> as *const (),
    ]);
}
pub fn collect_rows(xs: &[u64]) -> Vec<(User, Map<u64, u64>)> {
    xs.par_iter().filter(|x| **x > 3).map(|x| ([*x as u8; 20], Map::Small(VecDeque::from([(*x, *x)])))).collect()
}
fn main() {
    let n = black_box(10u64);
    let xs: Vec<u64> = (0..n).collect();
    black_box(collect_rows(black_box(&xs)).len());
    retain::<(User, Data<u64, [u64; 4], 3>), u64, [u64; 4]>();
    retain::<([u8; 16], Data<User, [u64; 3], 3>), User, [u64; 3]>();
    retain::<([u8; 32], Data<User, u64, 5>), User, u64>();
    retain::<(User, Map<u64, u64>), u64, u64>();
    retain::<(User, Data<User, [u64; 3], 1>), User, [u64; 3]>();
    retain::<(User, Map<User, [u64; 3]>), User, [u64; 3]>();
}
