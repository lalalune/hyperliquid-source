// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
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
pub struct Named<K, V, const N: usize>(String, Map<K, V>, [u64; N]);
type User = [u8; 20];
fn retain<Row, K, V>() {
    black_box([
        drop_in_place::<Vec<Row>> as *const (),
        std::mem::drop::<Vec<Row>> as *const (),
        drop_in_place::<Row> as *const (),
        drop_in_place::<IntoIter<K, V>> as *const (),
    ]);
}
fn main() {
    retain::<(u64, Named<u64, [u64; 4], 1>), u64, [u64; 4]>();
    retain::<(User, Named<u64, [u64; 3], 3>), u64, [u64; 3]>();
}
