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
fn main() {
    retain::<(User, Data<u64, [u64; 4], 3>), u64, [u64; 4]>();
    retain::<([u8; 16], Data<User, [u64; 3], 3>), User, [u64; 3]>();
    retain::<([u8; 32], Data<User, u64, 5>), User, u64>();
    retain::<(User, Map<u64, u64>), u64, u64>();
    retain::<(User, Data<User, [u64; 3], 1>), User, [u64; 3]>();
    retain::<(User, Map<User, [u64; 3]>), User, [u64; 3]>();
}
