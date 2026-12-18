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
use std::collections::BTreeSet;
type User = [u8; 20];
#[repr(C)]
pub struct Order(u32, [u32; 11], String, [u64; 2], String, [u64; 13]);
pub struct Book(pub BTreeSet<u64>, pub VecDeque<u64>, pub Map<u64, Order>);
type Row = (User, Book);
type Vote = ([u8; 32], (Map<[u8; 32], ()>, Map<User, ()>));
#[repr(C)]
pub struct Pending([u64; 13], Map<[u8; 32], (Map<[u8; 32], ()>, Map<User, ()>)>);
fn retain<T>() {
    black_box(drop_in_place::<T> as *const ());
}
fn main() {
    retain::<Row>();
    retain::<Vec<Row>>();
    retain::<BTreeMap<u64, Order>>();
    retain::<BTreeMap<u64, ()>>();
    retain::<Pending>();
    retain::<Vec<Pending>>();
    retain::<IntoIter<[u8; 32], (Map<[u8; 32], ()>, Map<User, ()>)>>();
    retain::<Vote>();
}
const _: () = {
    assert!(size_of::<Row>() == 112);
    assert!(size_of::<(u64, Order)>() == 224);
    assert!(size_of::<Vote>() == 96);
    assert!(size_of::<Pending>() == 136);
};
use std::mem::size_of;
