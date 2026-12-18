#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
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
type X = Map<User, [u64; 9]>;
type Y = Map<User, [u64; 10]>;
#[repr(C)]
struct Front(X, [u64; 9], Y);
#[cfg(not(flat))]
#[repr(C)]
struct Detail(Front, u64, Option<X>);
#[cfg(flat)]
#[repr(C)]
struct Detail(X, [u64; 9], Y, u64, Option<X>);
enum Outer {
    Full(Detail),
    Short(X),
}
fn main() {
    black_box(drop_in_place::<Outer> as *const ());
    black_box(IntoIter::<User, [u64; 9]>::next as *const ());
    black_box(drop_in_place::<X> as *const ());
    black_box(drop_in_place::<Y> as *const ());
    black_box(drop_in_place::<BTreeMap<User, [u64; 10]>> as *const ());
}
