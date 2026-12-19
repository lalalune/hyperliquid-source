//! Adapted from the MIT RE-001-node115-archive-iter-drops probe. Only shape is inferred.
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
type User = [u8; 20];
#[cfg(not(narrow))]
type X = [u64; 11];
#[cfg(narrow)]
type X = [u64; 10];
type A = (User, Choice<u64, X>);
const _: () = {
    assert!(size_of::<A>() == 56 && std::mem::offset_of!(A, 1) == 24);
    assert!(size_of::<(u64, X)>() == if cfg!(narrow) { 88 } else { 96 });
};
#[inline(never)]
pub fn keep() {
    black_box(drop_in_place::<vec::IntoIter<A>> as *const ());
    black_box(drop_in_place::<A> as *const ());
    black_box(drop_in_place::<IntoIter<u64, X>> as *const ());
}
