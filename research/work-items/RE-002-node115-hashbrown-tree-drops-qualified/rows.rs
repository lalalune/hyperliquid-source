//! Compile-only Rust BTreeMap destruction probes.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, btree_map::IntoIter};
use std::hint::black_box;
use std::ptr::drop_in_place;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C, align(16))]
pub struct Aligned<const N: usize>(pub [u64; N], pub [u64; 3]);

#[repr(C)]
pub struct Item<const N: usize>(pub [u64; N], pub [u64; 3]);

impl<const N: usize> Drop for Item<N> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}

impl<const N: usize> Drop for Aligned<N> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}

#[repr(C)]
pub struct Pair<A, B>(pub A, pub B);

#[repr(C, align(16))]
pub struct Payload(pub [u64; 10], pub String, pub [u64; 3]);

#[inline(never)]
pub fn retain<K, V>() {
    black_box(drop_in_place::<IntoIter<K, V>> as *const ());
    black_box(drop_in_place::<BTreeMap<K, V>> as *const ());
    black_box(drop::<IntoIter<K, V>> as *const ());
    black_box(drop::<BTreeMap<K, V>> as *const ());
}

#[inline(never)]
pub fn keep() {
    retain::<u64, Aligned<5>>();
    retain::<u64, Aligned<13>>();
    retain::<u64, Aligned<19>>();
    retain::<u64, Aligned<73>>();
    retain::<u64, Aligned<31>>();
    retain::<u64, Item<18>>();
    retain::<[u8; 20], Item<20>>();
    retain::<[u8; 20], Item<5>>();
    retain::<[u64; 8], Item<6>>();
    retain::<[u64; 4], Item<6>>();
    retain::<[u64; 2], Item<0>>();
    retain::<u64, Item<6>>();
    retain::<[u8; 20], Item<2>>();
    retain::<String, Aligned<13>>();

    retain::<[u64; 4], Pair<[u64; 2], Item<6>>>();
    retain::<[u8; 20], Pair<u64, Item<4>>>();
    retain::<[u8; 20], Item<8>>();
    retain::<[u64; 4], Item<8>>();
    retain::<[u64; 2], Vec<[u64; 5]>>();
    retain::<u64, Payload>();
    retain::<[u8; 20], Pair<[u64; 10], Pair<String, [u64; 3]>>>();
}

fn main(){ keep(); }
