// SPDX-License-Identifier: MIT
//! Node #115. Compile only. Keep the map drops and actual iterator definitions
//! together, using the ten layouts of RE-002-node115-l1map-drop-layouts.
#![allow(dead_code)]
include!("row.rs");
mod l1_map;
use l1_map::L1Map;
use std::{collections::btree_map::IntoIter, hint::black_box, ptr::drop_in_place};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[forbid(unsafe_code)]
fn keep<K, V>() {
    black_box(drop_in_place::<L1Map<K, V>> as *const ());
    black_box(drop_in_place::<([u8; 20], L1Map<K, V>)> as *const ());
    black_box(<IntoIter<K, V> as Iterator>::next as *const ());
}

#[forbid(unsafe_code)]
fn main() {
    keep::<u64, [u64; 3]>();
    keep::<[u64; 2], [u64; 2]>();
    keep::<[u8; 20], [u64; 9]>();
    keep::<u64, [u64; 5]>();
    keep::<[u64; 2], [u64; 4]>();
    keep::<[u32; 3], [u64; 4]>();
    keep::<u64, [u8; 21]>();
    keep::<u64, u32>();
    keep::<u64, u8>();
    keep::<u64, u64>();
    black_box(a::consume as *const ());
    black_box(b::consume as *const ());
    black_box(c::consume as *const ());
}
