#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map as Map;
use std::{collections::btree_map::IntoIter, hint::black_box, ptr::drop_in_place};
type A = Map<[u8; 20], u16>;
type B = Map<u64, u64>;
#[repr(C)]
struct Pair(A, B, [u64; 11]);
type Extra = Option<Pair>;
#[inline(never)]
pub fn entry() {
    black_box(IntoIter::<[u8; 20], u16>::next as *const ());
    black_box(IntoIter::<u64, u64>::next as *const ());
    black_box(drop_in_place::<B> as *const ());
    black_box(drop_in_place::<Extra> as *const ());
}
