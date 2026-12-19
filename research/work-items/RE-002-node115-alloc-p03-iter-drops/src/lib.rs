//! Element layouts read from node 115 `vec::IntoIter` drop code. The types are layout stand-ins.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box;

/// Declaration order is memory order.
#[repr(C)]
pub struct Pair<A, B>(A, B);

/// A record whose destructor is too large to inline and can unwind (RE-002-node115-alloc-p03-drop-layouts).
#[repr(C)]
pub struct Large<const WORDS: usize>(String, Vec<[u64; 4]>, Option<Box<dyn Fn()>>, Option<Vec<[u64; 6]>>, Vec<String>,
    Option<Vec<String>>, Vec<[u64; 2]>, Option<Box<dyn Fn()>>, [u64; WORDS]);
const _: () = assert!(std::mem::size_of::<Large<17>>() == 0x138);

pub mod call {
    use super::*;
    pub fn value_drop<T>(value: T) { drop(value) }
    pub fn rows_drop<T>(rows: std::vec::IntoIter<T>) { drop(rows) }
}

pub fn keep() {
    black_box(call::value_drop::<Large<17>> as *const ());
    black_box(call::value_drop::<Option<Large<17>>> as *const ());
    black_box(call::value_drop::<Vec<Large<17>>> as *const ());
    black_box(call::value_drop::<Pair<Large<17>, String>> as *const ());
    black_box(call::rows_drop::<Pair<[u64; 2], Vec<Pair<[u64; 2], Large<17>>>>> as *const ());
}
