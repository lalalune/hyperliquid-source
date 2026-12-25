#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Harness for node #115 rayon 1.10.0 bridge helpers `0x29f8bc0` and `0x29fb660` (883 B each).
use indexmap::IndexMap;
use rayon::prelude::*;
use std::collections::{BTreeSet, LinkedList};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod rows;
use rows::*;
mod more;
#[cfg(any(w0, w1, w2, w3, w4, w5, w6, w7))]
mod weight;
#[cfg(any(f0, f1, f2, f3, f4, f5, f6, f7))]
mod fill;

macro_rules! rows_of { ($m:ident) => { $m!(User); $m!(Out80); } }

fn main() {
    let mut uv = black_box(Vec::new());
    u::push_addr(&mut uv, black_box([0u8; 20]));
    black_box(uv);
    let state = black_box(State::new());
    black_box(black_box(filter_rows_112 as fn(&[Row112]) -> Vec<User>)(&black_box(Vec::new())));
    black_box(black_box(filter_pairs_16 as fn(Vec<(&User, &Orders)>) -> BTreeSet<User>)(black_box(Vec::new())));
    black_box(black_box(map_filter_map_96 as fn(&State) -> Vec<Out80>)(&state));
    #[cfg(d0)] { macro_rules! m { ($t:ty) => { drop(black_box(LinkedList::<Vec<$t>>::new())); } } rows_of!(m); }
    #[cfg(d2)] { macro_rules! m { ($t:ty) => { let mut l = black_box(LinkedList::<Vec<$t>>::new()); black_box(l.pop_front()); black_box(l); } } rows_of!(m); }
    #[cfg(d3)] { macro_rules! m { ($t:ty) => { let mut l = black_box(LinkedList::<Vec<$t>>::new()); let mut k = black_box(LinkedList::<Vec<$t>>::new()); l.append(&mut k); black_box((l, k)); } } rows_of!(m); }
    #[cfg(d4)] { macro_rules! m { ($t:ty) => { black_box(std::ptr::drop_in_place::<Vec<$t>> as *const ()); } } rows_of!(m); }
    #[cfg(d5)] { macro_rules! m { ($t:ty) => { black_box(std::ptr::drop_in_place::<LinkedList<Vec<$t>>> as *const ()); } } rows_of!(m); }
    #[cfg(d9)] { black_box(more::due(&black_box(Vec::new()), &black_box(1))); }
    #[cfg(d10)] { black_box(more::pairs(&state)); }
    #[cfg(d11)] { black_box(more::refs(black_box(Vec::new()))); }
    #[cfg(d12)] { black_box(more::words(black_box(Vec::new()))); }
    #[cfg(d13)] { more::ll0(3); }
    #[cfg(d14)] { more::ll1(3); }
    #[cfg(d15)] { black_box(more::sums(&state)); }
    #[cfg(d16)] { black_box(rayon::join(|| black_box(1u32), || black_box(2u64))); }
    #[cfg(d17)] { black_box(more::each(&state)); }
    #[cfg(any(w0, w1, w2, w3, w4, w5, w6, w7))]
    weight::keep();
    #[cfg(any(f0, f1, f2, f3, f4, f5, f6, f7))]
    fill::run(black_box(3));
}
