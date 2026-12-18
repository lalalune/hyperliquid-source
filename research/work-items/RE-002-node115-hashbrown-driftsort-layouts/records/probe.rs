#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};

#[repr(C,align(16))]
struct Record<T, const P: usize, const Q: usize>([u64; P], T, AtomicU64, [u64; Q]);

fn by_key<T, const P: usize, const Q: usize>(v: &mut [Record<T,P,Q>]) {
    v.sort_by_key(|a| a.2.load(Ordering::Relaxed));
}

fn by_cmp<T, const P: usize, const Q: usize>(v: &mut [Record<T,P,Q>]) {
    v.sort_by(|a,b| a.3[0].cmp(&b.3[0]));
}

fn stable<T, const P: usize, const Q: usize>() {
    black_box(by_cmp::<T, P, Q> as fn(_));
    #[cfg(extra)]
    black_box(by_key::<T, P, Q> as fn(_));
    #[cfg(arg)]
    black_box(std::ptr::drop_in_place::<Vec<Record<T,P,Q>>> as unsafe fn(_));
}

fn pair<T>() {
    stable::<T, 2, 38>();
    stable::<T, 0, 44>();
    #[cfg(extra)]
    stable::<T, 0, 38>();
}

fn main() {
    pair::<std::collections::BTreeMap<String, String>>();
    pair::<Vec<bytes::Bytes>>();
    pair::<Vec<Vec<String>>>();
    pair::<Vec<std::sync::Arc<String>>>();
    pair::<String>();
}
