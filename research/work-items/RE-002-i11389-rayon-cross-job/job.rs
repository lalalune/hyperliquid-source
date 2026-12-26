// SPDX-License-Identifier: MIT
// Shape-only parallel collection. The probe is compiled, never invoked.
use rayon::prelude::*;
use rayon::ThreadPool;
use std::hint::black_box;
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
pub enum Item {
    Done(u128, String, [u64; 8]),
    Text(String),
    Pair(String, String),
    Code(u64),
}
#[inline(never)]
pub fn row(a: &u64, b: u8) -> Vec<Item> {
    black_box((a, b));
    Vec::new()
}
#[no_mangle]
pub fn map<'a>(pool: &ThreadPool, data: &'a Vec<u64>, mode: &u8) -> (Vec<Vec<Item>>, &'a Vec<u64>) {
    pool.install(move || {
        let src = data;
        let local = *mode;
        let result = src.par_iter().map(|a| row(a, local)).collect();
        (result, src)
    })
}
