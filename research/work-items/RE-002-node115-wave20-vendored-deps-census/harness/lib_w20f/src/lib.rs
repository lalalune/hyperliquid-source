#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Wave-20 vendored-deps harness F: tokio 1.53.1 `block_in_place` monomorphizations
//! (independently authored callers; the matched code is unmodified tokio source).

use core::hint::black_box;

#[inline(never)]
fn work_u64(x: u64) -> u64 {
    black_box(x.wrapping_mul(3))
}
#[inline(never)]
fn work_unit(x: u64) {
    black_box(x);
}
#[inline(never)]
fn work_string(x: u64) -> String {
    black_box(x).to_string()
}
#[inline(never)]
fn work_vec(x: u64) -> Vec<u64> {
    vec![black_box(x); 3]
}

#[inline(never)]
fn ex_block_in_place(x: u64) -> u64 {
    let a = tokio::task::block_in_place(|| work_u64(x));
    tokio::task::block_in_place(|| work_unit(x));
    let s = tokio::task::block_in_place(move || work_string(x));
    let v = tokio::task::block_in_place(move || work_vec(x));
    let b = tokio::task::block_in_place(|| work_u64(a ^ x));
    a + b + s.len() as u64 + v.len() as u64
}

pub fn run_all(buf: &[u8]) {
    let n = buf.len() as u64;
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).build().unwrap();
    let h = rt.spawn(async move { ex_block_in_place(n) });
    black_box(rt.block_on(h).ok());
}
