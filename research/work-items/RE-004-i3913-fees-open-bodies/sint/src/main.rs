//! Roots that make rustc emit `rmp::encode::write_sint` for the writer behind `rmp_serde::to_vec`. The program is not run.
#![forbid(unsafe_code)]
use serde::Serialize;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Serialize)]
pub struct Row {
    a: i64,
    b: u64,
    c: Option<i64>,
    d: String,
    e: Vec<i64>,
    f: f64,
    g: (u32, i32, u16, i16, u8, i8),
}
#[inline(never)]
pub fn compact(row: &Row) -> Vec<u8> {
    rmp_serde::to_vec(row).unwrap()
}
#[inline(never)]
pub fn named(row: &Row) -> Vec<u8> {
    rmp_serde::to_vec_named(row).unwrap()
}
#[inline(never)]
pub fn one(x: &i64) -> Vec<u8> {
    rmp_serde::to_vec(x).unwrap()
}
fn main() {
    black_box((compact as fn(&_) -> _, named as fn(&_) -> _, one as fn(&_) -> _));
}
