// SPDX-License-Identifier: MIT
//! Vec<&str>::from_iter(str::SplitN<&str>) as #115 0x3d715e0 builds it (next 0x3da8440 out of line, first
//! capacity 4). The separator is a stand-in. Built only; never run.
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
const SEP: &str = "::";
pub fn parts(s: &str, n: usize) -> Vec<&str> {
    s.splitn(n, SEP).collect()
}
fn main() {
    let s = black_box(String::from("a::b::c"));
    let v = parts(&s, black_box(3));
    black_box(v.len());
}
