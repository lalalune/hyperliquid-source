#![forbid(unsafe_code)]
#![allow(dead_code)]
mod deploy;
#[path = "../RE-004-i3908-p02c-content-serializers/harness/l1/src/unvalidated.rs"]
mod unvalidated;

use std::hint::black_box;

#[inline(never)]
fn compact(a: &deploy::Action) -> Vec<u8> {
    serde_json::to_vec(a).unwrap()
}
#[inline(never)]
fn pretty(a: &deploy::Action) -> Vec<u8> {
    serde_json::to_vec_pretty(a).unwrap()
}
#[inline(never)]
fn named(a: &deploy::Action) -> Vec<u8> {
    rmp_serde::to_vec_named(a).unwrap()
}
#[inline(never)]
fn plain(a: &deploy::Action) -> Vec<u8> {
    rmp_serde::to_vec(a).unwrap()
}

#[inline(never)]
pub fn anchor_all() {
    black_box(compact as fn(&_) -> _);
    black_box(pretty as fn(&_) -> _);
    black_box(named as fn(&_) -> _);
    black_box(plain as fn(&_) -> _);
}

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    hl_i3908_p02c_l1::anchor_all();
    anchor_all();
}
