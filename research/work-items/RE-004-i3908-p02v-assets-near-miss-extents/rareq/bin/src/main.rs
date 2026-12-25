#![forbid(unsafe_code)]

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use hl_i3908_p02x_l1::deploy::Action;
use std::hint::black_box;
#[inline(never)]
fn named(a: &Action) -> Vec<u8> { rmp_serde::to_vec_named(a).unwrap() }
#[inline(never)]
fn plain(a: &Action) -> Vec<u8> { rmp_serde::to_vec(a).unwrap() }
#[inline(never)]
fn compact(a: &Action) -> Vec<u8> { serde_json::to_vec(a).unwrap() }

fn main() {
    black_box(named as fn(&_) -> _);
    black_box(plain as fn(&_) -> _);
    black_box(compact as fn(&_) -> _);
    hl_i3908_p02x_l1::anchor_all();
}
