#![forbid(unsafe_code)]
#![allow(dead_code)]
mod deploy;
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
