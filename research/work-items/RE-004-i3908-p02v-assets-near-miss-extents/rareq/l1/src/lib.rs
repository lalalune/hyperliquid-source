#![forbid(unsafe_code)]
#![allow(dead_code)]
pub mod deploy;

use std::hint::black_box;

#[inline(never)]
fn compact(a: &deploy::Action) -> Vec<u8> {
    serde_json::to_vec(a).unwrap()
}
#[inline(never)]
fn pretty(a: &deploy::Action) -> Vec<u8> {
    serde_json::to_vec_pretty(a).unwrap()
}
/// The MessagePack writers live in the binary crate, which instantiates the payload serializers
/// (as the node's driver crate does).
#[inline(never)]
pub fn anchor_all() {
    black_box(compact as fn(&_) -> _);
    black_box(pretty as fn(&_) -> _);
}
