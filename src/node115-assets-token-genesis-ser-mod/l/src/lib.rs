// SPDX-License-Identifier: MIT
//! Clean-room TokenGenesis rmp serializer for node 115 (assets; see research/work-items/RE-004-i3916-assets-token-genesis-ser-mod).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::hint::black_box;


pub fn de<T: DeserializeOwned>(b: &[u8]) {
    let _ = black_box(rmp_serde::from_slice::<T>(b));
    let _ = black_box(serde_json::from_slice::<T>(b));
}
pub fn ser<T: Serialize>(v: &T) {
    let _ = black_box(rmp_serde::to_vec(v));
    let _ = black_box(rmp_serde::to_vec_named(v));
    let _ = black_box(serde_json::to_vec(v));
    let _ = black_box(serde_json::to_vec_pretty(v));
}
pub mod tokgen;
#[inline(never)]
pub fn exercise_all(b: &[u8]) {
    tokgen::exercise(b);
}
