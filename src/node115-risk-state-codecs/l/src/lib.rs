// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
#![allow(dead_code)]
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::hint::black_box;

pub mod margin;
pub mod oracle;
pub mod qty;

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
#[inline(never)]
pub fn exercise_all(b: &[u8]) {
    qty::exercise(b);
    margin::exercise(b);
    oracle::exercise(b);
}
