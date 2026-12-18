// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
#![allow(dead_code)]
use serde::Serialize;
use std::hint::black_box;

pub mod l1map;
pub mod mtinfo;
#[inline(never)]
pub fn exercise_all(b: &[u8]) {
    mtinfo::exercise(b);
}
