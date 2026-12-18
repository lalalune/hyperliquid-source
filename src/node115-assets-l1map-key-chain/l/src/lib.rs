// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
#![allow(dead_code)]
use serde::Serialize;
use std::hint::black_box;

pub mod l1map;
pub mod keys;
#[inline(never)]
pub fn exercise_all(b: &[u8]) {
    keys::exercise(b);
    keys::exercise3(b);
    company(b);
}

/// Build device: other users of the shared RawVec reserve helper, so the element
/// size stays a runtime argument as in the node.
#[inline(never)]
pub fn company(b: &[u8]) {
    let mut x: Vec<u8> = Vec::new();
    x.reserve(b.len());
    x.extend_from_slice(b);
    black_box(x);
    let mut y: Vec<u32> = Vec::new();
    y.reserve(b.len());
    black_box(y);
    let mut z: Vec<[u8; 3]> = Vec::new();
    z.reserve(b.len());
    black_box(z);
}
