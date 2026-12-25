// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use serde::Deserialize;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let bytes = black_box(&[] as &[u8]);
    let _ = black_box(legs::read(bytes));
    let mut de = rmp_serde::Deserializer::from_read_ref(bytes).with_binary();
    let _ = black_box(legs::Legs::deserialize(&mut de));
    let _ = black_box(legs::read_reserve(bytes));
    let mut de = rmp_serde::Deserializer::from_read_ref(bytes).with_binary();
    let _ = black_box(legs::ReserveLegs::deserialize(&mut de));
}
