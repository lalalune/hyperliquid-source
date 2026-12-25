#![allow(dead_code)]
//! Keeps every probe function alive (issue 3920, MIT).
use std::hint::black_box;
fn main() {
    black_box(l1::total_a1 as fn(_, u64) -> u64);
    black_box(l1::total_a2 as fn(_, u64) -> u64);
    black_box(l1::total_b1 as fn(_, u64) -> u64);
    black_box(l1::total_b2 as fn(_, u64) -> u64);
    black_box(l1::total_c as fn(_, u64) -> u64);
    black_box(l1::first_two_a as fn(_) -> _);
    black_box(l1::first_two_b as fn(_) -> _);
    black_box(l1::first_two_c as fn(_) -> _);
}
