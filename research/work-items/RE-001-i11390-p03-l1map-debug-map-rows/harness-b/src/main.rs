#![allow(dead_code)]
mod l1_map;
use l1_map::L1Map;
use std::fmt::Debug;
#[derive(Debug)]
struct Key([u64; 3]);
#[derive(Debug)]
struct Signature { r: [u64; 4], s: [u64; 4], v: [u64; 2] }
fn main() {
    std::hint::black_box(<L1Map<Key, Signature> as Debug>::fmt as *const ());
}
