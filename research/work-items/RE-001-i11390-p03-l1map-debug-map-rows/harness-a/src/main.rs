#![allow(dead_code)]
mod l1_map;
use l1_map::L1Map;
use std::fmt::Debug;
#[derive(Debug)]
struct Key(u64);
#[derive(Debug)]
struct Signature { r: u64, s: u64 }
fn main() {
    std::hint::black_box(<L1Map<Key, Signature> as Debug>::fmt as *const ());
}
