#![allow(dead_code)]
#[path = "l1_map.rs"]
mod base;
use base::L1Map;
use std::fmt::Debug;
#[derive(Debug)]
struct Key([u64; 3]);
#[derive(Debug)]
struct Signature { r: [u64; 4], s: [u64; 4], v: u64 }
fn main() {
    std::hint::black_box(<&L1Map<Key, Signature> as Debug>::fmt as *const ());
}
