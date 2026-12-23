//! Three `Vec::par_extend` instantiations of rayon 1.10.0, as #115 reaches them through
//! `FromParallelIterator for Vec<T>` (collect_extended: Vec::new() then par_extend).
//!
//! Element types are layout stand-ins read from #115: a 40-byte row with a BTreeMap at +0x10
//! (CollectResult drop 0x37bd940), a 112-byte, 16-aligned row (drop 0x37bd9c0) and a
//! 24-byte Vec of a second 112-byte row whose drop is out of line (drop 0x37bda40).
//! Each map closure captures what the #115 callers pass: three words, or one reference.
//! Built only; the comparison reads unlinked objects. MIT licence.
#![allow(dead_code)]
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct E40 { pub a: u64, pub b: u64, pub m: BTreeMap<u64, [u64; 3]> }
pub struct E112 { pub t: u128, pub s: String, pub w: [u64; 9] }
pub struct H112 { pub t: u128, pub s: String, pub v: Vec<String>, pub m: BTreeMap<u64, String>, pub w: [u64; 2] }
pub struct Inner { pub v: Vec<String>, pub m: BTreeMap<u64, String> }
pub struct E24 { pub a: u64, pub b: u64, pub c: Option<Box<Inner>> }

pub fn collect_a(xs: &[[u64; 11]], a: u64, b: u64, c: u64) -> Vec<E40> {
    xs.par_iter().map(|r| { let mut m = BTreeMap::new(); m.insert(r[0] ^ a, [b, c, r[1]]); E40 { a: r[2], b: r[3], m } }).collect()
}

pub fn collect_b(xs: &[[u64; 4]], k: &u8) -> Vec<E112> {
    xs.par_iter().map(|r| E112 { t: (r[0] as u128) << (*k as u32), s: String::from("x"), w: [r[1]; 9] }).collect()
}

pub fn collect_c(xs: &[[u64; 2]], k: &u8) -> Vec<Vec<H112>> {
    xs.par_iter().map(|r| (0..r[0]).map(|i| H112 { t: i as u128, s: String::new(), v: Vec::new(), m: BTreeMap::new(), w: [r[1] + *k as u64; 2] }).collect()).collect()
}

fn main() {
    let n = black_box(10usize);
    let xs: Vec<[u64; 11]> = (0..n).map(|i| [i as u64; 11]).collect();
    let v = collect_a(black_box(&xs), 1, 2, 3);
    let ys: Vec<[u64; 4]> = (0..n).map(|i| [i as u64; 4]).collect();
    let zs: Vec<[u64; 2]> = (0..n).map(|i| [i as u64; 2]).collect();
    let k = black_box(3u8);
    let w = collect_b(black_box(&ys), &k);
    let u = collect_c(black_box(&zs), &k);
    println!("{} {} {}", v.len(), w.len(), u.len());
}
