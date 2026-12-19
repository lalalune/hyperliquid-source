//! Vec<Elem> collected from rows.into_iter().map(..).chain(last) (node 115). The compared function is the
//! Chain::fold 0x2b7f3a0 that the TrustedLen collect drives (caller Vec::from_iter 0x2345e90).
//! Observed: rows are 32 bytes (u64, String), elements 40 bytes with the String last and a zero word at +8;
//! the last element is an Option<Elem> whose niche is the String capacity (0x8000000000000000 None,
//! 0x8000000000000001 spent half).
//! Stand-ins: the names, the meaning of the zero word, and build().
#![allow(dead_code)]
use std::hint::black_box;

/// repr(C) keeps the String last, as in the node (with repr(Rust) rustc puts it first).
#[repr(C)]
pub struct Elem { pub k: u64, pub z: u64, pub s: String }

#[inline(never)]
fn build(src: Vec<(u64, String)>, last: Option<Elem>) -> Vec<Elem> {
    src.into_iter().map(|(k, s)| Elem { k, z: 0, s }).chain(last).collect()
}

#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let v = build(black_box(Vec::new()), black_box(None));
    black_box(v);
}
