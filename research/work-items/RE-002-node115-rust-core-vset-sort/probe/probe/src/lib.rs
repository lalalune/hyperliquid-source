#![allow(dead_code)]
//! One stable sort whose comparator ranks members of a set of 20-byte addresses first, then a u64 descending,
//! then the address. The element and set types are stand-ins with the target layout (address at 0, u64 at 0x18).
use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::hint::black_box;
pub type Ad = [u8; 20];
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Vs { pub a: Ad, pub n: u64 }
#[no_mangle]
pub fn vs(v: &mut [Vs], s: &BTreeSet<Ad>) { v.sort_by_key(|&Vs { a, n }| (!s.contains(&a), Reverse(n), a)) }
#[inline(never)]
pub fn run_all() {
    black_box(vs as fn(&mut [Vs], &BTreeSet<Ad>));
}
