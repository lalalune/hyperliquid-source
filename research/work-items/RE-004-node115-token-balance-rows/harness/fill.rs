//! Other users of vectors, maps and sorting. No node code: they stand for the rest of a large crate and decide which
//! generic functions share a codegen unit with the collector. The same modules are `b1` to `b7` of the main program of
//! RE-015-i3921-functions-r4c-115.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

pub mod b1 {
    #[inline(never)]
    pub fn f(x: &[u64]) -> Vec<u64> { let mut v = x.to_vec(); v.sort(); v }
}
pub mod b2 {
    #[inline(never)]
    pub fn f(x: &[u64]) -> super::BTreeMap<u64, String> { x.iter().map(|a| (*a, format!("{a}"))).collect() }
}
pub mod b3 {
    #[inline(never)]
    pub fn f(x: &[u64]) -> Vec<(u64, String)> { x.iter().filter_map(|a| if *a > 3 { Some((*a, format!("{a}"))) } else { None }).collect() }
}
pub mod b4 {
    #[inline(never)]
    pub fn f(x: &[u64]) -> super::VecDeque<[u64; 5]> {
        let mut d = super::VecDeque::new();
        for a in x { d.push_back([*a; 5]); if a % 3 == 0 { d.pop_front(); } }
        d.make_contiguous().sort();
        d
    }
}
pub mod b5 {
    #[inline(never)]
    pub fn f(v: &mut Vec<u8>, w: &mut Vec<u32>, n: usize) { v.reserve(n); w.reserve(n); }
}
pub mod b6 {
    #[inline(never)]
    pub fn f(n: &[u32]) -> (Vec<u16>, Vec<String>, Vec<[u8; 20]>) {
        (n.iter().map(|x| *x as u16).collect(),
         n.iter().map(|x| { let mut s = String::with_capacity(4); s.push(*x as u8 as char); s }).collect(),
         n.iter().map(|x| [*x as u8; 20]).collect())
    }
}
pub mod b7 {
    #[inline(never)]
    pub fn f(x: &[u8]) -> Vec<[u8; 20]> { x.iter().filter(|a| **a > 3).map(|a| [*a; 20]).collect() }
    #[inline(never)]
    pub fn g(x: &super::BTreeMap<u32, u64>) -> Vec<u32> { x.iter().map(|a| *a.0).collect() }
}
pub fn keep() -> usize {
    black_box(b1::f as *const () as usize) + black_box(b2::f as *const () as usize) + black_box(b3::f as *const () as usize)
        + black_box(b4::f as *const () as usize) + black_box(b5::f as *const () as usize) + black_box(b6::f as *const () as usize)
        + black_box(b7::f as *const () as usize) + black_box(b7::g as *const () as usize)
}
