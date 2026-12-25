#![allow(dead_code)]
// Layout-equivalent stand-in for an unidentified first-party recursive node type of hl-node 115 (see README).
use std::hint::black_box;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod tnl {
#[derive(Clone)]
pub struct N { pub a: String, b: bool, c: (u64, u64, u64, u64), d: String, f: bool, g: f64, e: Vec<N>, h: bool, i: bool, j: String, k: f64, n: u8, l: Option<[u8; 16]> }
}
pub mod ob {
use super::tnl::N;
pub struct Ev { pub x: u64, pub n: N, pub s: String }
#[inline(never)] pub fn r(v: &mut Vec<Ev>, out: &mut Vec<N>, lim: u64) { v.retain(|e| { if e.x > lim { out.push(e.n.clone()); out.push(e.n.clone()); false } else { true } }) }
}
pub mod user {
use super::tnl::N;
#[inline(never)] pub fn v1(x: &Vec<N>) -> Vec<N> { x.clone() }
}
use tnl::N;
fn main() {
    black_box(user::v1 as fn(&Vec<N>) -> Vec<N>);
    black_box(ob::r as fn(&mut Vec<ob::Ev>, &mut Vec<N>, u64));
}
