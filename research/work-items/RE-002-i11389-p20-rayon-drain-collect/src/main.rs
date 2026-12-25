use rayon::prelude::*;
use std::hint::black_box;
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
#[repr(C)]
pub struct B { pub w: [u64; 4], pub s: String, pub t: [u64; 11] }
#[repr(C)]
pub struct A { pub w: [u64; 3], pub v: Vec<B>, pub t: [u64; 11] }
#[inline(never)]
pub fn mk(x: &[u64; 2]) -> A { A { w: [x[0]; 3], v: vec![B { w: [x[1]; 4], s: String::from("a"), t: [0; 11] }], t: [x[0]; 11] } }
#[inline(never)]
pub fn run(xs: Vec<[u64; 2]>) -> Vec<A> { xs.into_par_iter().map(|x| mk(&x)).collect() }
fn main() { let v: Vec<[u64;2]> = black_box(vec![[1,2];9]); black_box(run(v)); }
