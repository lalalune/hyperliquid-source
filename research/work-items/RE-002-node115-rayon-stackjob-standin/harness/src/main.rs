//! Layout stand-in for a rayon StackJob drop in node 115 (MIT): align-8 Copy input, 20-byte output element.
use rayon::prelude::*;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Clone, Copy)]
#[repr(C)]
pub struct E20(pub [u32; 5]);
#[derive(Clone, Copy)]
pub struct P8(pub u64);
#[inline(never)]
pub fn c20(v: Vec<P8>) -> Vec<E20> {
    v.into_par_iter().map(|x| black_box(E20([x.0 as u32; 5]))).collect()
}
fn main() {
    let v = vec![P8(1); black_box(8)];
    println!("{}", c20(v).len());
}
