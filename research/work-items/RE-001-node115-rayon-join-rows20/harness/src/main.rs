//! Independent model of node #115 code: rayon collects of 20-byte rows; only the machine code is compared.
use rayon::prelude::*;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy)]
pub struct Row<const N: usize>([u8; N]);

#[inline(never)]
fn keep<const N: usize>(v: &[Row<N>]) -> Vec<Row<N>> {
    v.par_iter().filter_map(|x| if black_box(x.0[0]) != 0 { Some(*x) } else { None }).collect()
}
#[inline(never)]
fn flat<const N: usize>(v: &[Row<N>]) -> Vec<Row<N>> {
    v.par_iter().flat_map(|x| vec![*x]).collect()
}
#[inline(never)]
fn owned<const N: usize>(v: Vec<Row<N>>) -> Vec<Row<N>> {
    v.into_par_iter().filter_map(|x| if black_box(x.0[0]) != 0 { Some(x) } else { None }).collect()
}

fn main() {
    let v = black_box(vec![Row([1u8; 20]); 8]);
    black_box(keep(&v));
    black_box(flat(&v));
    black_box(owned(v));
}
