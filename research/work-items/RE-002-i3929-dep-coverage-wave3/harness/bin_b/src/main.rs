#![forbid(unsafe_code)]
#![allow(dead_code, unused_variables)]
use core::hint::black_box;
use core::num::NonZeroU64;
use rayon::prelude::*;
use std::collections::{BTreeMap, LinkedList};

#[derive(Clone, Copy)]
#[repr(C)]
struct C<const N: usize>([u64; N]);

#[derive(Clone)]
struct D<const N: usize>([u64; N], Vec<u8>);

#[derive(Clone)]
struct S<const N: usize>([u64; N], String);

#[inline(never)]
fn call_niche<const FN: usize, R>(nz: NonZeroU64, pad: [u64; FN], mk: fn() -> R) -> R {
    black_box((nz, pad));
    if black_box(false) { panic!("p"); }
    mk()
}

#[inline(never)]
fn call_plain<const FN: usize, R>(pad: [u64; FN], mk: fn() -> R) -> R {
    black_box(pad);
    if black_box(false) { panic!("p"); }
    mk()
}

#[inline(never)]
fn j_sweep<const FN: usize, R: Send + 'static>(mk: fn() -> R) {
    let nz = NonZeroU64::new(1).unwrap();
    let pad = [0u64; FN];
    let _ = black_box(rayon_core::join(
        move || call_niche::<FN, R>(nz, pad, mk),
        move || call_niche::<FN, R>(nz, pad, mk),
    ));
    let _ = black_box(rayon_core::join(
        move || call_plain::<FN, R>(pad, mk),
        move || call_plain::<FN, R>(pad, mk),
    ));
    let _ = black_box(rayon_core::join_context(
        move |_| call_niche::<FN, R>(nz, pad, mk),
        move |_| call_niche::<FN, R>(nz, pad, mk),
    ));
    let _ = black_box(rayon_core::join_context(
        move |_| call_plain::<FN, R>(pad, mk),
        move |_| call_plain::<FN, R>(pad, mk),
    ));
}

fn mk_unit() {}
fn mk_u64() -> u64 { 0 }
fn mk_c2() -> C<2> { C([0; 2]) }
fn mk_c4() -> C<4> { C([0; 4]) }
fn mk_vec() -> Vec<u64> { Vec::new() }
fn mk_list() -> LinkedList<Vec<u64>> { LinkedList::new() }
fn mk_res() -> Result<(), String> { Ok(()) }
fn mk_btree() -> BTreeMap<u64, u64> { BTreeMap::new() }
fn mk_pair_vec() -> (Vec<u64>, Vec<u64>) { (Vec::new(), Vec::new()) }

#[inline(never)]
pub fn exercise_rayon_core() {
    for_j::<0>();
    for_j::<2>();
    for_j::<4>();
    for_j::<6>();
    for_j::<8>();
}

fn for_j<const FN: usize>() {
    j_sweep::<FN, ()>(mk_unit);
    j_sweep::<FN, u64>(mk_u64);
    j_sweep::<FN, C<2>>(mk_c2);
    j_sweep::<FN, C<4>>(mk_c4);
    j_sweep::<FN, Vec<u64>>(mk_vec);
    j_sweep::<FN, LinkedList<Vec<u64>>>(mk_list);
    j_sweep::<FN, Result<(), String>>(mk_res);
    j_sweep::<FN, BTreeMap<u64, u64>>(mk_btree);
    j_sweep::<FN, (Vec<u64>, Vec<u64>)>(mk_pair_vec);
}

#[inline(never)]
fn par_elem<T: Clone + Send + Sync + 'static>(mut v: Vec<T>) {
    let a: Vec<T> = v.par_iter().map(|x| black_box(x.clone())).collect();
    let b: Vec<T> = v.par_iter().filter_map(|x| if black_box(true) { Some(x.clone()) } else { None }).collect();
    let c: Vec<T> = v.par_iter().flat_map(|x| vec![x.clone()]).collect();
    v.par_iter().for_each(|x| { black_box(x); });
    let _ = black_box(v.par_iter().try_for_each(|x| -> Result<(), String> { black_box(x); Ok(()) }));
    let _ = black_box(v.par_iter().any(|x| black_box(core::mem::size_of_val(x) == 0)));
    let _ = black_box(v.par_iter().find_any(|x| black_box(core::mem::size_of_val(x) == 0)));
    v.par_iter_mut().for_each(|x| { black_box(x); });
    v.par_chunks(black_box(8)).for_each(|ch| { black_box(ch); });
    v.par_chunks_mut(black_box(8)).for_each(|ch| { black_box(ch); });
    let d: Vec<usize> = v.par_chunks(black_box(8)).map(|ch| ch.len()).collect();
    let e: Vec<T> = a.into_par_iter().map(|x| black_box(x)).collect();
    let f: Vec<T> = b.into_par_iter().filter_map(|x| if black_box(true) { Some(x) } else { None }).collect();
    c.into_par_iter().for_each(|x| { black_box(x); });
    let _ = black_box(e.into_par_iter().try_for_each(|x| -> Result<(), String> { black_box(x); Ok(()) }));
    let g: Vec<Vec<T>> = f.into_par_iter().fold(Vec::new, |mut acc, x| { acc.push(x); acc }).collect();
    let h: Vec<T> = v.par_iter().cloned().collect();
    let _ = black_box(h.into_par_iter().collect::<Vec<T>>());
    let bm: BTreeMap<usize, T> = v.par_iter().enumerate().map(|(i, x)| (i, x.clone())).collect();
    v.par_sort_unstable_by_key(|x| black_box(core::mem::size_of_val(x)));
    black_box((v, d, g, bm));
}

#[inline(never)]
pub fn exercise_rayon() {
    par_elem::<u8>(vec![0u8]);
    par_elem::<u32>(vec![0u32]);
    par_elem::<C<1>>(vec![C([0u64; 1])]);
    par_elem::<C<2>>(vec![C([0u64; 2])]);
    par_elem::<C<3>>(vec![C([0u64; 3])]);
    par_elem::<C<4>>(vec![C([0u64; 4])]);
    par_elem::<C<6>>(vec![C([0u64; 6])]);
    par_elem::<C<8>>(vec![C([0u64; 8])]);
    par_elem::<D<1>>(vec![D([0u64; 1], Vec::new())]);
    par_elem::<D<2>>(vec![D([0u64; 2], Vec::new())]);
    par_elem::<S<1>>(vec![S([0u64; 1], String::new())]);
    par_elem::<S<2>>(vec![S([0u64; 2], String::new())]);
    par_elem::<S<3>>(vec![S([0u64; 3], String::new())]);
}

pub fn run_all() {
    exercise_rayon_core();
    exercise_rayon();
}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { if core::hint::black_box(false) { run_all(); } }
