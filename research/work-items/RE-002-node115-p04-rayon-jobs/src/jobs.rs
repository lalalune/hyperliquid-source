//! Independent rayon workloads whose job layouts follow the argument and result sizes seen in node 115.
//! The element types are stand-ins: a match fixes size, alignment and drop shape, not the node type.
use rayon::prelude::*;
use std::hint::black_box as bb;

/// 144-byte element with a String at offset 0x20.
#[repr(C)]
#[derive(Default)]
pub struct Y144 { pub a: [u64; 4], pub s: String, pub b: [u64; 11] }
/// 136-byte element with a Vec<Y144> at offset 0x18.
#[repr(C)]
#[derive(Default)]
pub struct X136 { pub a: [u64; 3], pub v: Vec<Y144>, pub b: [u64; 11] }

#[inline(never)]
pub fn x136(s: &[[u64; 4]], k: &u64) -> Vec<X136> {
    s.par_iter().map(|x| X136 { a: [bb(x[0]) ^ *k; 3], v: (0..bb(x[1]) as usize).map(|_| Y144::default()).collect(), b: [0; 11] }).collect()
}


pub fn mkx(a: u64, n: u64) -> X136 { X136 { a: [a; 3], v: (0..bb(n) as usize).map(|_| Y144::default()).collect(), b: [0; 11] } }
#[inline(never)]
pub fn x136r(n: usize, k: &u64) -> Vec<X136> { (0..n).into_par_iter().map(|i| mkx(i as u64 ^ *k, 2)).collect() }
#[inline(never)]
pub fn x136d(s: Vec<[u64; 4]>, k: &u64) -> Vec<X136> { s.into_par_iter().map(|x| mkx(x[0] ^ *k, x[1])).collect() }
#[inline(never)]
pub fn x136u(s: &[u32], k: &u64, j: &u32) -> Vec<X136> { s.par_iter().map(|x| mkx(*x as u64 ^ *k, *j as u64)).collect() }
#[inline(never)]
pub fn x136s(s: &[String], k: &u64) -> Vec<X136> { s.par_iter().map(|x| mkx(x.len() as u64 ^ *k, 1)).collect() }
#[inline(never)]
pub fn x136ru(n: u32, k: &u64) -> Vec<X136> { (0..n).into_par_iter().map(|i| mkx(i as u64 ^ *k, 2)).collect() }

#[inline(never)]
pub fn fms(s: &[[u64; 6]], k: &u64) -> Vec<[u32; 5]> { s.par_iter().filter_map(|x| if bb(x[0]) > *k { Some([x[1] as u32; 5]) } else { None }).collect() }
#[inline(never)]
pub fn fmd(s: Vec<[u64; 6]>, k: &u64) -> Vec<[u32; 5]> { s.into_par_iter().filter_map(|x| if bb(x[0]) > *k { Some([x[1] as u32; 5]) } else { None }).collect() }
#[inline(never)]
pub fn fmr(n: usize, k: &u64) -> Vec<[u32; 5]> { (0..n).into_par_iter().filter_map(|x| if bb(x as u64) > *k { Some([x as u32; 5]) } else { None }).collect() }
#[inline(never)]
pub fn fmd2(s: Vec<[u64; 2]>, k: &u64) -> Vec<[u32; 5]> { s.into_par_iter().filter_map(|x| if bb(x[0]) > *k { Some([x[1] as u32; 5]) } else { None }).collect() }
#[inline(never)]
pub fn fmds(s: Vec<String>, k: &u64) -> Vec<[u32; 5]> { s.into_par_iter().filter_map(|x| if bb(x.len() as u64) > *k { Some([x.len() as u32; 5]) } else { None }).collect() }

pub fn run(n: usize) {
    if n > 3 { bb(fms(&vec![[1; 6]; n], &bb(1))); bb(fmd(vec![[1; 6]; n], &bb(1))); bb(fmr(n, &bb(1))); bb(fmd2(vec![[1; 2]; n], &bb(1))); bb(fmds(vec![String::new(); n], &bb(1))); }
    if n > 2 { bb(x136r(n, &bb(1))); bb(x136d(vec![[1; 4]; n], &bb(1))); bb(x136u(&vec![1; n], &bb(1), &bb(2))); bb(x136s(&vec![String::new(); n], &bb(1))); bb(x136ru(n as u32, &bb(1))); }
    if n > 1 { bb(x136(&vec![[1; 4]; n], &bb(1))); }
}
