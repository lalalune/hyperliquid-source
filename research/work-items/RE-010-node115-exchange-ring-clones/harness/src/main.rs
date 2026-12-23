//! Clone of the exchange state, with fillers that move the borders of the codegen units.
#![allow(dead_code, unused_imports)]
use std::collections::VecDeque;
use std::hint::black_box;
#[path = "../../../RE-010-node115-exchange-state-clones/harness/src/main.rs"]
mod state;
use state::{exchange::Exchange, votes};

#[inline(never)]
fn snapshot(e: &Exchange) -> Box<Exchange> { Box::new(e.clone()) }

/// Instances of library functions for rows of plain bytes. Each kind adds weight to one library module.
mod fill {
    use super::*;
    macro_rules! each { ($f:ident; $($t:literal)*) => { $( each!(@ $f $t; 0 1 2 3 4 5 6 7 8 9); )* }; (@ $f:ident $t:literal; $($u:literal)*) => { $( black_box($f::<{ $t * 10 + $u + 1 }> as fn()); )* }; }
    fn vector<const K: usize>() { let mut v: Vec<[u8; K]> = Vec::new(); v.push(black_box([1; K])); black_box(v); }
    fn boxed<const K: usize>() { black_box(Box::<[u8; K]>::new_uninit()); }
    fn ring<const K: usize>() { let mut v: VecDeque<[u8; K]> = VecDeque::new(); black_box(&mut v).make_contiguous(); black_box(v); }
    fn ring_walk<const K: usize>() { let v: VecDeque<[u8; K]> = VecDeque::new(); black_box(&v).iter().for_each(|x| { black_box(x); }); }
    fn slice_walk<const K: usize>() { let v: &[[u8; K]] = &[]; black_box(black_box(v).iter().try_fold(0usize, |a, x| a.checked_add(black_box(x)[0] as usize))); }
    fn cloned_walk<const K: usize>() { let v: VecDeque<[u8; K]> = VecDeque::new(); black_box(black_box(&v).iter().cloned().try_fold(0usize, |a, x| a.checked_add(black_box(x)[0] as usize))); }
    pub fn run() {
        #[cfg(v1)] { each!(vector; 0 1 2 3 4 5 6 7 8 9); }
        #[cfg(v2)] { each!(vector; 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29); }
        #[cfg(b1)] { each!(boxed; 0 1 2 3 4 5 6 7 8 9); }
        #[cfg(b2)] { each!(boxed; 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29); }
        #[cfg(q1)] { each!(ring; 0 1 2 3 4 5 6 7 8 9); }
        #[cfg(q2)] { each!(ring; 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29); }
        #[cfg(w1)] { each!(ring_walk; 0 1 2 3 4 5 6 7 8 9); }
        #[cfg(s1)] { each!(slice_walk; 0 1 2 3 4 5 6 7 8 9); }
        #[cfg(c1)] { each!(cloned_walk; 0 1 2 3 4 5 6 7 8 9); }
    }
}
/// Fillers without any library code.
macro_rules! plain { ($($m:ident $n:tt)*) => { $( mod $m { #[inline(never)] pub fn run(x: u64) -> u64 { let mut y = x; steps!(y $n); y } } )* }; }
macro_rules! steps { ($y:ident 1) => { t10!($y); }; ($y:ident 2) => { t10!($y); t10!($y); t10!($y); }; ($y:ident 3) => { t10!($y); t10!($y); t10!($y); t10!($y); t10!($y); t10!($y); t10!($y); t10!($y); t10!($y); }; }
macro_rules! t1 { ($y:ident) => { $y = std::hint::black_box($y ^ 3).wrapping_mul(5); $y = std::hint::black_box($y ^ 7).wrapping_mul(9); $y = std::hint::black_box($y ^ 11).wrapping_mul(13); $y = std::hint::black_box($y ^ 1).wrapping_mul(17); } }
macro_rules! t10 { ($y:ident) => { t2!($y); t2!($y); t2!($y); t2!($y); t2!($y); t2!($y); t2!($y); t2!($y); t2!($y); t2!($y); } }
macro_rules! t2 { ($y:ident) => { t1!($y); t1!($y); t1!($y); t1!($y); t1!($y); t1!($y); t1!($y); t1!($y); t1!($y); t1!($y); } }
#[cfg(f0)] plain! { f0 1 }
#[cfg(f1)] plain! { f1 2 }
#[cfg(f2)] plain! { f2 3 }
#[cfg(f3)] plain! { f3 3 }

fn main() {
    black_box(snapshot as fn(&Exchange) -> Box<Exchange>);
    black_box(fill::run as fn());
    #[cfg(f0)] { black_box(f0::run(black_box(1))); }
    #[cfg(f1)] { black_box(f1::run(black_box(1))); }
    #[cfg(f2)] { black_box(f2::run(black_box(1))); }
    #[cfg(f3)] { black_box(f3::run(black_box(1))); }
}
