#![forbid(unsafe_code)]
//! Harness for node #115 rayon-core 1.12.1 + crossbeam-deque 0.8.5 `join_context` closures
//! `0x35c8800` (1,242 B) and `0x35c8ce0` (1,228 B).
use rayon::prelude::*;
use std::collections::LinkedList;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub trait Weight { fn weigh(&self, x: u64) -> u64; }
macro_rules! some { ($x:ident $($n:literal)*) => { $( $x = black_box($x.wrapping_add($n)); )* } }
macro_rules! many { ($x:ident) => { some!($x 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50); } }
macro_rules! ten { ($x:ident) => { many!($x); many!($x); many!($x); many!($x); many!($x); many!($x); many!($x); many!($x); many!($x); many!($x); } }
macro_rules! weight { ($t:ty) => { impl Weight for $t { fn weigh(&self, mut x: u64) -> u64 { ten!(x); ten!(x); ten!(x); x } } } }

#[cfg(w0)] weight!(crossbeam_deque::Worker<u8>);
#[cfg(w1)] weight!(LinkedList<u8>);

/// 24-byte drop-bearing field placed at +0x10 inside `Drop40` (target #115 `0x35c8ce0`, 1,228 B).
pub struct DropInner(pub [u64; 3]);
impl Drop for DropInner {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) { panic!(); }
        black_box(self);
    }
}
#[repr(C)]
pub struct Drop40(pub [u64; 2], pub DropInner);

/// Vector of optional 112-byte drop-bearing rows (target #115 `0x35c8800`, 1,242 B).
pub struct DropB(pub Vec<Option<DropErr>>);
pub struct DropErr(pub [u64; 14]);
impl Drop for DropErr {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) { panic!(); }
        black_box(self);
    }
}

const _: () = assert!(std::mem::size_of::<Drop40>() == 0x28);
const _: () = assert!(std::mem::offset_of!(Drop40, 1) == 0x10);
const _: () = assert!(std::mem::size_of::<DropErr>() == 0x70);

pub struct Env(pub [u64; 4]);
impl Env {
    #[inline(never)]
    fn make_a(&self, x: &u64) -> Drop40 { black_box((self, x)); Drop40([1, 2], DropInner([3, 4, 5])) }
    #[inline(never)]
    fn make_b(&self, x: &u64) -> DropB { black_box((self, x)); DropB(Vec::new()) }
    #[inline(never)]
    fn make_u(&self, x: &u64) -> String { black_box((self, x)); String::new() }
}

#[inline(never)] fn par_map_1(s: &[u64], e: &Env) -> Vec<Drop40> { s.par_iter().map(|x| e.make_a(x)).collect() }
#[inline(never)] fn par_map_2(s: &[u64], e: &Env) -> Vec<DropB> { s.par_iter().map(|x| e.make_b(x)).collect() }
#[inline(never)] fn par_map_enum(s: &[u64], e: &Env) -> Vec<DropB> { s.par_iter().enumerate().map(|(_, x)| e.make_b(x)).collect() }
#[inline(never)] fn par_map_zip(s: &[u64], t: &[u64], e: &Env) -> Vec<DropB> { s.par_iter().zip(t.par_iter()).map(|(x, _)| e.make_b(x)).collect() }
#[inline(never)] fn par_map_str(s: &[u64], e: &Env) -> Vec<String> { s.par_iter().map(|x| e.make_u(x)).collect() }
#[inline(never)] fn par_map_map(s: &[u64], e: &Env) -> Vec<Drop40> { s.par_iter().map(|x| *x + 1).map(|x| e.make_a(&x)).collect() }
#[inline(never)] fn par_map_chunk(s: &[u64], e: &Env) -> Vec<Drop40> { s.par_chunks(4).map(|c| e.make_a(&c[0])).collect() }
#[inline(never)] fn par_into_map(s: Vec<u64>, e: &Env) -> Vec<Drop40> { s.into_par_iter().map(|x| e.make_a(&x)).collect() }
#[inline(never)] fn par_into_map_b(s: Vec<u64>, e: &Env) -> Vec<DropB> { s.into_par_iter().map(|x| e.make_b(&x)).collect() }
#[inline(never)] fn par_into_map_enum(s: Vec<u64>, e: &Env) -> Vec<DropB> { s.into_par_iter().enumerate().map(|(_, x)| e.make_b(&x)).collect() }

fn main() {
    let e = black_box(Env([1; 4]));
    let s = black_box(vec![1u64; 8]);
    let t = black_box(vec![2u64; 8]);
    black_box(par_map_1(&s, &e));
    black_box(par_map_2(&s, &e));
    black_box(par_map_enum(&s, &e));
    black_box(par_map_zip(&s, &t, &e));
    black_box(par_map_str(&s, &e));
    black_box(par_map_map(&s, &e));
    black_box(par_map_chunk(&s, &e));
    black_box(par_into_map(black_box(Vec::new()), &e));
    black_box(par_into_map_b(black_box(Vec::new()), &e));
    black_box(par_into_map_enum(black_box(Vec::new()), &e));
    #[cfg(w0)] black_box(<crossbeam_deque::Worker<u8> as Weight>::weigh as *const ());
    #[cfg(w1)] black_box(<LinkedList<u8> as Weight>::weigh as *const ());
}
