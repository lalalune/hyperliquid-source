//! Row collectors of exchange modules: `Vec::from_iter` over mapped, filtered and fallible `vec::IntoIter` chains.
//! Row sizes, alignments and capture counts are those of the node; the row contents are stand-ins.
//! The cfg names choose weights and users that steer the codegen units (see cases.json).
#![allow(dead_code)]
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
/// Input row of the bids, 24 bytes.
#[derive(Clone, Copy)]
pub struct Bid(pub u64, pub u64, pub f64);
/// Part whose drop can unwind.
pub struct Part(pub u64);
impl Drop for Part {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self.0) == 7 {
            panic!("part");
        }
    }
}
/// Row of 648 bytes with owned parts; its first word is a two-valued tag.
pub struct Both { pub head: Option<[u64; 5]>, pub names: [Option<Vec<[u8; 32]>>; 4], pub rest: [u64; 63] }
/// Input row of the in-place collector: the same size, with a drop that can unwind.
pub struct Leg { pub names: [Option<Vec<[u8; 32]>>; 4], pub name: String, pub part: Part, pub rest: [u64; 65] }

macro_rules! weigh {
    ($x:ident: $($n:literal)*) => { $( $x = black_box($x.wrapping_mul($n)); )* };
}
macro_rules! filler {
    ($x:ident) => {
        weigh!($x: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
        weigh!($x: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
        weigh!($x: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
        weigh!($x: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
    };
}
pub struct Mark;
/// A method belongs to the unit of its self type's module: this one weighs on `alloc::vec::into_iter`.
pub trait Weight { fn weigh(x: u64) -> u64; }
impl Weight for std::vec::IntoIter<Mark> {
    #[inline(never)]
    fn weigh(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x }
}

impl Weight for std::iter::Map<Mark, Mark> {
    #[inline(never)]
    fn weigh(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x }
}
impl Weight for std::iter::FilterMap<Mark, Mark> {
    #[inline(never)]
    fn weigh(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x }
}
pub mod bids {
    use super::*;
    #[inline(never)]
    pub fn weight(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x }
    fn row(x: u64, scale: f64) -> Both { Both { head: if x & 2 == 0 { None } else { Some([x; 5]) }, names: [None, None, None, None], rest: [scale.to_bits() ^ x; 63] } }
    /// The closure bodies are stand-ins: long enough to stay calls.
    #[inline(never)]
    pub fn first(v: Vec<Bid>, scale: &f64, sum: &mut u64, seen: &mut Vec<u64>) -> Vec<Both> {
        v.into_iter().filter_map(|Bid(a, b, c)| {
            let mut x = a ^ b; filler!(x); *sum += x; seen.push(x);
            if x & 4 == 0 { return None; }
            Some(row(x, *scale * c))
        }).collect()
    }
    #[inline(never)]
    pub fn second(v: Vec<Bid>, scale: &f64, sum: &mut u64, seen: &mut Vec<u64>) -> Vec<Both> {
        v.into_iter().filter_map(|Bid(a, b, c)| {
            let mut x = a ^ b; filler!(x); *sum += x + 1; seen.push(x);
            if x & 8 == 0 { return None; }
            Some(row(x, *scale * c))
        }).collect()
    }
}
pub mod route {
    use super::*;
    #[inline(never)]
    pub fn weight(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x }
    #[inline(never)]
    pub fn check(row: Leg, scale: &f64, left: Option<&mut [u64; 2]>) -> Result<Both, String> {
        if black_box(row.rest[3]) == 5 { return Err(String::from("code")); }
        if let Some(left) = left { left[0] += scale.to_bits() ^ row.rest[4]; }
        Ok(Both { head: None, names: [None, None, None, None], rest: [row.rest[7]; 63] })
    }
    #[inline(never)]
    pub fn first(v: Vec<Leg>, scale: &f64, mut left: Option<&mut [u64; 2]>) -> Result<Vec<Both>, String> { v.into_iter().map(move |r| check(r, scale, left.as_deref_mut())).collect() }
    #[inline(never)]
    pub fn second(v: Vec<Leg>, scale: &f64, mut left: Option<&mut [u64; 2]>) -> Result<Vec<Both>, String> { v.into_iter().map(move |mut r| { r.rest[9] += 1; check(r, scale, left.as_deref_mut()) }).collect() }
}
/// Other users of the drop glue and of the vector of slices.
pub mod users {
    use super::*;
    #[inline(never)]
    pub fn drop_rows(v: Vec<Leg>) { black_box(1u8); drop(v) }
    #[inline(never)]
    pub fn cut_rows(v: &mut Vec<Leg>, n: usize) { black_box(2u8); v.truncate(n) }
    #[inline(never)]
    pub fn drop_iter(v: std::vec::IntoIter<Leg>) { black_box(3u8); drop(v) }
    #[inline(never)]
    pub fn walk_rows(v: Vec<Leg>) -> u64 { black_box(5u8); let mut s = 0; for r in v { s ^= r.rest[1]; } s }
}
/// More folds over owned rows: weight on the unit of `vec::IntoIter`.
pub mod extra {
    #[inline(never)]
    pub fn fold<T: Copy + std::ops::BitXor<Output = T> + Default>(v: Vec<T>) -> T { v.into_iter().fold(T::default(), |a, b| a ^ b) }
}
fn main() {
    let n = black_box(1u64);
    let (scale, mut sum, mut left) = (black_box(1.5f64), black_box(2u64), black_box([1u64; 2]));
    let mut seen: Vec<u64> = black_box(Vec::new());
    #[cfg(bids)] { black_box(bids::first(black_box(Vec::new()), &scale, &mut sum, &mut seen)); black_box(bids::second(black_box(Vec::new()), &scale, &mut sum, &mut seen)); }
    #[cfg(route)] { black_box(route::first(black_box(Vec::new()), &scale, Some(&mut left))).ok(); black_box(route::second(black_box(Vec::new()), &scale, Some(&mut left))).ok(); }
    #[cfg(droprows)] users::drop_rows(black_box(Vec::new()));
    #[cfg(cutrows)] users::cut_rows(&mut black_box(Vec::new()), n as usize);
    #[cfg(dropiter)] users::drop_iter(black_box(Vec::new()).into_iter());
    #[cfg(walkrows)] black_box(users::walk_rows(black_box(Vec::new())));
    #[cfg(wbids)] black_box(bids::weight(n));
    #[cfg(wroute)] black_box(route::weight(n));
    #[cfg(winto)] black_box(<std::vec::IntoIter<Mark> as Weight>::weigh(n));
    #[cfg(wmap)] black_box(<std::iter::Map<Mark, Mark> as Weight>::weigh(n));
    #[cfg(wfilter)] black_box(<std::iter::FilterMap<Mark, Mark> as Weight>::weigh(n));
    #[cfg(folds)] { black_box(extra::fold::<u8>(black_box(Vec::new()))); black_box(extra::fold::<u16>(black_box(Vec::new()))); black_box(extra::fold::<u32>(black_box(Vec::new()))); black_box(extra::fold::<u64>(black_box(Vec::new()))); }
}
