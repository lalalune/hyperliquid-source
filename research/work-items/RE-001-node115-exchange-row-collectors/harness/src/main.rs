//! Row collectors of exchange modules: `Vec::from_iter` over mapped, filtered and fallible `vec::IntoIter` chains.
//! Row sizes, alignments and capture counts are those of the node; the row contents are stand-ins.
//! The cfg names choose weights and users that steer the codegen units (see cases.json).
#![allow(dead_code)]
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
/// Input row, 112 bytes, no drop glue.
#[derive(Clone, Copy)]
pub struct Request(pub [u64; 14]);
/// Input row, 32 bytes.
#[derive(Clone, Copy)]
pub struct Due { pub user: [u8; 20], pub id: u64 }
/// Output row, 112 bytes, alignment 8, first field is an `Option<u64>`.
#[derive(Clone, Copy)]
pub struct Slice { pub limit: Option<u64>, pub rest: [u64; 12] }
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
/// Output row, 160 bytes, alignment 16.
pub struct Placed(pub u128, pub String, pub Part, pub [u64; 14]);
/// Row of 648 bytes with owned parts, collected in place.
pub struct Both(pub String, pub Part, pub [u64; 77]);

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
pub mod place {
    use super::*;
    #[inline(never)]
    pub fn weight(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x }
    #[inline(never)]
    pub fn first(v: Vec<Request>, c: u64) -> Vec<Placed> {
        v.into_iter().map(move |t| Placed(t.0[0] as u128 + c as u128, String::new(), Part(t.0[9]), [t.0[1] ^ c, t.0[2], t.0[3], t.0[4], t.0[5], t.0[6], t.0[7], t.0[8], t.0[10], t.0[11], t.0[12], t.0[13], 0, 0])).collect()
    }
    #[inline(never)]
    pub fn second(v: Vec<Request>, c: u64) -> Vec<Placed> {
        v.into_iter().map(move |t| Placed(t.0[0] as u128 ^ c as u128, String::new(), Part(t.0[8]), [t.0[1] ^ c, t.0[2], t.0[3], t.0[4], t.0[5], t.0[6], t.0[7], t.0[9], t.0[10], t.0[11], t.0[12], t.0[13], 0, 0])).collect()
    }
}
pub mod slice {
    use super::*;
    #[inline(never)]
    pub fn weight(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x }
    /// The closure bodies are stand-ins: long enough to stay calls.
    #[inline(never)]
    pub fn first(v: Vec<Due>, scale: &f64, sum: &mut u64, k: &[u32; 3], now: &u64, seen: &mut Vec<u64>, last: &mut u64) -> Vec<Slice> {
        v.into_iter().filter_map(|due| {
            let mut x = due.id ^ due.user[3] as u64; filler!(x); *sum += x; x ^= k[x as usize % 3] as u64 ^ *now; seen.push(x); *last = x;
            if x & 4 == 0 { return None; }
            Some(Slice { limit: if x & 2 == 0 { None } else { Some(x) }, rest: [scale.to_bits() ^ x; 12] })
        }).collect()
    }
    #[inline(never)]
    pub fn second(v: Vec<Due>, scale: &f64, sum: &mut u64, k: &[u32; 3], now: &u64, seen: &mut Vec<u64>, last: &mut u64) -> Vec<Slice> {
        v.into_iter().filter_map(|due| {
            let mut x = due.id ^ due.user[5] as u64; filler!(x); *sum += x + 1; x ^= k[x as usize % 3] as u64 ^ *now; seen.push(x); *last = x;
            if x & 8 == 0 { return None; }
            Some(Slice { limit: if x & 2 == 0 { None } else { Some(x) }, rest: [scale.to_bits() ^ x; 12] })
        }).collect()
    }
}
pub mod route {
    use super::*;
    #[inline(never)]
    pub fn weight(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x }
    #[inline(never)]
    pub fn check(row: Both, scale: &f64, left: Option<&mut [u64; 2]>) -> Result<Both, String> {
        if black_box(row.2[3]) == 5 { return Err(row.0); }
        if let Some(left) = left { left[0] += scale.to_bits() ^ row.2[4]; }
        Ok(row)
    }
    #[inline(never)]
    pub fn first(v: Vec<Both>, scale: &f64, mut left: Option<&mut [u64; 2]>) -> Result<Vec<Both>, String> { v.into_iter().map(move |r| check(r, scale, left.as_deref_mut())).collect() }
    #[inline(never)]
    pub fn second(v: Vec<Both>, scale: &f64, mut left: Option<&mut [u64; 2]>) -> Result<Vec<Both>, String> { v.into_iter().map(move |mut r| { r.2[9] += 1; check(r, scale, left.as_deref_mut()) }).collect() }
}
/// Other users of the drop glue and of the vector of slices.
pub mod users {
    use super::*;
    #[inline(never)]
    pub fn drop_rows(v: Vec<Both>) { black_box(1u8); drop(v) }
    #[inline(never)]
    pub fn cut_rows(v: &mut Vec<Both>, n: usize) { black_box(2u8); v.truncate(n) }
    #[inline(never)]
    pub fn drop_iter(v: std::vec::IntoIter<Both>) { black_box(3u8); drop(v) }
    #[inline(never)]
    pub fn push_slice(v: &mut Vec<Slice>, s: Slice) { black_box(4u8); v.push(s) }
    #[inline(never)]
    pub fn walk_rows(v: Vec<Both>) -> u64 { black_box(5u8); let mut s = 0; for r in v { s ^= r.2[1]; } s }
}
/// More folds over owned rows: weight on the unit of `vec::IntoIter`.
pub mod extra {
    #[inline(never)]
    pub fn fold<T: Copy + std::ops::BitXor<Output = T> + Default>(v: Vec<T>) -> T { v.into_iter().fold(T::default(), |a, b| a ^ b) }
}
fn main() {
    let n = black_box(1u64);
    let (scale, mut sum, mut left) = (black_box(1.5f64), black_box(2u64), black_box([1u64; 2]));
    let (mut seen, mut last) = (black_box(Vec::new()), black_box(3u64));
    #[cfg(place)] { black_box(place::first(black_box(Vec::new()), n)); black_box(place::second(black_box(Vec::new()), n)); }
    #[cfg(slice)] { black_box(slice::first(black_box(Vec::new()), &scale, &mut sum, &black_box([1, 2, 3]), &n, &mut seen, &mut last)); black_box(slice::second(black_box(Vec::new()), &scale, &mut sum, &black_box([1, 2, 3]), &n, &mut seen, &mut last)); }
    #[cfg(route)] { black_box(route::first(black_box(Vec::new()), &scale, Some(&mut left))).ok(); black_box(route::second(black_box(Vec::new()), &scale, Some(&mut left))).ok(); }
    #[cfg(droprows)] users::drop_rows(black_box(Vec::new()));
    #[cfg(cutrows)] users::cut_rows(&mut black_box(Vec::new()), n as usize);
    #[cfg(dropiter)] users::drop_iter(black_box(Vec::new()).into_iter());
    #[cfg(walkrows)] black_box(users::walk_rows(black_box(Vec::new())));
    #[cfg(pushslice)] users::push_slice(&mut black_box(Vec::new()), black_box(Slice { limit: None, rest: [n; 12] }));
    #[cfg(wplace)] black_box(place::weight(n));
    #[cfg(wslice)] black_box(slice::weight(n));
    #[cfg(wroute)] black_box(route::weight(n));
    #[cfg(winto)] black_box(<std::vec::IntoIter<Mark> as Weight>::weigh(n));
    #[cfg(wmap)] black_box(<std::iter::Map<Mark, Mark> as Weight>::weigh(n));
    #[cfg(wfilter)] black_box(<std::iter::FilterMap<Mark, Mark> as Weight>::weigh(n));
    #[cfg(folds)] { black_box(extra::fold::<u8>(black_box(Vec::new()))); black_box(extra::fold::<u16>(black_box(Vec::new()))); black_box(extra::fold::<u32>(black_box(Vec::new()))); black_box(extra::fold::<u64>(black_box(Vec::new()))); }
}
