//! `Vec::<Out>::from_iter(Map<vec::IntoIter<Order>, F>)` and the same over `Enumerate`, called from an exchange module.
//! Row sizes, alignments and capture counts are those of the node; the row contents are stand-ins.
//! The cfg names choose weights and users that steer the codegen units (see cases.json).
#![allow(dead_code)]
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
/// Input row, 72 bytes, no drop glue.
#[derive(Clone, Copy)]
pub struct Order(pub [u64; 9]);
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
/// Output row, 112 bytes, alignment 16.
pub struct Placed(pub u128, pub String, pub Part, pub [u64; 8]);
/// Output row, 168 bytes, alignment 8.
pub struct Modified(pub String, pub Part, pub [u64; 17]);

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
impl Weight for std::iter::Enumerate<Mark> {
    #[inline(never)]
    fn weigh(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x }
}
pub struct Five(pub u64, pub u64, pub u64, pub u64, pub u64);
pub struct Six(pub u64, pub u64, pub u64, pub u64, pub u64, pub u64);
pub mod place {
    use super::*;
    #[inline(never)]
    pub fn weight(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x }
    #[inline(never)]
    pub fn batch(v: Vec<Order>, c: Five) -> Vec<Placed> {
        v.into_iter().enumerate().map(move |(i, t)| Placed(t.0[0] as u128 + c.0 as u128 + i as u128, String::new(), Part(c.1), [t.0[1] ^ c.1, t.0[2] ^ c.2, c.3, c.4, 0, 0, 0, 0])).collect()
    }
    #[inline(never)]
    pub fn trigger(v: Vec<Order>, c: Five) -> Vec<Placed> {
        v.into_iter().enumerate().map(move |(i, t)| Placed(t.0[0] as u128 ^ c.0 as u128 ^ i as u128, String::new(), Part(c.2), [t.0[3] ^ c.1, t.0[2] ^ c.2, c.3, c.4, 0, 0, 0, 0])).collect()
    }
}
pub mod modify {
    use super::*;
    #[inline(never)]
    pub fn weight(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x }
    #[inline(never)]
    pub fn batch(v: Vec<Order>, c: Six) -> Vec<Modified> {
        v.into_iter().map(move |t| Modified(String::new(), Part(c.1), [t.0[1] ^ c.1 ^ c.5, t.0[2] ^ c.2, c.3, c.4, c.0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])).collect()
    }
    #[inline(never)]
    pub fn second(v: Vec<Order>, c: Six) -> Vec<Modified> {
        v.into_iter().map(move |t| Modified(String::new(), Part(c.2), [t.0[4] ^ c.1 ^ c.5, t.0[2] ^ c.2, c.3, c.4, c.0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])).collect()
    }
}
/// More folds over owned rows: weight on the unit of `vec::IntoIter`.
pub mod extra {
    #[inline(never)]
    pub fn fold<T: Copy + std::ops::BitXor<Output = T> + Default>(v: Vec<T>) -> T { v.into_iter().fold(T::default(), |a, b| a ^ b) }
}
fn main() {
    let n = black_box(1u64);
    #[cfg(place)] black_box(place::batch(black_box(Vec::new()), Five(n, n, n, n, n)));
    #[cfg(place)] black_box(place::trigger(black_box(Vec::new()), Five(n, n, n, n, n)));
    #[cfg(modify)] black_box(modify::batch(black_box(Vec::new()), Six(n, n, n, n, n, n)));
    #[cfg(modify)] black_box(modify::second(black_box(Vec::new()), Six(n, n, n, n, n, n)));
    #[cfg(wplace)] black_box(place::weight(n));
    #[cfg(wmodify)] black_box(modify::weight(n));
    #[cfg(winto)] black_box(<std::vec::IntoIter<Mark> as Weight>::weigh(n));
    #[cfg(wmap)] black_box(<std::iter::Map<Mark, Mark> as Weight>::weigh(n));
    #[cfg(wenum)] black_box(<std::iter::Enumerate<Mark> as Weight>::weigh(n));
    #[cfg(folds)] { black_box(extra::fold::<u8>(black_box(Vec::new()))); black_box(extra::fold::<u16>(black_box(Vec::new()))); black_box(extra::fold::<u32>(black_box(Vec::new()))); black_box(extra::fold::<u64>(black_box(Vec::new()))); }
    #[cfg(cap)] black_box(Vec::<u64>::with_capacity(n as usize));
}
