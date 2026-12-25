//! Collects into ordered sets of 20-byte addresses. A library on purpose: rustc exports the out-of-line stable sort of a library crate,
//! and the node calls that sort through the GOT, while the insertion sort for short inputs is local to the unit.
#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
pub type Set = BTreeSet<Address>;
/// 72 bytes with an address at 0x28.
#[repr(C)]
pub struct Row { pub head: [u64; 5], pub address: Address, pub kind: u32, pub tail: u64 }

macro_rules! collects { ($($(#[$c:meta])* $f:ident($($a:ident: $t:ty),*) $e:expr;)*) => {
    $( $(#[$c])* #[inline(never)] pub fn $f($($a: $t),*) -> Set { $e.collect() } )*
    /// The same collects in second callers, so that they are not inlined into the only one.
    pub mod again { use super::*; $( $(#[$c])* #[inline(never)] pub fn $f($($a: $t),*) -> (Set, u64) { ($e.collect(), 1) } )* }
    pub fn all() { $( $(#[$c])* { black_box($f as *const ()); black_box(again::$f as *const ()); } )* }
} }
collects! {
    copied(s: &Set) s.iter().copied();
    rows(v: &[Row]) v.iter().map(|r| r.address);
    #[cfg(feature = "c0")] from_vec(v: Vec<Address>) v.into_iter();
    #[cfg(feature = "c1")] from_slice(v: &[Address]) v.iter().copied();
    #[cfg(feature = "c2")] kept(s: &Set, no: &Set) s.iter().filter(|a| !no.contains(a)).copied();
    #[cfg(feature = "c3")] keys(m: &BTreeMap<Address, u64>) m.keys().copied();
    #[cfg(feature = "c4")] heavy(m: &BTreeMap<Address, u64>) m.iter().filter(|(_, w)| **w > 9).map(|(a, _)| *a);
    #[cfg(feature = "c5")] taken(s: Set) s.into_iter();
    #[cfg(feature = "c6")] ring(s: VecDeque<Address>) s.into_iter();
    #[cfg(feature = "c7")] union(s: &Set, t: &Set) s.union(t).copied();
    #[cfg(feature = "c8")] minus(s: &Set, t: &Set) s.difference(t).copied();
}
#[cfg(feature = "d0")]
#[inline(never)]
pub fn sorted(v: &mut Vec<Address>) { v.sort() }
#[cfg(feature = "d1")]
#[inline(never)]
pub fn sorted_list(s: &Set) -> Vec<Address> { let mut v: Vec<_> = s.iter().copied().collect(); v.sort(); v }
/// Weight for chosen codegen units: rustc puts a method into the unit of its self type and merges the smallest units first. A build device.
#[cfg(any(feature = "w0", feature = "w1", feature = "w2"))]
mod weight {
    use super::*;
    pub trait Weight { fn weigh(&self, x: u64) -> u64; }
    macro_rules! some { ($x:ident $($n:literal)*) => { $( $x = black_box($x.wrapping_add($n)); )* } }
    macro_rules! many { ($x:ident) => { some!($x 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50); } }
    macro_rules! ten { ($x:ident) => { many!($x); many!($x); many!($x); many!($x); many!($x); many!($x); many!($x); many!($x); many!($x); many!($x); } }
    macro_rules! weight { ($t:ty) => { impl Weight for $t { fn weigh(&self, mut x: u64) -> u64 { ten!(x); ten!(x); ten!(x); ten!(x); x } } } }
    #[cfg(feature = "w0")] weight!(Vec<u8>);
    #[cfg(feature = "w1")] weight!(BTreeMap<u8, u8>);
    #[cfg(feature = "w2")] weight!(u8);
    pub fn keep() {
        #[cfg(feature = "w0")] black_box(<Vec<u8> as Weight>::weigh as *const ());
        #[cfg(feature = "w1")] black_box(<BTreeMap<u8, u8> as Weight>::weigh as *const ());
        #[cfg(feature = "w2")] black_box(<u8 as Weight>::weigh as *const ());
    }
}
pub fn keep() {
    #[cfg(any(feature = "w0", feature = "w1", feature = "w2"))]
    weight::keep();
    #[cfg(feature = "d0")] black_box(sorted as *const ());
    #[cfg(feature = "d1")] black_box(sorted_list as *const ());
    #[cfg(feature = "fill")]
    fill::run(black_box(3));
}
#[cfg(feature = "fill")]
mod fill;
