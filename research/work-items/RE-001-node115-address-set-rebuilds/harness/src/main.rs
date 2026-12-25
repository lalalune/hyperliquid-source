//! Ordered sets of 20-byte keys made from the owning iterators of other sets.
//! Key sizes and offsets are those of the node; the source containers and closures are examples with the same layout.
//! `mapped` and `tagged` are cfg names: each build of cases.json compiles one of the two callers.
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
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
/// A method belongs to the unit of its self type's module.
pub trait Weight { fn weigh(x: u64) -> u64; }
macro_rules! weights { ($($t:ty),*) => { $(impl Weight for $t { #[inline(never)] fn weigh(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x } })* }; }
weights!(BTreeMap<Mark, Mark>, std::iter::Map<Mark, Mark>, Option<Mark>, std::collections::btree_map::IntoIter<Mark, Mark>);
/// Uses the same inline library items as the raw vector's module, which rustc therefore merges into this unit.
pub trait Glue { fn glue(x: u64) -> u64; }
impl Glue for Vec<Mark> { #[inline(never)] fn glue(x: u64) -> u64 {
    let b = black_box(Box::new(x));
    let m = black_box(Ord::max as fn(usize, usize) -> usize)(x as usize, 3);
    let l = black_box(PartialOrd::lt as fn(&usize, &usize) -> bool)(&m, &7);
    *b + l as u64
} }
/// Collectors of other row layouts keep size and alignment as arguments of `RawVecInner::with_capacity_in`;
/// `Vec::with_capacity` would not do: rustc inlines that function there and calls `try_allocate_in` directly.
#[inline(never)]
pub fn others(n: u64) {
    black_box(black_box(0..n).collect::<Vec<u64>>());
    black_box(black_box(Some([n as u32; 3])).into_iter().collect::<Vec<[u32; 3]>>());
    black_box(black_box(Some(n as u8)).into_iter().collect::<Vec<u8>>());
}
/// An inline filler used by a method of the set and one of the vector: their modules share a unit when units are merged.
#[inline]
pub fn shared(mut x: u64) -> u64 { filler!(x); filler!(x); x }
pub trait Share { fn share(x: u64) -> u64; }
impl Share for Vec<Mark> { #[inline(never)] fn share(x: u64) -> u64 { shared(x) + 1 } }
impl Share for BTreeSet<Mark> { #[inline(never)] fn share(x: u64) -> u64 { shared(x) + 2 } }
#[inline(never)]
pub fn own_weight(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x }
pub use node115_address_keys::Address;
/// A local key of the same shape: its sort puts the modules of `core::slice::sort` among the units of this crate.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Local(pub [u8; 20]);
#[inline(never)]
pub fn sort_local(v: &mut [Local]) { v.sort() }
#[inline(never)]
pub fn mapped(s: BTreeSet<Address>) -> BTreeSet<Address> { black_box(1u8); s.into_iter().map(|k| Address(k.0)).collect() }
/// A 48-byte key whose first word has values 0 and 1 only and which holds the address at +0x18.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Tagged(pub Option<u64>, pub u64, pub Address);
#[inline(never)]
pub fn tagged(s: BTreeSet<Tagged>) -> BTreeSet<Address> { black_box(4u8); s.into_iter().map(|k| k.2).collect() }
fn main() {
    let n = black_box(1u64);
    black_box(own_weight(n));
    sort_local(&mut black_box([Local([0; 20]); 3]));
    black_box(<Vec<Mark> as Glue>::glue(n));
    others(n);
    black_box(<Vec<Mark> as Share>::share(n) + <BTreeSet<Mark> as Share>::share(n));
    black_box(<BTreeMap<Mark, Mark> as Weight>::weigh(n));
    black_box(<std::iter::Map<Mark, Mark> as Weight>::weigh(n));
    black_box(<Option<Mark> as Weight>::weigh(n));
    black_box(<std::collections::btree_map::IntoIter<Mark, Mark> as Weight>::weigh(n));
    #[cfg(mapped)] { black_box(mapped as fn(BTreeSet<Address>) -> BTreeSet<Address>); }
    #[cfg(tagged)] { black_box(tagged as fn(BTreeSet<Tagged>) -> BTreeSet<Address>); }
    // Growth with two other layouts keeps size and alignment as arguments of `do_reserve_and_handle`.
    { let (mut v, mut w): (Vec<u64>, Vec<[u32; 3]>) = black_box((Vec::new(), Vec::new())); v.reserve(black_box(3)); w.reserve(black_box(4)); black_box((&v, &w)); }
}
