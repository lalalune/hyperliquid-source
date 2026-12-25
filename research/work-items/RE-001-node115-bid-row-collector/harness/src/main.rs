//! Collectors of the node whose compiled form depends on the codegen unit of `Vec::from_iter`.
//! Row sizes and the ring-or-tree map are those of the node; names and contents are stand-ins.
//! The cfg names choose weights and users that steer the codegen units (see cases.json).
#![allow(dead_code)]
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
weights!(std::vec::IntoIter<Mark>, std::collections::BTreeMap<Mark, Mark>, std::collections::btree_map::Iter<'static, Mark, Mark>, Vec<Mark>);
mod map;
mod refs;
mod wide;
mod bids;
mod users;
fn main() {
    let n = black_box(1u64);
    #[cfg(wide)] { black_box(wide::produce as fn(Vec<usize>, [u64; 4]) -> Vec<wide::Row>); }
    #[cfg(einto)] <std::vec::IntoIter<Mark> as users::Empty>::empty();
    #[cfg(bids)] { let (scale, mut sum, mut seen) = (black_box(1.5f64), black_box(2u64), black_box(Vec::new())); black_box(bids::first(black_box(Vec::new()), &scale, &mut sum, &mut seen)); }
    #[cfg(bids2)] { let (scale, mut sum, mut seen) = (black_box(1.5f64), black_box(2u64), black_box(Vec::new())); black_box(bids::second(black_box(Vec::new()), &scale, &mut sum, &mut seen)); }
    #[cfg(bidpush)] users::push_both(&mut black_box(Vec::new()), black_box(Vec::new()));
    #[cfg(wbids)] black_box(bids::weight(n));
    #[cfg(refs2)] { black_box(refs::second(&black_box(refs::Book::new()))); }
    #[cfg(growmany)] users::grow_many(n);
    #[cfg(growb)] users::push_bytes(&mut black_box(Vec::new()), &mut black_box(Vec::new()), n as usize);
    #[cfg(keys)] black_box(users::keys(&black_box(refs::Book::new())));
    #[cfg(winto)] black_box(<std::vec::IntoIter<Mark> as Weight>::weigh(n));
    #[cfg(wbtree)] black_box(<std::collections::BTreeMap<Mark, Mark> as Weight>::weigh(n));
    #[cfg(wbiter)] black_box(<std::collections::btree_map::Iter<'static, Mark, Mark> as Weight>::weigh(n));
    #[cfg(wvec)] black_box(<Vec<Mark> as Weight>::weigh(n));
}
