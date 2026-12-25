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
weights!(std::vec::IntoIter<Mark>, std::iter::Map<Mark, Mark>, std::iter::Chain<Mark, Mark>);
mod map;
mod chain;
mod one;
mod users;
fn main() {
    let n = black_box(1u64);
    #[cfg(chain)] { black_box(chain::all as fn(&chain::A, &chain::B) -> Vec<(map::Address, u64)>); }
    #[cfg(one)] { black_box(one::one as fn(&chain::A, &chain::B, &map::Address, &one::Context) -> Vec<(u64, one::View)>); }
    #[cfg(wone)] black_box(one::weight(n));
    #[cfg(growb)] users::push_bytes(&mut black_box(Vec::new()), &mut black_box(Vec::new()), n as usize);
    #[cfg(wown)] black_box(chain::weight(n));
    #[cfg(winto)] black_box(<std::vec::IntoIter<Mark> as Weight>::weigh(n));
    #[cfg(wmap)] black_box(<std::iter::Map<Mark, Mark> as Weight>::weigh(n));
    #[cfg(wchain)] black_box(<std::iter::Chain<Mark, Mark> as Weight>::weigh(n));
}
