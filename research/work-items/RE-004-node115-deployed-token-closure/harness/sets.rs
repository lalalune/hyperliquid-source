//! The list of an address set, in its own crate. Only `list` is called by the collector.
//!
//! Everything else here is a build device and no node code. It decides which library functions share a codegen unit:
//! the node's code needs the raw vector in the unit of `Vec::from_iter`, used with several alignments, and the step of
//! the tree iterator in another unit. The devices are those of RE-001-node115-address-set-rebuilds.
use std::collections::{BTreeMap, btree_set};
use std::{hint::black_box, iter::Copied};

pub type Address = [u8; 20];

pub fn list(rows: Copied<btree_set::Iter<'_, Address>>) -> Vec<Address> {
    rows.collect()
}

#[inline(never)]
pub fn others(n: u64) {
    black_box(black_box(0..n).collect::<Vec<u64>>());
    black_box(black_box(Some([n as u32; 3])).into_iter().collect::<Vec<[u32; 3]>>());
    black_box(black_box(Some(n as u8)).into_iter().collect::<Vec<u8>>());
}

#[inline(never)]
pub fn grow() {
    let (mut a, mut b): (Vec<u64>, Vec<[u32; 3]>) = black_box((Vec::new(), Vec::new()));
    a.reserve(black_box(3));
    b.reserve(black_box(4));
    black_box((&a, &b));
}

pub struct Mark;
/// Uses the inline library items of the raw vector, so that rustc merges the two modules.
pub trait Glue {
    fn glue(x: u64) -> u64;
}
impl Glue for Vec<Mark> {
    #[inline(never)]
    fn glue(x: u64) -> u64 {
        let boxed = black_box(Box::new(x));
        let most = black_box(Ord::max as fn(usize, usize) -> usize)(x as usize, 3);
        let less = black_box(PartialOrd::lt as fn(&usize, &usize) -> bool)(&most, &7);
        *boxed + less as u64
    }
}
#[inline(never)]
pub fn glue(n: u64) -> u64 {
    <Vec<Mark> as Glue>::glue(n)
}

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
/// A method belongs to the unit of its self type's module. The bodies only have a size.
pub trait Weight {
    fn weigh(x: u64) -> u64;
}
macro_rules! weights {
    ($($t:ty),*) => {
        $(impl Weight for $t {
            #[inline(never)]
            fn weigh(mut x: u64) -> u64 { filler!(x); filler!(x); x }
        })*
        #[inline(never)]
        pub fn all_weights() { $( black_box(<$t as Weight>::weigh(black_box(1))); )* }
    };
}
weights!(BTreeMap<Mark, Mark>, Copied<Mark>);
