//! Makes the codegen unit of `core::iter::adapters::map` the larger one of the two, so that everything else shares the other unit.
//! A method belongs to the unit of its self type's module.
use std::hint::black_box;
macro_rules! weigh {
    ($x:ident: $($n:literal)*) => { $( $x = black_box($x.wrapping_mul($n)); )* };
}
macro_rules! filler {
    ($x:ident) => {
        weigh!($x: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
        weigh!($x: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
        weigh!($x: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
    };
}
pub struct Mark;
pub trait Weight {
    fn weigh(x: u64) -> u64;
}
impl Weight for std::iter::Map<Mark, Mark> {
    #[inline(never)]
    fn weigh(mut x: u64) -> u64 {
        filler!(x);
        filler!(x);
        filler!(x);
        filler!(x);
        filler!(x);
        filler!(x);
        x
    }
}
