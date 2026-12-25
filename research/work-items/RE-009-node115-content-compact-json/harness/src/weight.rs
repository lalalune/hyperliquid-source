//! Weight for codegen units: a method goes into the unit of its self type's module, so these fillers keep
//! `alloc::vec` (with `Vec::extend_from_slice`) apart from the units of the writers.
use std::hint::black_box;

pub struct Mark;

pub trait Weight {
    fn weigh(x: u64);
}

macro_rules! many {
    ($x:ident; $($a:tt)*) => { $( let _ = $a; many!(@ $x); )* };
    (@ $x:ident) => {
        black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x);
        black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x);
        black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x);
        black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x);
    };
}

impl Weight for Vec<Mark> {
    #[inline(never)]
    fn weigh(x: u64) {
        many!(x; 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9);
        #[cfg(w2)]
        many!(x; 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9);
        #[cfg(w3)]
        many!(x; 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9);
    }
}
