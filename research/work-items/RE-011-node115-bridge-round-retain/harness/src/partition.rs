//! Code whose only effect is to move the partition of the crate into codegen units (build device). A trait method
//! goes into the unit of its self type. These two keep the unit of the map and the unit of the value apart from
//! the unit of `BTreeMap`, which rustc then merges with other small ones.
use std::hint::black_box;

macro_rules! ten { ($x:ident $($t:tt)*) => { $(ten!(@ $x $t);)* }; (@ $x:ident $t:tt) => { black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); }; }
macro_rules! hundred { ($x:ident $($t:tt)*) => { $(hundred!(@ $x $t);)* }; (@ $x:ident $t:tt) => { ten!($x 0 0 0 0 0 0 0 0 0 0); }; }

pub struct Mark(pub u64);
pub trait Weight {
    fn weigh(x: u64);
}
impl Weight for crate::l1_map::L1Map<Mark, Mark> {
    #[inline(never)]
    fn weigh(x: u64) {
        hundred!(x 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0);
    }
}
impl Weight for crate::rounds::Round {
    #[inline(never)]
    fn weigh(x: u64) {
        hundred!(x 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0);
    }
}

pub fn keep() {
    black_box(<crate::l1_map::L1Map<Mark, Mark> as Weight>::weigh as fn(u64));
    black_box(<crate::rounds::Round as Weight>::weigh as fn(u64));
}
