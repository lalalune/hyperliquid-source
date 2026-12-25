//! Build device: code that only moves the partition into codegen units.
use std::collections::VecDeque;
use std::hint::black_box;

macro_rules! ten { ($e:expr) => {{ $e; $e; $e; $e; $e; $e; $e; $e; $e; $e }}; }
pub(crate) use ten;

/// A method goes into the unit of its self type, so this gives weight to the unit of `alloc::collections::vec_deque`.
pub struct Mark(u8);
pub trait Weight {
    fn weight(&self, x: u64);
}
impl Weight for VecDeque<Mark> {
    #[inline(never)]
    fn weight(&self, x: u64) {
        ten!(ten!(ten!(black_box(x))));
        ten!(ten!(ten!(black_box(x))));
        ten!(ten!(ten!(black_box(x))));
    }
}

mod fill {
    #[inline(never)]
    pub fn fill(x: u64) {
        super::ten!(super::ten!(super::ten!(std::hint::black_box(x))));
    }
}

pub fn run(x: u64) {
    crate::user::weight(x);
    black_box(VecDeque::<Mark>::new()).weight(x);
    fill::fill(x);
}
