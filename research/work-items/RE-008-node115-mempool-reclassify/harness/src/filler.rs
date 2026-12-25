//! Build device: code that only moves the partition into codegen units.
use std::hint::black_box;

macro_rules! ten { ($e:expr) => {{ $e; $e; $e; $e; $e; $e; $e; $e; $e; $e }}; }
use ten;

/// A method goes into the unit of its self type, so this gives weight to the unit of `alloc::vec`.
#[cfg(wv)]
mod vec_weight {
    pub struct Mark(u8);
    pub trait Weight {
        fn weight(&self, x: u64);
    }
    impl Weight for Vec<Mark> {
        #[inline(never)]
        fn weight(&self, x: u64) {
            super::ten!(super::ten!(super::ten!(std::hint::black_box(x))));
            super::ten!(super::ten!(super::ten!(std::hint::black_box(x))));
            super::ten!(super::ten!(super::ten!(std::hint::black_box(x))));
            super::ten!(super::ten!(super::ten!(std::hint::black_box(x))));
        }
    }
}

#[cfg(f0)]
mod m0 {
    #[inline(never)]
    pub fn fill(x: u64) {
        super::ten!(super::ten!(super::ten!(std::hint::black_box(x))));
    }
}

#[cfg(f1)]
mod m1 {
    #[inline(never)]
    pub fn fill(x: u64) {
        super::ten!(super::ten!(super::ten!(std::hint::black_box(x))));
        super::ten!(super::ten!(super::ten!(std::hint::black_box(x))));
    }
}

#[cfg(f2)]
mod m2 {
    #[inline(never)]
    pub fn fill(x: u64) {
        super::ten!(super::ten!(super::ten!(std::hint::black_box(x))));
        super::ten!(super::ten!(super::ten!(std::hint::black_box(x))));
        super::ten!(super::ten!(super::ten!(std::hint::black_box(x))));
        super::ten!(super::ten!(super::ten!(std::hint::black_box(x))));
    }
}

#[cfg(f3)]
mod m3 {
    #[inline(never)]
    pub fn fill(x: u64) {
        super::ten!(super::ten!(super::ten!(std::hint::black_box(x))));
        super::ten!(super::ten!(super::ten!(std::hint::black_box(x))));
        super::ten!(super::ten!(super::ten!(std::hint::black_box(x))));
        super::ten!(super::ten!(super::ten!(std::hint::black_box(x))));
        super::ten!(super::ten!(super::ten!(std::hint::black_box(x))));
        super::ten!(super::ten!(super::ten!(std::hint::black_box(x))));
        super::ten!(super::ten!(super::ten!(std::hint::black_box(x))));
        super::ten!(super::ten!(super::ten!(std::hint::black_box(x))));
    }
}

pub fn run(x: u64) {
    black_box(x);
    #[cfg(wv)]
    vec_weight::Weight::weight(&black_box(Vec::<vec_weight::Mark>::new()), x);
    #[cfg(f0)]
    m0::fill(x);
    #[cfg(f1)]
    m1::fill(x);
    #[cfg(f2)]
    m2::fill(x);
    #[cfg(f3)]
    m3::fill(x);
}
