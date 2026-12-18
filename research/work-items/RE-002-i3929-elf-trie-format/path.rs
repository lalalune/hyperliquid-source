#![forbid(unsafe_code)]
use nybbles::Nibbles;
use std::fmt::Debug;

fn main() {
    #[cfg(tables)]
    std::hint::black_box(inspect as *const ());
    #[cfg(direct)]
    std::hint::black_box(<Nibbles as Debug>::fmt as *const ());
    #[cfg(one)]
    std::hint::black_box(<&Nibbles as Debug>::fmt as *const ());
    #[cfg(two)]
    std::hint::black_box(<&&Nibbles as Debug>::fmt as *const ());
}

#[cfg(tables)]
pub fn inspect(n: &Nibbles) {
    std::hint::black_box(&n as &dyn Debug);
    std::hint::black_box(&&n as &dyn Debug);
}
