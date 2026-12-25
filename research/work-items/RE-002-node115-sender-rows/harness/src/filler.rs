//! Filler functions: they only change how rustc splits the crate into units.
use std::hint::black_box;
macro_rules! x1 {
    ($x:ident) => {
        $x = black_box($x);
    };
}
macro_rules! x10 {
    ($x:ident) => {
        x1!($x);
        x1!($x);
        x1!($x);
        x1!($x);
        x1!($x);
        x1!($x);
        x1!($x);
        x1!($x);
        x1!($x);
        x1!($x);
    };
}
macro_rules! x100 {
    ($x:ident) => {
        x10!($x);
        x10!($x);
        x10!($x);
        x10!($x);
        x10!($x);
        x10!($x);
        x10!($x);
        x10!($x);
        x10!($x);
        x10!($x);
    };
}
#[inline(never)]
pub fn run<const N: u64>() {
    let mut x = N;
    x100!(x);
    x100!(x);
    x100!(x);
    x100!(x);
    x100!(x);
    x100!(x);
}
pub mod a {
    use super::black_box;
    #[inline(never)]
    pub fn run<const N: u64>() {
        let mut x = N;
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
    }
}
pub mod b {
    use super::black_box;
    #[inline(never)]
    pub fn run<const N: u64>() {
        let mut x = N;
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
    }
}
pub mod c {
    use super::black_box;
    #[inline(never)]
    pub fn run<const N: u64>() {
        let mut x = N;
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
    }
}
pub mod d {
    use super::black_box;
    #[inline(never)]
    pub fn run<const N: u64>() {
        let mut x = N;
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
        x100!(x);
    }
}
