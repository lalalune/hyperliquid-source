//! Harness for two alloc::vec::in_place_collect::from_iter_in_place instances of node 115 (0x3d5ca30, 0x3d5d140).
//!
//! Each module maps Vec<T> to Vec<U> in place, where T = ((A, R), X) is 48 bytes and U = ([u8; 20], R) is 32 bytes.
//! Module real_ref (R = &u64) holds the record for 0x3d5ca30 and module real_f64 (R = f64) the record for 0x3d5d140.
//! The other modules are build devices (company code): with them the two instances stay out of line and keep the
//! trip-count prologue of the node. The s_* modules with an 8-byte integer or pointer R compile to the same bytes
//! as real_ref. MIT.
use core::num::NonZeroU64;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static G: Jemalloc = Jemalloc;

pub static Z: u64 = 5;

/// A 20-byte, align-1 value (the shape of an account address).
#[derive(Clone, Copy)]
pub struct A(pub [u8; 20]);

pub mod s_u64 {
    use super::*;
    pub type U = ([u8; 20], u64);
    pub type T = ((A, u64), (u64, u64));
    #[inline(never)]
    pub fn f1(v: Vec<T>) -> Vec<U> {
        v.into_iter().map(|((a, b), _): T| (a.0, b)).collect()
    }
    pub fn run(n: usize) -> usize {
        let f: fn(Vec<T>) -> Vec<U> = core::hint::black_box(f1);
        f((0..n).map(|_| ((A([1; 20]), 5), (1, 2))).collect()).len()
    }
}

pub mod s_nonzero {
    use super::*;
    pub type U = ([u8; 20], NonZeroU64);
    pub type T = ((A, NonZeroU64), (u64, u64));
    #[inline(never)]
    pub fn f1(v: Vec<T>) -> Vec<U> {
        v.into_iter().map(|((a, b), _): T| (a.0, b)).collect()
    }
    pub fn run(n: usize) -> usize {
        let f: fn(Vec<T>) -> Vec<U> = core::hint::black_box(f1);
        f((0..n).map(|_| ((A([1; 20]), NonZeroU64::new(5).unwrap()), (1, 2))).collect()).len()
    }
}

pub mod s_raw_ptr {
    use super::*;
    pub type U = ([u8; 20], *const u64);
    pub type T = ((A, *const u64), (u64, u64));
    #[inline(never)]
    pub fn f1(v: Vec<T>) -> Vec<U> {
        v.into_iter().map(|((a, b), _): T| (a.0, b)).collect()
    }
    pub fn run(n: usize) -> usize {
        let f: fn(Vec<T>) -> Vec<U> = core::hint::black_box(f1);
        f((0..n).map(|_| ((A([1; 20]), &Z as *const u64), (1, 2))).collect()).len()
    }
}

pub mod s_opt_ref {
    use super::*;
    pub type U = ([u8; 20], Option<&'static u64>);
    pub type T = ((A, Option<&'static u64>), (u64, u64));
    #[inline(never)]
    pub fn f1(v: Vec<T>) -> Vec<U> {
        v.into_iter().map(|((a, b), _): T| (a.0, b)).collect()
    }
    pub fn run(n: usize) -> usize {
        let f: fn(Vec<T>) -> Vec<U> = core::hint::black_box(f1);
        f((0..n).map(|_| ((A([1; 20]), Some(&Z)), (1, 2))).collect()).len()
    }
}

pub mod s_usize {
    use super::*;
    pub type U = ([u8; 20], usize);
    pub type T = ((A, usize), (u64, u64));
    #[inline(never)]
    pub fn f1(v: Vec<T>) -> Vec<U> {
        v.into_iter().map(|((a, b), _): T| (a.0, b)).collect()
    }
    pub fn run(n: usize) -> usize {
        let f: fn(Vec<T>) -> Vec<U> = core::hint::black_box(f1);
        f((0..n).map(|_| ((A([1; 20]), 5), (1, 2))).collect()).len()
    }
}

pub mod real_ref {
    use super::*;
    pub type U = ([u8; 20], &'static u64);
    pub type T = ((A, &'static u64), (u64, u64));
    #[inline(never)]
    pub fn f1(v: Vec<T>) -> Vec<U> {
        v.into_iter().map(|((a, b), _): T| (a.0, b)).collect()
    }
    pub fn run(n: usize) -> usize {
        let f: fn(Vec<T>) -> Vec<U> = core::hint::black_box(f1);
        f((0..n).map(|_| ((A([1; 20]), &Z), (1, 2))).collect()).len()
    }
}

pub mod real_f64 {
    use super::*;
    pub type U = ([u8; 20], f64);
    pub type T = ((A, f64), (u64, u64));
    #[inline(never)]
    pub fn f1(v: Vec<T>) -> Vec<U> {
        v.into_iter().map(|((a, b), _): T| (a.0, b)).collect()
    }
    pub fn run(n: usize) -> usize {
        let f: fn(Vec<T>) -> Vec<U> = core::hint::black_box(f1);
        f((0..n).map(|_| ((A([1; 20]), 1.5), (1, 2))).collect()).len()
    }
}

pub mod s_array_tail {
    use super::*;
    pub type U = ([u8; 20], &'static u64);
    pub type T = ((A, &'static u64), [u64; 2]);
    #[inline(never)]
    pub fn f1(v: Vec<T>) -> Vec<U> {
        v.into_iter().map(|((a, b), _): T| (a.0, b)).collect()
    }
    pub fn run(n: usize) -> usize {
        let f: fn(Vec<T>) -> Vec<U> = core::hint::black_box(f1);
        f((0..n).map(|_| ((A([1; 20]), &Z), [1, 2])).collect()).len()
    }
}

pub mod s_ptr_tail {
    use super::*;
    pub type U = ([u8; 20], &'static u64);
    pub type T = ((A, &'static u64), u64, u64);
    #[inline(never)]
    pub fn f1(v: Vec<T>) -> Vec<U> {
        v.into_iter().map(|((a, b), _, _): T| (a.0, b)).collect()
    }
    pub fn run(n: usize) -> usize {
        let f: fn(Vec<T>) -> Vec<U> = core::hint::black_box(f1);
        f((0..n).map(|_| ((A([1; 20]), &Z), 1, 2)).collect()).len()
    }
}

fn main() {
    let n = std::env::args().count();
    let mut r = 0;
    r += s_u64::run(n);
    r += s_nonzero::run(n);
    r += s_raw_ptr::run(n);
    r += s_opt_ref::run(n);
    r += s_usize::run(n);
    r += real_ref::run(n);
    r += real_f64::run(n);
    r += s_array_tail::run(n);
    r += s_ptr_tail::run(n);
    println!("{}", r);
}
