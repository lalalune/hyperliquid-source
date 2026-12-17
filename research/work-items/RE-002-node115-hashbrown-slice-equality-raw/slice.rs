//! Compile-only projections of equal-length slice comparison.
#![forbid(unsafe_code)]

#[derive(Eq, PartialEq)]
pub enum Kind { A, B, C, D, E }

#[derive(Eq, PartialEq)]
pub struct Record { tag: Kind, address: [u8; 20], allowed: bool }

#[repr(C)]
#[derive(Eq, PartialEq)]
pub struct Ordered { tag: Kind, address: [u8; 20], allowed: bool }

#[derive(Eq, PartialEq)]
pub struct Small { tag: Kind, address: [u8; 19], allowed: bool }

#[derive(PartialEq)]
pub enum Action<T> {
    Rows(Vec<T>),
    Count(u64),
    Flags([bool; 64]),
    Groups(Vec<(Vec<T>, Vec<T>)>),
    Mixed(u64, Vec<T>),
    Source(String, Vec<T>),
}

#[inline(never)]
pub fn equal<T: PartialEq>(a: &Action<T>, b: &Action<T>) -> bool {
    a == b
}

#[inline(never)]
pub fn keep() {
    std::hint::black_box(equal::<Record> as *const ());
    std::hint::black_box(equal::<Ordered> as *const ());
    std::hint::black_box(equal::<Small> as *const ());
}
