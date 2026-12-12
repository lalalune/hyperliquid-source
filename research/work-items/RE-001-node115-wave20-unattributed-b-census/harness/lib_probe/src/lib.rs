//! Std generic instantiation probes via fn pointers (project-authored, MIT).
//! Kept in its own crate so its extra uses of shared generics do not change
//! inlining decisions in the sort/drop-glue crate.
#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]
pub mod gen;
pub mod gen_drops2;

use core::fmt;
use core::hint::black_box;
use std::collections::{BTreeMap, VecDeque};

#[inline(never)]
pub fn keep<T>() {
    let f: unsafe fn(*mut T) = core::ptr::drop_in_place::<T>;
    black_box(f);
}
#[repr(C)] #[derive(Clone, PartialEq)] pub struct Q<const N: usize>(pub [u64; N]);
#[repr(C)] pub struct L_SPPP(pub String, pub u64, pub u64, pub u64);
#[repr(C)] pub struct L_SS(pub String, pub String);
#[repr(C)] pub struct L_OO(pub Option<String>, pub Option<String>);
#[repr(C)] pub struct L_PSPP(pub u64, pub String, pub u64, pub u64);
#[repr(C)] pub struct L_PPPS(pub u64, pub u64, pub u64, pub String);
#[repr(C)] pub struct L_SP(pub String, pub u64);
#[repr(C)] pub struct L_SPP(pub String, pub u64, pub u64);

/// Layout probe: Vec-or-BTreeMap enum (niche in the Vec capacity word).
pub enum VecOrMap<T, K, V> {
    List(Vec<T>),
    Map(BTreeMap<K, V>),
}
/// Layout probe: BTreeMap-or-VecDeque enum (map variant first).
pub enum MapOrDeque<K, V, T> {
    Map(BTreeMap<K, V>),
    List(VecDeque<T>),
}
/// Layout probe: VecDeque-or-BTreeMap enum.
pub enum DequeOrMap<T, K, V> {
    List(VecDeque<T>),
    Map(BTreeMap<K, V>),
}

fn dbg<T: fmt::Debug + ?Sized>() {
    black_box(<T as fmt::Debug>::fmt as for<'a, 'b, 'c> fn(&'a T, &'b mut fmt::Formatter<'c>) -> fmt::Result);
}
fn disp<T: fmt::Display + ?Sized>() {
    black_box(<T as fmt::Display>::fmt as for<'a, 'b, 'c> fn(&'a T, &'b mut fmt::Formatter<'c>) -> fmt::Result);
}
macro_rules! fmt_ptrs {
    (Debug: $($t:ty),*) => { $( dbg::<$t>(); )* };
    (Display: $($t:ty),*) => { $( disp::<$t>(); )* };
}
macro_rules! clone_ptrs {
    ($($t:ty),*) => { $( black_box(<$t as Clone>::clone as fn(&$t) -> $t); )* };
}
macro_rules! eq_ptrs {
    ($($t:ty),*) => { $( black_box(<$t as PartialEq>::eq as fn(&$t, &$t) -> bool); )* };
}
macro_rules! mem_drop_ptrs {
    ($($t:ty),*) => { $( black_box(core::mem::drop::<$t> as fn($t)); )* };
}

pub fn run() {
    fmt_ptrs!(Debug: u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize, f32, f64, bool, char, str, String,
        &'static u8, &'static u16, &'static u32, &'static u64, &'static usize, &'static i32, &'static i64, &'static f64, &'static bool, &'static str, &'static String, &'static &'static str,
        Option<u64>, Option<String>, Option<u32>, Option<&'static str>, Vec<u64>, Vec<u8>, Vec<String>, [u8], [u64],
        (u64, u64), (String, u64), Box<str>, std::io::Error);
    fmt_ptrs!(Display: u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize, f32, f64, bool, char, str, String,
        &'static u8, &'static u16, &'static u32, &'static u64, &'static usize, &'static i32, &'static i64, &'static f64, &'static str, &'static String, &'static &'static str, Box<str>, std::io::Error);
    clone_ptrs!(String, Vec<u8>, Vec<u16>, Vec<u32>, Vec<u64>, Vec<u128>, Vec<Q<2>>, Vec<Q<3>>, Vec<Q<4>>, Vec<String>,
        Vec<Vec<u8>>, Option<String>, Option<Vec<u8>>, Box<str>, Box<[u8]>, (String, String), (String, u64),
        Vec<(String, u64)>, Vec<(u64, u64)>, BTreeMap<u64, u64>, BTreeMap<String, u64>, BTreeMap<String, String>,
        VecDeque<u64>, Vec<Option<String>>);
    eq_ptrs!(String, Vec<u8>, Vec<u64>, Vec<String>, Option<String>, [u8], str, (String, String), Vec<(u64, u64)>,
        BTreeMap<u64, u64>, BTreeMap<String, u64>, Vec<Q<2>>, Vec<Q<4>>);
    mem_drop_ptrs!(std::io::Error, String, Vec<u8>, Vec<String>, Option<String>, Result<(), std::io::Error>,
        Box<dyn std::error::Error + Send + Sync>, Vec<u64>);
    tagged::run();
    gen::run();
    gen_drops2::run();
}

/// Probes whose element/key/value types carry a unique const tag, so every
/// generic callee (Vec/VecDeque/BTreeMap drop paths) has exactly one user.
pub mod tagged {
    use super::{keep, DequeOrMap, VecOrMap};
    #[repr(C)] pub struct U<const I: usize>(pub u64);
    #[repr(C)] pub struct Q4<const I: usize>(pub [u64; 4]);
    #[repr(C)] pub struct Q2<const I: usize>(pub [u64; 2]);
    #[repr(C)] pub struct SP<const I: usize>(pub String, pub u64);
    #[repr(C)] pub struct SPP<const I: usize>(pub String, pub u64, pub u64);
    #[repr(C)] pub struct SPPP<const I: usize>(pub String, pub u64, pub u64, pub u64);
    #[repr(C)] pub struct SS<const I: usize>(pub String, pub String);
    #[repr(C)] pub struct KS<const I: usize>(pub String);

    pub fn run() {
        keep::<DequeOrMap<SP<0>, KS<0>, U<0>>>();
        keep::<DequeOrMap<SP<1>, KS<1>, SP<1>>>();
        keep::<DequeOrMap<SPP<2>, KS<2>, U<2>>>();
        keep::<VecOrMap<Q4<3>, U<3>, U<3>>>();
        keep::<VecOrMap<Q4<4>, Q2<4>, Q2<4>>>();
        keep::<VecOrMap<Q2<5>, U<5>, U<5>>>();
        keep::<VecOrMap<SPPP<6>, KS<6>, U<6>>>();
        keep::<VecOrMap<SS<7>, KS<7>, U<7>>>();
        keep::<VecOrMap<SP<8>, KS<8>, U<8>>>();
    }
}
