#![forbid(unsafe_code)]
#![allow(dead_code, clippy::type_complexity)]
//! l1deque reviewer probe 1 (codegen-units 1): VecDeque<T>::insert / insert_mut / push_back and the element drop glue for 96- and
//! 104-byte std tuple elements whose layouts follow the #115 element drop glue that blocks the 316/320-byte
//! VecDeque::insert bodies: (String, X) with X a 72-byte tuple whose own glue stays out of line (a second fn-pointer
//! use keeps it from being inlined into the element glue); ([u64; 8], Result<VecDeque<T112>, BTreeMap<..>>) with the
//! deque-or-map at +0x40; (([u64; 3], String), Result<VecDeque<T32>, BTreeMap<..>>, [u64; 3]) with the String at
//! +0x18 and the deque-or-map at +0x30; the last two also with map values that have drop glue and a second
//! drop_in_place::<VecDeque<_>> use. Fn pointers kept alive by black_box, one #[inline(never)] fn per type.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

pub type R<T> = Result<VecDeque<T>, BTreeMap<u64, String>>;
pub type X3 = (Vec<Vec<String>>, Vec<Vec<String>>, Vec<Vec<String>>);
pub type X6 = (R<String>, R<String>, u64);
pub type X8 = [Vec<Vec<String>>; 3];
pub type R112 = Result<VecDeque<(String, [u64; 11])>, BTreeMap<u64, u64>>;
pub type R112b = Result<VecDeque<(Vec<u64>, [u64; 11])>, BTreeMap<[u8; 20], u64>>;
pub type R32 = Result<VecDeque<(BTreeMap<u64, u64>, u64)>, BTreeMap<u64, u64>>;
pub type R32b = Result<VecDeque<(u64, BTreeMap<u64, u64>)>, BTreeMap<[u8; 20], u64>>;
/// Deque-or-map pairs whose map value has drop glue, so the map arm drops an out-of-line btree IntoIter.
pub type T112 = (String, Vec<String>, [u64; 8]);
pub type R112c = Result<VecDeque<T112>, BTreeMap<[i64; 6], (Result<VecDeque<[u64; 12]>, BTreeMap<u64, [u32; 5]>>, u64)>>;
pub type T32 = (BTreeMap<u64, [u32; 3]>, u64);
pub type R32c = Result<VecDeque<T32>, BTreeMap<u8, BTreeMap<u64, [u32; 3]>>>;

#[inline(never)]
pub fn push<T>(d: &mut VecDeque<T>, v: T) {
    d.push_back(v);
}

#[inline(never)]
pub fn dq<T: 'static>() {
    black_box(VecDeque::<T>::insert as fn(&mut VecDeque<T>, usize, T));
    black_box(VecDeque::<T>::insert_mut as for<'a> fn(&'a mut VecDeque<T>, usize, T) -> &'a mut T);
    black_box(push::<T> as fn(&mut VecDeque<T>, T));
    black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}

#[inline(never)]
pub fn drp<T: 'static>() {
    black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}

pub fn run_all(_n: usize) {
    drp::<X3>(); dq::<(String, X3)>();
    drp::<X6>(); dq::<(String, X6)>();
    drp::<X8>(); dq::<(String, X8)>();
    dq::<([u64; 8], R112)>();
    dq::<([u64; 8], R112b)>();
    dq::<(([u64; 3], String), R32, [u64; 3])>();
    dq::<(([u64; 3], String), R32b, [u64; 3])>();
    drp::<VecDeque<T112>>(); dq::<([u64; 8], R112c)>();
    drp::<VecDeque<T32>>(); dq::<(([u64; 3], String), R32c, [u64; 3])>();
}
