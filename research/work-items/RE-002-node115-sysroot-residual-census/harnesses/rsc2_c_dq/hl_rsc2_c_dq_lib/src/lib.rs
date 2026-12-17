#![forbid(unsafe_code)]
//! Partition C round 2: `VecDeque::insert` / `VecDeque::insert_mut` over layout stand-ins whose drop
//! glue owns one Vec, Option<Vec>, Vec pair or BTreeMap at the offset #115's landing pad drops.
//! The std functions are taken as function pointers; `push` references `VecDeque::grow` from this
//! crate's own CGU as in rsc_c_dq1.

use std::collections::VecDeque;
use std::hint::black_box;

/// Layout stand-ins: plain repr(C) structs with no impls (field drops only).
/// Offsets of the owning field are read from the #115 insert_mut landing pads.
pub mod standin {
    use std::collections::BTreeMap;
    /// 32 bytes, Vec<u64> at 8.
    #[repr(C)] pub struct D32a { pub a: [u64; 1], pub v: Vec<u64> }
    /// 32 bytes, Vec<[u64; 2]> at 8.
    #[repr(C)] pub struct D32b { pub a: [u64; 1], pub v: Vec<[u64; 2]> }
    /// 40 bytes, Vec<[u64; 4]> at 16.
    #[repr(C)] pub struct D40a { pub a: [u64; 2], pub v: Vec<[u64; 4]> }
    /// 40 bytes, Vec<[u64; 5]> at 16.
    #[repr(C)] pub struct D40b { pub a: [u64; 2], pub v: Vec<[u64; 5]> }
    /// 48 bytes, Vec<u8> at 24.
    #[repr(C)] pub struct D48a { pub a: [u64; 3], pub v: Vec<u8> }
    /// 48 bytes, Vec<u64> at 24.
    #[repr(C)] pub struct D48b { pub a: [u64; 3], pub v: Vec<u64> }
    /// 48 bytes, Vec<[u64; 2]> at 24.
    #[repr(C)] pub struct D48c { pub a: [u64; 3], pub v: Vec<[u64; 2]> }
    /// 128 bytes, Vec<u8> at 24.
    #[repr(C)] pub struct D128a { pub a: [u64; 3], pub v: Vec<u8>, pub b: [u64; 10] }
    /// 128 bytes, Vec<[u64; 3]> at 40.
    #[repr(C)] pub struct D128b { pub a: [u64; 5], pub v: Vec<[u64; 3]>, pub b: [u64; 8] }
    /// 136 bytes, Vec<u8> at 88.
    #[repr(C)] pub struct D136 { pub a: [u64; 11], pub v: Vec<u8>, pub b: [u64; 3] }
    /// 40 bytes, Option<Vec<[u64; 3]>> at 8.
    #[repr(C)] pub struct U40 { pub a: [u64; 1], pub v: Option<Vec<[u64; 3]>>, pub b: [u64; 1] }
    /// 48-byte pair of byte vectors.
    #[repr(C)] pub struct P2 { pub a: Vec<u8>, pub b: Vec<u8> }
    /// 112 bytes with a 48-byte owning field at 24.
    #[repr(C)] pub struct U112<X> { pub a: [u64; 3], pub x: X, pub b: [u64; 5] }
    /// BTreeMap at 8 (32 bytes), at 24 (48 bytes), at 24 of 56 bytes, at 40 of 96 bytes.
    #[repr(C)] pub struct B32<K, V> { pub a: [u64; 1], pub m: BTreeMap<K, V> }
    #[repr(C)] pub struct B48<K, V> { pub a: [u64; 3], pub m: BTreeMap<K, V> }
    #[repr(C)] pub struct B56<K, V> { pub a: [u64; 3], pub m: BTreeMap<K, V>, pub b: [u64; 1] }
    #[repr(C)] pub struct B96<K, V> { pub a: [u64; 5], pub m: BTreeMap<K, V>, pub b: [u64; 4] }
}
use standin::*;

#[inline(never)]
pub fn push<T>(d: &mut VecDeque<T>, v: T) {
    d.push_back(v);
}

pub fn run_all(n: usize) -> usize {
    let mut acc = 0usize;
    {
        black_box(VecDeque::<D32a>::insert as fn(&mut VecDeque<D32a>, usize, D32a));
        black_box(VecDeque::<D32a>::insert_mut as for<'a> fn(&'a mut VecDeque<D32a>, usize, D32a) -> &'a mut D32a);
        black_box(push::<D32a> as fn(&mut VecDeque<D32a>, D32a));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<D32b>::insert as fn(&mut VecDeque<D32b>, usize, D32b));
        black_box(VecDeque::<D32b>::insert_mut as for<'a> fn(&'a mut VecDeque<D32b>, usize, D32b) -> &'a mut D32b);
        black_box(push::<D32b> as fn(&mut VecDeque<D32b>, D32b));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<D40a>::insert as fn(&mut VecDeque<D40a>, usize, D40a));
        black_box(VecDeque::<D40a>::insert_mut as for<'a> fn(&'a mut VecDeque<D40a>, usize, D40a) -> &'a mut D40a);
        black_box(push::<D40a> as fn(&mut VecDeque<D40a>, D40a));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<D40b>::insert as fn(&mut VecDeque<D40b>, usize, D40b));
        black_box(VecDeque::<D40b>::insert_mut as for<'a> fn(&'a mut VecDeque<D40b>, usize, D40b) -> &'a mut D40b);
        black_box(push::<D40b> as fn(&mut VecDeque<D40b>, D40b));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<D48a>::insert as fn(&mut VecDeque<D48a>, usize, D48a));
        black_box(VecDeque::<D48a>::insert_mut as for<'a> fn(&'a mut VecDeque<D48a>, usize, D48a) -> &'a mut D48a);
        black_box(push::<D48a> as fn(&mut VecDeque<D48a>, D48a));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<D48b>::insert as fn(&mut VecDeque<D48b>, usize, D48b));
        black_box(VecDeque::<D48b>::insert_mut as for<'a> fn(&'a mut VecDeque<D48b>, usize, D48b) -> &'a mut D48b);
        black_box(push::<D48b> as fn(&mut VecDeque<D48b>, D48b));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<D48c>::insert as fn(&mut VecDeque<D48c>, usize, D48c));
        black_box(VecDeque::<D48c>::insert_mut as for<'a> fn(&'a mut VecDeque<D48c>, usize, D48c) -> &'a mut D48c);
        black_box(push::<D48c> as fn(&mut VecDeque<D48c>, D48c));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<D128a>::insert as fn(&mut VecDeque<D128a>, usize, D128a));
        black_box(VecDeque::<D128a>::insert_mut as for<'a> fn(&'a mut VecDeque<D128a>, usize, D128a) -> &'a mut D128a);
        black_box(push::<D128a> as fn(&mut VecDeque<D128a>, D128a));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<D128b>::insert as fn(&mut VecDeque<D128b>, usize, D128b));
        black_box(VecDeque::<D128b>::insert_mut as for<'a> fn(&'a mut VecDeque<D128b>, usize, D128b) -> &'a mut D128b);
        black_box(push::<D128b> as fn(&mut VecDeque<D128b>, D128b));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<D136>::insert as fn(&mut VecDeque<D136>, usize, D136));
        black_box(VecDeque::<D136>::insert_mut as for<'a> fn(&'a mut VecDeque<D136>, usize, D136) -> &'a mut D136);
        black_box(push::<D136> as fn(&mut VecDeque<D136>, D136));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<U40>::insert as fn(&mut VecDeque<U40>, usize, U40));
        black_box(VecDeque::<U40>::insert_mut as for<'a> fn(&'a mut VecDeque<U40>, usize, U40) -> &'a mut U40);
        black_box(push::<U40> as fn(&mut VecDeque<U40>, U40));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<U112<(String, String)>>::insert as fn(&mut VecDeque<U112<(String, String)>>, usize, U112<(String, String)>));
        black_box(VecDeque::<U112<(String, String)>>::insert_mut as for<'a> fn(&'a mut VecDeque<U112<(String, String)>>, usize, U112<(String, String)>) -> &'a mut U112<(String, String)>);
        black_box(push::<U112<(String, String)>> as fn(&mut VecDeque<U112<(String, String)>>, U112<(String, String)>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<U112<P2>>::insert as fn(&mut VecDeque<U112<P2>>, usize, U112<P2>));
        black_box(VecDeque::<U112<P2>>::insert_mut as for<'a> fn(&'a mut VecDeque<U112<P2>>, usize, U112<P2>) -> &'a mut U112<P2>);
        black_box(push::<U112<P2>> as fn(&mut VecDeque<U112<P2>>, U112<P2>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<U112<(Vec<u8>, Vec<u8>)>>::insert as fn(&mut VecDeque<U112<(Vec<u8>, Vec<u8>)>>, usize, U112<(Vec<u8>, Vec<u8>)>));
        black_box(VecDeque::<U112<(Vec<u8>, Vec<u8>)>>::insert_mut as for<'a> fn(&'a mut VecDeque<U112<(Vec<u8>, Vec<u8>)>>, usize, U112<(Vec<u8>, Vec<u8>)>) -> &'a mut U112<(Vec<u8>, Vec<u8>)>);
        black_box(push::<U112<(Vec<u8>, Vec<u8>)>> as fn(&mut VecDeque<U112<(Vec<u8>, Vec<u8>)>>, U112<(Vec<u8>, Vec<u8>)>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B32<([u32; 3],), [u64; 1]>>::insert as fn(&mut VecDeque<B32<([u32; 3],), [u64; 1]>>, usize, B32<([u32; 3],), [u64; 1]>));
        black_box(VecDeque::<B32<([u32; 3],), [u64; 1]>>::insert_mut as for<'a> fn(&'a mut VecDeque<B32<([u32; 3],), [u64; 1]>>, usize, B32<([u32; 3],), [u64; 1]>) -> &'a mut B32<([u32; 3],), [u64; 1]>);
        black_box(push::<B32<([u32; 3],), [u64; 1]>> as fn(&mut VecDeque<B32<([u32; 3],), [u64; 1]>>, B32<([u32; 3],), [u64; 1]>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B32<u64, [u32; 3]>>::insert as fn(&mut VecDeque<B32<u64, [u32; 3]>>, usize, B32<u64, [u32; 3]>));
        black_box(VecDeque::<B32<u64, [u32; 3]>>::insert_mut as for<'a> fn(&'a mut VecDeque<B32<u64, [u32; 3]>>, usize, B32<u64, [u32; 3]>) -> &'a mut B32<u64, [u32; 3]>);
        black_box(push::<B32<u64, [u32; 3]>> as fn(&mut VecDeque<B32<u64, [u32; 3]>>, B32<u64, [u32; 3]>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B32<[u32; 3], u64>>::insert as fn(&mut VecDeque<B32<[u32; 3], u64>>, usize, B32<[u32; 3], u64>));
        black_box(VecDeque::<B32<[u32; 3], u64>>::insert_mut as for<'a> fn(&'a mut VecDeque<B32<[u32; 3], u64>>, usize, B32<[u32; 3], u64>) -> &'a mut B32<[u32; 3], u64>);
        black_box(push::<B32<[u32; 3], u64>> as fn(&mut VecDeque<B32<[u32; 3], u64>>, B32<[u32; 3], u64>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B32<([u32; 3],), u64>>::insert as fn(&mut VecDeque<B32<([u32; 3],), u64>>, usize, B32<([u32; 3],), u64>));
        black_box(VecDeque::<B32<([u32; 3],), u64>>::insert_mut as for<'a> fn(&'a mut VecDeque<B32<([u32; 3],), u64>>, usize, B32<([u32; 3],), u64>) -> &'a mut B32<([u32; 3],), u64>);
        black_box(push::<B32<([u32; 3],), u64>> as fn(&mut VecDeque<B32<([u32; 3],), u64>>, B32<([u32; 3],), u64>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B32<([u32; 0],), [u64; 1]>>::insert as fn(&mut VecDeque<B32<([u32; 0],), [u64; 1]>>, usize, B32<([u32; 0],), [u64; 1]>));
        black_box(VecDeque::<B32<([u32; 0],), [u64; 1]>>::insert_mut as for<'a> fn(&'a mut VecDeque<B32<([u32; 0],), [u64; 1]>>, usize, B32<([u32; 0],), [u64; 1]>) -> &'a mut B32<([u32; 0],), [u64; 1]>);
        black_box(push::<B32<([u32; 0],), [u64; 1]>> as fn(&mut VecDeque<B32<([u32; 0],), [u64; 1]>>, B32<([u32; 0],), [u64; 1]>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B32<u64, ()>>::insert as fn(&mut VecDeque<B32<u64, ()>>, usize, B32<u64, ()>));
        black_box(VecDeque::<B32<u64, ()>>::insert_mut as for<'a> fn(&'a mut VecDeque<B32<u64, ()>>, usize, B32<u64, ()>) -> &'a mut B32<u64, ()>);
        black_box(push::<B32<u64, ()>> as fn(&mut VecDeque<B32<u64, ()>>, B32<u64, ()>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B32<u32, u32>>::insert as fn(&mut VecDeque<B32<u32, u32>>, usize, B32<u32, u32>));
        black_box(VecDeque::<B32<u32, u32>>::insert_mut as for<'a> fn(&'a mut VecDeque<B32<u32, u32>>, usize, B32<u32, u32>) -> &'a mut B32<u32, u32>);
        black_box(push::<B32<u32, u32>> as fn(&mut VecDeque<B32<u32, u32>>, B32<u32, u32>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B48<u64, u64>>::insert as fn(&mut VecDeque<B48<u64, u64>>, usize, B48<u64, u64>));
        black_box(VecDeque::<B48<u64, u64>>::insert_mut as for<'a> fn(&'a mut VecDeque<B48<u64, u64>>, usize, B48<u64, u64>) -> &'a mut B48<u64, u64>);
        black_box(push::<B48<u64, u64>> as fn(&mut VecDeque<B48<u64, u64>>, B48<u64, u64>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B48<([u32; 2],), [u64; 1]>>::insert as fn(&mut VecDeque<B48<([u32; 2],), [u64; 1]>>, usize, B48<([u32; 2],), [u64; 1]>));
        black_box(VecDeque::<B48<([u32; 2],), [u64; 1]>>::insert_mut as for<'a> fn(&'a mut VecDeque<B48<([u32; 2],), [u64; 1]>>, usize, B48<([u32; 2],), [u64; 1]>) -> &'a mut B48<([u32; 2],), [u64; 1]>);
        black_box(push::<B48<([u32; 2],), [u64; 1]>> as fn(&mut VecDeque<B48<([u32; 2],), [u64; 1]>>, B48<([u32; 2],), [u64; 1]>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B48<[u64; 2], ()>>::insert as fn(&mut VecDeque<B48<[u64; 2], ()>>, usize, B48<[u64; 2], ()>));
        black_box(VecDeque::<B48<[u64; 2], ()>>::insert_mut as for<'a> fn(&'a mut VecDeque<B48<[u64; 2], ()>>, usize, B48<[u64; 2], ()>) -> &'a mut B48<[u64; 2], ()>);
        black_box(push::<B48<[u64; 2], ()>> as fn(&mut VecDeque<B48<[u64; 2], ()>>, B48<[u64; 2], ()>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B48<([u32; 0],), [u64; 1]>>::insert as fn(&mut VecDeque<B48<([u32; 0],), [u64; 1]>>, usize, B48<([u32; 0],), [u64; 1]>));
        black_box(VecDeque::<B48<([u32; 0],), [u64; 1]>>::insert_mut as for<'a> fn(&'a mut VecDeque<B48<([u32; 0],), [u64; 1]>>, usize, B48<([u32; 0],), [u64; 1]>) -> &'a mut B48<([u32; 0],), [u64; 1]>);
        black_box(push::<B48<([u32; 0],), [u64; 1]>> as fn(&mut VecDeque<B48<([u32; 0],), [u64; 1]>>, B48<([u32; 0],), [u64; 1]>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B48<u64, ()>>::insert as fn(&mut VecDeque<B48<u64, ()>>, usize, B48<u64, ()>));
        black_box(VecDeque::<B48<u64, ()>>::insert_mut as for<'a> fn(&'a mut VecDeque<B48<u64, ()>>, usize, B48<u64, ()>) -> &'a mut B48<u64, ()>);
        black_box(push::<B48<u64, ()>> as fn(&mut VecDeque<B48<u64, ()>>, B48<u64, ()>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B48<u32, u32>>::insert as fn(&mut VecDeque<B48<u32, u32>>, usize, B48<u32, u32>));
        black_box(VecDeque::<B48<u32, u32>>::insert_mut as for<'a> fn(&'a mut VecDeque<B48<u32, u32>>, usize, B48<u32, u32>) -> &'a mut B48<u32, u32>);
        black_box(push::<B48<u32, u32>> as fn(&mut VecDeque<B48<u32, u32>>, B48<u32, u32>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B56<([u32; 3],), [u64; 1]>>::insert as fn(&mut VecDeque<B56<([u32; 3],), [u64; 1]>>, usize, B56<([u32; 3],), [u64; 1]>));
        black_box(VecDeque::<B56<([u32; 3],), [u64; 1]>>::insert_mut as for<'a> fn(&'a mut VecDeque<B56<([u32; 3],), [u64; 1]>>, usize, B56<([u32; 3],), [u64; 1]>) -> &'a mut B56<([u32; 3],), [u64; 1]>);
        black_box(push::<B56<([u32; 3],), [u64; 1]>> as fn(&mut VecDeque<B56<([u32; 3],), [u64; 1]>>, B56<([u32; 3],), [u64; 1]>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B56<u64, [u32; 3]>>::insert as fn(&mut VecDeque<B56<u64, [u32; 3]>>, usize, B56<u64, [u32; 3]>));
        black_box(VecDeque::<B56<u64, [u32; 3]>>::insert_mut as for<'a> fn(&'a mut VecDeque<B56<u64, [u32; 3]>>, usize, B56<u64, [u32; 3]>) -> &'a mut B56<u64, [u32; 3]>);
        black_box(push::<B56<u64, [u32; 3]>> as fn(&mut VecDeque<B56<u64, [u32; 3]>>, B56<u64, [u32; 3]>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B56<[u32; 3], u64>>::insert as fn(&mut VecDeque<B56<[u32; 3], u64>>, usize, B56<[u32; 3], u64>));
        black_box(VecDeque::<B56<[u32; 3], u64>>::insert_mut as for<'a> fn(&'a mut VecDeque<B56<[u32; 3], u64>>, usize, B56<[u32; 3], u64>) -> &'a mut B56<[u32; 3], u64>);
        black_box(push::<B56<[u32; 3], u64>> as fn(&mut VecDeque<B56<[u32; 3], u64>>, B56<[u32; 3], u64>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B56<([u32; 3],), u64>>::insert as fn(&mut VecDeque<B56<([u32; 3],), u64>>, usize, B56<([u32; 3],), u64>));
        black_box(VecDeque::<B56<([u32; 3],), u64>>::insert_mut as for<'a> fn(&'a mut VecDeque<B56<([u32; 3],), u64>>, usize, B56<([u32; 3],), u64>) -> &'a mut B56<([u32; 3],), u64>);
        black_box(push::<B56<([u32; 3],), u64>> as fn(&mut VecDeque<B56<([u32; 3],), u64>>, B56<([u32; 3],), u64>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B96<([u8; 1],), [u64; 0]>>::insert as fn(&mut VecDeque<B96<([u8; 1],), [u64; 0]>>, usize, B96<([u8; 1],), [u64; 0]>));
        black_box(VecDeque::<B96<([u8; 1],), [u64; 0]>>::insert_mut as for<'a> fn(&'a mut VecDeque<B96<([u8; 1],), [u64; 0]>>, usize, B96<([u8; 1],), [u64; 0]>) -> &'a mut B96<([u8; 1],), [u64; 0]>);
        black_box(push::<B96<([u8; 1],), [u64; 0]>> as fn(&mut VecDeque<B96<([u8; 1],), [u64; 0]>>, B96<([u8; 1],), [u64; 0]>));
        acc ^= black_box(n);
    }
    acc
}
