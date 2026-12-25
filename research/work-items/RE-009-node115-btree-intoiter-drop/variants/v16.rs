// SPDX-License-Identifier: MIT
use std::cell::UnsafeCell;
use std::collections::BTreeMap;
pub type B32 = [u8; 32];
#[derive(Clone, Copy)]
#[repr(u32)]
pub enum T2 { A, B }
type OV = UnsafeCell<Option<Vec<B32>>>;
type PV = Option<Vec<B32>>;
#[repr(C)]
pub struct At<const P: usize, T, const Q: usize>([u64; P], T, [u64; Q]);
#[repr(u32)]
pub enum In<const Q: usize> { A([u64; 4], Vec<B32>, [u64; Q]), B([u64; 4], Vec<B32>, [u64; Q]) }
#[repr(C)]
pub struct Hd<const P: usize, const Q: usize>(T2, [u64; P], Option<In<Q>>);
pub struct Sd<const P: usize, const Q: usize, const R: usize> { v: At<0, PV, R>, o: Hd<P, Q> }
#[repr(C)]
pub struct A(Sd<5, 9, 10>, Sd<5, 9, 10>);
pub struct Row(A, [u64; 7]);
const _: () = assert!(std::mem::size_of::<Row>() == 0x278);
pub enum E { It(std::collections::btree_map::IntoIter<u64, Vec<Row>>), Q(std::collections::VecDeque<B32>) }
pub mod a {
    #[inline(never)]
    pub fn consume(e: super::E) { drop(std::hint::black_box(e)); }
}
pub mod b {
    #[inline(never)]
    pub fn consume(m: super::BTreeMap<u64, Vec<super::Row>>) -> usize { let mut n = 0; for (k, _v) in m { n += k as usize; if n > 7 { break; } } n }
}
pub mod c {
    #[inline(never)]
    pub fn consume(m: super::BTreeMap<u64, Vec<super::Row>>) -> usize { let mut n = 0; for (k, v) in m { n += k as usize + v.len(); if n > 9 { break; } } n }
}
