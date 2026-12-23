#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]
//! Package foldctx (round 5): VecDeque<T>::extend(other.iter().cloned()) with the library at codegen-units 2,
//! the context in which <Cloned<vec_deque::Iter<T>> as Iterator>::try_fold (the Take/ByRefSized half of
//! write_iter_wrapping) stays out of line with Iter::try_fold inlined into it, as in one #115 code region.
//! Element types are std-only tuples solved in round 4 (they already reproduce other #115 bodies).
use std::collections::VecDeque;
use std::hint::black_box as bb;
use std::num::NonZeroU64;

#[inline(never)]
pub fn dq_ext<T: Clone>(d: &mut VecDeque<T>, s: &VecDeque<T>) {
    d.extend(s.iter().cloned())
}
#[inline(never)]
pub fn dq_cl<T: Clone>(s: &VecDeque<T>) -> VecDeque<T> {
    s.clone()
}
pub fn pin<T: Clone + 'static>() {
    bb(dq_cl::<T> as fn(&VecDeque<T>) -> VecDeque<T>);
    bb(dq_ext::<T> as fn(&mut VecDeque<T>, &VecDeque<T>));
}
pub mod standin {
    #[derive(Clone)]
    pub struct T1 { pub a: Nc<20>, pub b: Three, pub c: bool }
    #[derive(Clone)]
    pub struct T2 { pub a: Bytes<20>, pub b: Three, pub c: bool }
    #[derive(Clone)]
    pub struct T3 { pub a: [u8; 20], pub b: u8, pub c: Two }
    #[derive(Clone)]
    pub enum E1 { A(Bytes<20>, bool), B(Bytes<20>, bool) }
    #[derive(Clone)]
    pub struct T4 { pub a: Nc<20>, pub b: u8, pub c: bool }
    #[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Nc<const N: usize>(pub [u8; N]);
    #[repr(C)]
    #[derive(Clone)]
    pub struct NcPair<A, B>(pub A, pub B);
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Bytes<const N: usize>(pub [u8; N]);
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum Three { A, B, C }
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum Two { A, B }
    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Pair<A, B>(pub A, pub B);
    #[repr(C)]
    #[derive(Clone)]
    pub struct S1 { pub a: Bytes<20>, pub b: Three, pub c: bool }
}
use standin::*;
pub mod s48 {
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct User(pub [u8; 20]);
    #[derive(Clone, Copy)] pub struct W5(pub [u32; 5]);
}
use s48::*;
#[inline(never)]
pub fn run_all(_n: usize) {
    pin::<(User, String)>();
    pin::<(String, User)>();
    pin::<(W5, String)>();
    pin::<(String, W5)>();
}
