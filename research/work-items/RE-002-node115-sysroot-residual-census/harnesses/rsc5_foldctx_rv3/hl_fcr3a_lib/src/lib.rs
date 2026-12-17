#![forbid(unsafe_code)]
//! Reviewer probe rv3 for package foldctx (round 5): VecDeque<T>::insert_mut over 1-tuple-wrapped
//! (u64, V216) elements, V216 the vector-or-map record whose V200 drop node #115's 290-byte insert
//! bodies call in their landing pads.
use std::collections::VecDeque;
use std::hint::black_box as bb;

pub type V200P = (Option<u64>, ([u64; 4], Vec<u64>), ([u64; 2], Option<Vec<[u8; 32]>>), [u64; 11]);
pub type V200R = (Option<u64>, ([u64; 4], (Vec<u64>, ([u64; 2], Option<Vec<[u8; 32]>>))), [u64; 11]);
pub type VP = Result<(V200P, [u64; 2]), V200P>;
pub type VR = Result<(V200R, [u64; 2]), V200R>;

#[inline(never)]
pub fn ctx_insm<T: 'static>() {
    bb(VecDeque::<T>::insert_mut as fn(&mut VecDeque<T>, usize, T) -> &mut T);
}

#[inline(never)]
pub fn ctx_ins<T: 'static>() {
    bb(VecDeque::<T>::insert as fn(&mut VecDeque<T>, usize, T));
}

#[inline(never)]
pub fn run_all(_n: usize) {
    ctx_insm::<((u64, VP),)>();
    ctx_insm::<((u64, VR),)>();
    ctx_insm::<(u64, VP)>();
    ctx_insm::<(u64, VR)>();
    ctx_ins::<((u64, (VP,)),)>();
}
