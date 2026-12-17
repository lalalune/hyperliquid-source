#![forbid(unsafe_code)]
//! Reviewer probe rv2 for package foldctx (round 5): VecDeque<T>::insert_mut taken as a function pointer,
//! with T a 1-tuple around the element type read from the landing-pad drop glue that node #115's
//! insert bodies call (registered drop glue 0x24aaef0 and 0x24b6040/0x57e4f20).
use std::collections::VecDeque;
use std::hint::black_box as bb;

pub type T136 = (String, (Vec<([u8; 32], (((((String,),),),), [u64; 11]))>, [u64; 11]));
pub type TS = (u64, (String, String, Option<String>, Vec<(((((((String,),),),),),),)>, u64, u64));

#[inline(never)]
pub fn ctx_insm<T: 'static>() {
    bb(VecDeque::<T>::insert_mut as fn(&mut VecDeque<T>, usize, T) -> &mut T);
}

#[inline(never)]
pub fn run_all(_n: usize) {
    ctx_insm::<(T136,)>();
    ctx_insm::<(TS,)>();
}
