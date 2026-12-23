#![forbid(unsafe_code)]
#![allow(dead_code)]
//! node 115 p05 probe (MIT): VecDeque clone and extend(iter().cloned()) for (K12, Vec<N4>) and (User, String),
//! with this library at codegen-units 2, so that the <Cloned<vec_deque::Iter<_>> as Iterator>::fold and try_fold
//! halves of VecDeque::write_iter_wrapping stay out of line. K12 and N4 are layout stand-ins (12-byte key, 32-byte element).
use std::collections::VecDeque;
use std::hint::black_box as bb;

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
pub mod s48 {
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct User(pub [u8; 20]);
    #[derive(Clone, Copy)]
    pub struct K12 { pub d: i32, pub s: u32, pub n: u32 }
    #[derive(Clone)]
    pub struct N4 { pub a: u64, pub b: u64, pub c: u64, pub d: u64 }
}
use s48::*;
#[inline(never)]
pub fn run_all(_n: usize) {
    pin::<(K12, Vec<N4>)>();
    pin::<(User, String)>();
}
