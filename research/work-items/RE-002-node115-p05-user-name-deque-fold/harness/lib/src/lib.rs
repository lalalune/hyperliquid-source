#![forbid(unsafe_code)]
#![allow(dead_code)]
//! node 115 p05 probe (MIT): VecDeque clone and extend(iter().cloned()) for (User, Vec<u64>) and (User, String),
//! with this library at codegen-units 2, so that the <Cloned<vec_deque::Iter<_>> as Iterator>::fold and try_fold
//! halves of VecDeque::write_iter_wrapping stay out of line. User is a layout stand-in for User(Address).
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
}
use s48::*;
#[inline(never)]
pub fn run_all(_n: usize) {
    pin::<(User, Vec<u64>)>();
    pin::<(User, String)>();
}
