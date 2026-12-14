#![forbid(unsafe_code)]
//! deqfold reviewer probe (r1b): VecDeque<T> clone, extend(slice.iter().cloned()) and extend(deque.iter().cloned())
//! fn pointers for the f64-bearing element T = ((u64, u64, u64, u64), bool, u64, f64, u16, ()).
use std::collections::VecDeque;
use std::hint::black_box as bb;

pub type F56 = ((u64, u64, u64, u64), bool, u64, f64, u16, ());

#[inline(never)]
pub fn dq_clone<T: Clone>(d: &VecDeque<T>) -> VecDeque<T> {
    d.clone()
}
#[inline(never)]
pub fn dq_ext_slice<T: Clone>(d: &mut VecDeque<T>, s: &[T]) {
    d.extend(s.iter().cloned())
}
#[inline(never)]
pub fn dq_ext_dq<T: Clone>(d: &mut VecDeque<T>, s: &VecDeque<T>) {
    d.extend(s.iter().cloned())
}
pub fn pin<T: Clone + 'static>() {
    bb(dq_clone::<T> as fn(&VecDeque<T>) -> VecDeque<T>);
    bb(<VecDeque<T> as Clone>::clone as fn(&VecDeque<T>) -> VecDeque<T>);
    bb(dq_ext_slice::<T> as fn(&mut VecDeque<T>, &[T]));
    bb(dq_ext_dq::<T> as fn(&mut VecDeque<T>, &VecDeque<T>));
}
#[inline(never)]
pub fn run_all(_n: usize) {
    pin::<F56>();
}
