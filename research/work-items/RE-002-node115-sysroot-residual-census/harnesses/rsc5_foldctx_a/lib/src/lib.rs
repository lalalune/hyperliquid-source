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
pub fn pin<T: Clone + 'static>() {
    bb(dq_ext::<T> as fn(&mut VecDeque<T>, &VecDeque<T>));
}
#[inline(never)]
pub fn run_all(_n: usize) {
    pin::<((u64, [u64; 2]), (NonZeroU64, [u32; 3]))>();
    pin::<(([u8; 32], [u8; 32]), ([u8; 20], [u64; 2]))>();
    pin::<([u8; 20], (NonZeroU64, NonZeroU64))>();
    pin::<(NonZeroU64, [u64; 2], f64, u64, [u32; 3])>();
    pin::<(char, (Option<NonZeroU64>, Option<bool>))>();
    pin::<([u32; 2], (u32, u64))>();
    pin::<((u64, [u64; 2], u64), [u32; 3])>();
}
