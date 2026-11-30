#![forbid(unsafe_code)]
//! VecDeque<T> instantiations of unmodified rustc 1.95.0 `alloc::collections::vec_deque`
//! generics; element types are primitive arrays of a given (size, align).
use core::hint::black_box;
use std::collections::VecDeque;

#[inline(never)]
pub fn vd<T: Copy + 'static>() {
    black_box(VecDeque::<T>::insert as fn(&mut VecDeque<T>, usize, T));
    black_box(VecDeque::<T>::remove as fn(&mut VecDeque<T>, usize) -> Option<T>);
    black_box(VecDeque::<T>::push_back as fn(&mut VecDeque<T>, T));
    black_box(VecDeque::<T>::push_front as fn(&mut VecDeque<T>, T));
    black_box(VecDeque::<T>::pop_back as fn(&mut VecDeque<T>) -> Option<T>);
    black_box(VecDeque::<T>::pop_front as fn(&mut VecDeque<T>) -> Option<T>);
    black_box(VecDeque::<T>::swap_remove_back as fn(&mut VecDeque<T>, usize) -> Option<T>);
    black_box(VecDeque::<T>::swap_remove_front as fn(&mut VecDeque<T>, usize) -> Option<T>);
    black_box(VecDeque::<T>::make_contiguous as fn(&mut VecDeque<T>) -> &mut [T]);
    black_box(VecDeque::<T>::rotate_left as fn(&mut VecDeque<T>, usize));
    black_box(VecDeque::<T>::rotate_right as fn(&mut VecDeque<T>, usize));
    black_box(VecDeque::<T>::split_off as fn(&mut VecDeque<T>, usize) -> VecDeque<T>);
    black_box(VecDeque::<T>::append as fn(&mut VecDeque<T>, &mut VecDeque<T>));
    black_box(VecDeque::<T>::reserve as fn(&mut VecDeque<T>, usize));
    black_box(VecDeque::<T>::truncate as fn(&mut VecDeque<T>, usize));
    black_box(VecDeque::<T>::shrink_to_fit as fn(&mut VecDeque<T>));
    black_box(<VecDeque<T> as Clone>::clone as fn(&VecDeque<T>) -> VecDeque<T>);
    black_box(<VecDeque<T> as From<Vec<T>>>::from as fn(Vec<T>) -> VecDeque<T>);
    black_box(<Vec<T> as From<VecDeque<T>>>::from as fn(VecDeque<T>) -> Vec<T>);
    black_box(<VecDeque<T> as Extend<T>>::extend::<Vec<T>> as fn(&mut VecDeque<T>, Vec<T>));
    black_box(<VecDeque<T> as Extend<&'static T>>::extend::<&'static [T]> as fn(&mut VecDeque<T>, &'static [T]));
}

pub struct Dv<T>(pub T);
impl<T> Drop for Dv<T> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&self.0);
    }
}

#[inline(never)]
pub fn vd_drop<T: 'static>() {
    black_box(VecDeque::<Dv<T>>::insert as fn(&mut VecDeque<Dv<T>>, usize, Dv<T>));
    black_box(VecDeque::<Dv<T>>::remove as fn(&mut VecDeque<Dv<T>>, usize) -> Option<Dv<T>>);
    black_box(VecDeque::<Dv<T>>::push_back as fn(&mut VecDeque<Dv<T>>, Dv<T>));
    black_box(VecDeque::<Dv<T>>::push_front as fn(&mut VecDeque<Dv<T>>, Dv<T>));
    black_box(VecDeque::<Dv<T>>::pop_front as fn(&mut VecDeque<Dv<T>>) -> Option<Dv<T>>);
    black_box(VecDeque::<Dv<T>>::truncate as fn(&mut VecDeque<Dv<T>>, usize));
    black_box(VecDeque::<Dv<T>>::clear as fn(&mut VecDeque<Dv<T>>));
    black_box(core::ptr::drop_in_place::<VecDeque<Dv<T>>> as unsafe fn(*mut VecDeque<Dv<T>>));
}

/// Second call sites for the `*_mut` helpers behind insert/push_* so that
/// rustc keeps `VecDeque::insert_mut` etc. out of line as in node #115.
#[inline(never)]
pub fn vd_calls<T: Copy + 'static>(d: &mut VecDeque<T>, i: usize, v: T) {
    d.insert(i, v);
    d.push_back(v);
    d.push_front(v);
}
