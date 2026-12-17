#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Pins rustc 1.95.0 sysroot generics over std element types only (no harness types),
//! so every instantiated body is sysroot code: slice sorts compare with `T::lt`, and
//! VecDeque methods move elements by size and alignment.

use std::collections::VecDeque;
use std::hint::black_box;

/// `[T]::sort` (driftsort, stable quicksort) and `[T]::sort_unstable` (ipnsort) with `T::lt`.
#[inline(never)]
pub fn pin_sort<T: Ord + 'static>() {
    black_box(<[T]>::sort as fn(&mut [T]));
    black_box(<[T]>::sort_unstable as fn(&mut [T]));
}

/// A sort called from a function, as most #115 call sites do.
#[inline(never)]
pub fn call_sort<T: Ord>(v: &mut Vec<T>) {
    v.sort();
}

#[inline(never)]
pub fn call_sort_unstable<T: Ord>(v: &mut Vec<T>) {
    v.sort_unstable();
}

#[inline(never)]
pub fn deque_insert<T>(d: &mut VecDeque<T>, i: usize, x: T) {
    d.insert(i, x);
}

#[inline(never)]
pub fn deque_swap<T>(d: &mut VecDeque<T>, i: usize, j: usize) {
    d.swap(i, j);
}

#[inline(never)]
pub fn deque_eq<T: PartialEq>(a: &VecDeque<T>, b: &VecDeque<T>) -> bool {
    a == b
}

#[inline(never)]
pub fn deque_extend_slice<T: Clone>(d: &mut VecDeque<T>, s: &[T]) {
    d.extend(s.iter().cloned());
}

#[inline(never)]
pub fn deque_extend_vec<T>(d: &mut VecDeque<T>, v: Vec<T>) {
    d.extend(v);
}

/// Instantiate the deque generics for one element type.
#[inline(never)]
pub fn pin_deque<T: Clone + PartialEq + 'static>() {
    black_box(deque_insert::<T> as fn(&mut VecDeque<T>, usize, T));
    black_box(VecDeque::<T>::insert as fn(&mut VecDeque<T>, usize, T));
    black_box(deque_swap::<T> as fn(&mut VecDeque<T>, usize, usize));
    black_box(deque_eq::<T> as fn(&VecDeque<T>, &VecDeque<T>) -> bool);
    black_box(deque_extend_slice::<T> as fn(&mut VecDeque<T>, &[T]));
    black_box(deque_extend_vec::<T> as fn(&mut VecDeque<T>, Vec<T>));
}

/// Drop-bearing deque elements: a String or Vec<u64> beside N words, in both field orders.
/// #115's deques hold types with destructors, whose unwind paths drop the element.
#[derive(Clone, PartialEq)]
pub struct SW<const N: usize>(pub String, pub [u64; N]);
#[derive(Clone, PartialEq)]
pub struct WS<const N: usize>(pub [u64; N], pub String);
#[derive(Clone, PartialEq)]
pub struct VW<const N: usize>(pub Vec<u64>, pub [u64; N]);
#[derive(Clone, PartialEq)]
pub struct WV<const N: usize>(pub [u64; N], pub Vec<u64>);

/// Instantiate the sorts for one element type.
#[inline(never)]
pub fn pin_sorts<T: Ord + 'static>() {
    pin_sort::<T>();
    black_box(call_sort::<T> as fn(&mut Vec<T>));
    black_box(call_sort_unstable::<T> as fn(&mut Vec<T>));
}

pub fn run_all(n: usize) -> usize {
    let mut v: Vec<u64> = (0..n as u64).rev().collect();
    call_sort(&mut v);
// CALLS
    v.len()
}
