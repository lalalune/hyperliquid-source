#![forbid(unsafe_code)]
#![allow(dead_code)]
use core::cmp::Reverse;
use core::hint::black_box;
use std::collections::{BinaryHeap, VecDeque};

pub struct Dn<T>(pub T);
impl<T> Drop for Dn<T> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&self.0);
    }
}

#[inline(never)]
fn sort_key0<K: Ord + Copy + 'static, P: 'static>() {
    black_box((|s: &mut [(K, P)]| s.sort_by(|a, b| a.0.cmp(&b.0))) as fn(&mut [(K, P)]));
    black_box((|s: &mut [(K, P)]| s.sort_by(|a, b| b.0.cmp(&a.0))) as fn(&mut [(K, P)]));
    black_box((|s: &mut [(K, P)]| s.sort_unstable_by(|a, b| a.0.cmp(&b.0))) as fn(&mut [(K, P)]));
    black_box((|s: &mut [(K, P)]| s.sort_unstable_by(|a, b| b.0.cmp(&a.0))) as fn(&mut [(K, P)]));
}

#[inline(never)]
fn sort_f64_key0<P: 'static>() {
    black_box((|s: &mut [(f64, P)]| s.sort_by(|a, b| a.0.total_cmp(&b.0))) as fn(&mut [(f64, P)]));
    black_box((|s: &mut [(f64, P)]| s.sort_by(|a, b| b.0.total_cmp(&a.0))) as fn(&mut [(f64, P)]));
    black_box((|s: &mut [(f64, P)]| s.sort_unstable_by(|a, b| a.0.total_cmp(&b.0))) as fn(&mut [(f64, P)]));
    black_box((|s: &mut [(f64, P)]| s.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap())) as fn(&mut [(f64, P)]));
}

#[inline(never)]
fn sort_key1<P: 'static, K: Ord + Copy + 'static>() {
    black_box((|s: &mut [(P, K)]| s.sort_by(|a, b| a.1.cmp(&b.1))) as fn(&mut [(P, K)]));
    black_box((|s: &mut [(P, K)]| s.sort_by(|a, b| b.1.cmp(&a.1))) as fn(&mut [(P, K)]));
    black_box((|s: &mut [(P, K)]| s.sort_unstable_by(|a, b| a.1.cmp(&b.1))) as fn(&mut [(P, K)]));
}

#[inline(never)]
fn sort_ref_key0<K: Ord + 'static, P: 'static>() {
    black_box((|s: &mut [(K, P)]| s.sort_by(|a, b| a.0.cmp(&b.0))) as fn(&mut [(K, P)]));
    black_box((|s: &mut [(K, P)]| s.sort_by(|a, b| b.0.cmp(&a.0))) as fn(&mut [(K, P)]));
    black_box((|s: &mut [(K, P)]| s.sort_unstable_by(|a, b| a.0.cmp(&b.0))) as fn(&mut [(K, P)]));
}

#[inline(never)]
fn heap_ops<T: Ord + 'static>() {
    black_box(BinaryHeap::<T>::push as fn(&mut BinaryHeap<T>, T));
    black_box(BinaryHeap::<T>::pop as fn(&mut BinaryHeap<T>) -> Option<T>);
    black_box(<BinaryHeap<T> as From<Vec<T>>>::from as fn(Vec<T>) -> BinaryHeap<T>);
    black_box(BinaryHeap::<T>::into_sorted_vec as fn(BinaryHeap<T>) -> Vec<T>);
}

#[inline(never)]
fn vdq_std_clone<T: Clone + 'static>() {
    black_box(<VecDeque<T> as Clone>::clone as fn(&VecDeque<T>) -> VecDeque<T>);
    black_box(VecDeque::<T>::make_contiguous as fn(&mut VecDeque<T>) -> &mut [T]);
    black_box(VecDeque::<T>::rotate_left as fn(&mut VecDeque<T>, usize));
    black_box(VecDeque::<T>::rotate_right as fn(&mut VecDeque<T>, usize));
    black_box(VecDeque::<T>::split_off as fn(&mut VecDeque<T>, usize) -> VecDeque<T>);
    black_box(VecDeque::<T>::append as fn(&mut VecDeque<T>, &mut VecDeque<T>));
    black_box(VecDeque::<T>::shrink_to_fit as fn(&mut VecDeque<T>));
}


#[inline(never)]
fn sort_ord_drop<T: Ord + 'static>() {
    black_box(<[T]>::sort as fn(&mut [T]));
    black_box(<[T]>::sort_unstable as fn(&mut [T]));
}

pub fn run_all() {
    sort_ord_drop::<Box<u8>>();
    sort_ord_drop::<String>();
    sort_ord_drop::<(Box<u8>, [u64; 1])>();
    sort_ord_drop::<(Box<u8>, [u64; 2])>();
    sort_ord_drop::<(Box<u8>, [u64; 3])>();
    sort_ord_drop::<(Box<u8>, [u64; 4])>();
    sort_ord_drop::<(Box<u8>, [u64; 5])>();
    sort_ord_drop::<(Box<u8>, [u64; 6])>();
    sort_ord_drop::<(Box<u8>, [u64; 7])>();
    sort_ord_drop::<(Box<u8>, [u64; 8])>();
    sort_ord_drop::<(Box<u8>, [u64; 9])>();
    sort_ord_drop::<(Box<u8>, [u64; 10])>();
    sort_ord_drop::<(Box<u8>, [u64; 11])>();
    sort_ord_drop::<(Box<u8>, [u64; 12])>();
    sort_ord_drop::<(Box<u8>, [u64; 13])>();
    sort_ord_drop::<(Box<u8>, [u64; 14])>();
    sort_ord_drop::<(Box<u8>, [u64; 15])>();
    sort_ord_drop::<(Box<u8>, [u64; 16])>();
    sort_ord_drop::<(Box<u8>, [u64; 17])>();
    sort_ord_drop::<(Box<u8>, [u64; 18])>();
    sort_ord_drop::<(Box<u8>, [u64; 19])>();
    sort_ord_drop::<(Box<u8>, [u64; 20])>();
    sort_ord_drop::<(Box<u8>, [u64; 21])>();
    sort_ord_drop::<(Box<u8>, [u64; 22])>();
    sort_ord_drop::<(Box<u8>, [u64; 23])>();
    sort_ord_drop::<(Box<u128>, [u128; 1])>();
    sort_ord_drop::<(Box<u128>, [u128; 2])>();
    sort_ord_drop::<(Box<u128>, [u128; 3])>();
    sort_ord_drop::<(Box<u128>, [u128; 4])>();
    sort_ord_drop::<(Box<u128>, [u128; 5])>();
    sort_ord_drop::<(Box<u128>, [u128; 6])>();
    sort_ord_drop::<(Box<u128>, [u128; 7])>();
    sort_ord_drop::<(Box<u128>, [u128; 8])>();
    sort_ord_drop::<(Box<u128>, [u128; 9])>();
    sort_ord_drop::<(Box<u128>, [u128; 10])>();
    sort_ord_drop::<(Box<u128>, [u128; 11])>();
    sort_ord_drop::<(Box<u128>, [u128; 12])>();
    sort_ord_drop::<(Box<u128>, [u128; 13])>();
    sort_ord_drop::<(Box<u128>, [u128; 14])>();
    sort_ord_drop::<(Box<u128>, [u128; 15])>();

    sort_key0::<i8, ()>();
    sort_key0::<i8, u8>();
    sort_key0::<i8, u32>();
    sort_key0::<i8, u64>();
    sort_key0::<i8, [u64; 2]>();
    sort_key0::<i8, [u64; 3]>();
    sort_key0::<i8, [u64; 4]>();
    sort_key0::<i8, [u64; 6]>();
    sort_key0::<i8, [u64; 8]>();
    sort_key0::<i8, String>();
    sort_key0::<i8, Dn<u64>>();
    sort_key0::<i8, Dn<[u64; 2]>>();
    sort_key0::<i16, ()>();
    sort_key0::<i16, u8>();
    sort_key0::<i16, u32>();
    sort_key0::<i16, u64>();
    sort_key0::<i16, [u64; 2]>();
    sort_key0::<i16, [u64; 3]>();
    sort_key0::<i16, [u64; 4]>();
    sort_key0::<i16, [u64; 6]>();
    sort_key0::<i16, [u64; 8]>();
    sort_key0::<i16, String>();
    sort_key0::<i16, Dn<u64>>();
    sort_key0::<i16, Dn<[u64; 2]>>();
    sort_key0::<i32, ()>();
    sort_key0::<i32, u8>();
    sort_key0::<i32, u32>();
    sort_key0::<i32, u64>();
    sort_key0::<i32, [u64; 2]>();
    sort_key0::<i32, [u64; 3]>();
    sort_key0::<i32, [u64; 4]>();
    sort_key0::<i32, [u64; 6]>();
    sort_key0::<i32, [u64; 8]>();
    sort_key0::<i32, String>();
    sort_key0::<i32, Dn<u64>>();
    sort_key0::<i32, Dn<[u64; 2]>>();
    sort_key0::<i128, ()>();
    sort_key0::<i128, u8>();
    sort_key0::<i128, u32>();
    sort_key0::<i128, u64>();
    sort_key0::<i128, [u64; 2]>();
    sort_key0::<i128, [u64; 3]>();
    sort_key0::<i128, [u64; 4]>();
    sort_key0::<i128, [u64; 6]>();
    sort_key0::<i128, [u64; 8]>();
    sort_key0::<i128, String>();
    sort_key0::<i128, Dn<u64>>();
    sort_key0::<i128, Dn<[u64; 2]>>();
    sort_key0::<(u32, u32), ()>();
    sort_key0::<(u32, u32), u8>();
    sort_key0::<(u32, u32), u32>();
    sort_key0::<(u32, u32), u64>();
    sort_key0::<(u32, u32), [u64; 2]>();
    sort_key0::<(u32, u32), [u64; 3]>();
    sort_key0::<(u32, u32), [u64; 4]>();
    sort_key0::<(u32, u32), [u64; 6]>();
    sort_key0::<(u32, u32), [u64; 8]>();
    sort_key0::<(u32, u32), String>();
    sort_key0::<(u32, u32), Dn<u64>>();
    sort_key0::<(u32, u32), Dn<[u64; 2]>>();
    sort_key0::<(u32, u64), ()>();
    sort_key0::<(u32, u64), u8>();
    sort_key0::<(u32, u64), u32>();
    sort_key0::<(u32, u64), u64>();
    sort_key0::<(u32, u64), [u64; 2]>();
    sort_key0::<(u32, u64), [u64; 3]>();
    sort_key0::<(u32, u64), [u64; 4]>();
    sort_key0::<(u32, u64), [u64; 6]>();
    sort_key0::<(u32, u64), [u64; 8]>();
    sort_key0::<(u32, u64), String>();
    sort_key0::<(u32, u64), Dn<u64>>();
    sort_key0::<(u32, u64), Dn<[u64; 2]>>();
    sort_key0::<(u64, u32), ()>();
    sort_key0::<(u64, u32), u8>();
    sort_key0::<(u64, u32), u32>();
    sort_key0::<(u64, u32), u64>();
    sort_key0::<(u64, u32), [u64; 2]>();
    sort_key0::<(u64, u32), [u64; 3]>();
    sort_key0::<(u64, u32), [u64; 4]>();
    sort_key0::<(u64, u32), [u64; 6]>();
    sort_key0::<(u64, u32), [u64; 8]>();
    sort_key0::<(u64, u32), String>();
    sort_key0::<(u64, u32), Dn<u64>>();
    sort_key0::<(u64, u32), Dn<[u64; 2]>>();
    sort_key0::<(u64, i64), ()>();
    sort_key0::<(u64, i64), u8>();
    sort_key0::<(u64, i64), u32>();
    sort_key0::<(u64, i64), u64>();
    sort_key0::<(u64, i64), [u64; 2]>();
    sort_key0::<(u64, i64), [u64; 3]>();
    sort_key0::<(u64, i64), [u64; 4]>();
    sort_key0::<(u64, i64), [u64; 6]>();
    sort_key0::<(u64, i64), [u64; 8]>();
    sort_key0::<(u64, i64), String>();
    sort_key0::<(u64, i64), Dn<u64>>();
    sort_key0::<(u64, i64), Dn<[u64; 2]>>();
    sort_key0::<Option<u64>, ()>();
    sort_key0::<Option<u64>, u8>();
    sort_key0::<Option<u64>, u32>();
    sort_key0::<Option<u64>, u64>();
    sort_key0::<Option<u64>, [u64; 2]>();
    sort_key0::<Option<u64>, [u64; 3]>();
    sort_key0::<Option<u64>, [u64; 4]>();
    sort_key0::<Option<u64>, [u64; 6]>();
    sort_key0::<Option<u64>, [u64; 8]>();
    sort_key0::<Option<u64>, String>();
    sort_key0::<Option<u64>, Dn<u64>>();
    sort_key0::<Option<u64>, Dn<[u64; 2]>>();
    sort_key0::<Option<u32>, ()>();
    sort_key0::<Option<u32>, u8>();
    sort_key0::<Option<u32>, u32>();
    sort_key0::<Option<u32>, u64>();
    sort_key0::<Option<u32>, [u64; 2]>();
    sort_key0::<Option<u32>, [u64; 3]>();
    sort_key0::<Option<u32>, [u64; 4]>();
    sort_key0::<Option<u32>, [u64; 6]>();
    sort_key0::<Option<u32>, [u64; 8]>();
    sort_key0::<Option<u32>, String>();
    sort_key0::<Option<u32>, Dn<u64>>();
    sort_key0::<Option<u32>, Dn<[u64; 2]>>();
    sort_f64_key0::<()>();
    sort_f64_key0::<u8>();
    sort_f64_key0::<u32>();
    sort_f64_key0::<u64>();
    sort_f64_key0::<[u64; 2]>();
    sort_f64_key0::<[u64; 3]>();
    sort_f64_key0::<[u64; 4]>();
    sort_f64_key0::<[u64; 5]>();
    sort_f64_key0::<[u64; 6]>();
    sort_f64_key0::<[u64; 8]>();
    sort_f64_key0::<[u8; 20]>();
    sort_f64_key0::<[u8; 32]>();
    sort_f64_key0::<String>();
    sort_f64_key0::<Dn<u64>>();
    sort_f64_key0::<Dn<[u64; 2]>>();
    sort_f64_key0::<Dn<[u64; 3]>>();
    sort_ref_key0::<&'static str, ()>();
    sort_ref_key0::<&'static str, u32>();
    sort_ref_key0::<&'static str, u64>();
    sort_ref_key0::<&'static str, [u64; 2]>();
    sort_ref_key0::<&'static str, [u64; 3]>();
    sort_ref_key0::<&'static str, [u64; 4]>();
    sort_ref_key0::<&'static str, String>();
    sort_ref_key0::<&'static [u8], ()>();
    sort_ref_key0::<&'static [u8], u32>();
    sort_ref_key0::<&'static [u8], u64>();
    sort_ref_key0::<&'static [u8], [u64; 2]>();
    sort_ref_key0::<&'static [u8], [u64; 3]>();
    sort_ref_key0::<&'static [u8], [u64; 4]>();
    sort_ref_key0::<&'static [u8], String>();
    sort_key1::<[u64; 5], i32>();
    sort_key1::<[u64; 6], i32>();
    sort_key1::<[u64; 7], i32>();
    sort_key1::<[u64; 8], i32>();
    sort_key1::<[u32; 3], i32>();
    sort_key1::<[u32; 5], i32>();
    sort_key1::<[u8; 21], i32>();
    sort_key1::<[u64; 5], u64>();
    sort_key1::<[u64; 6], u64>();
    sort_key1::<[u64; 7], u64>();
    sort_key1::<[u64; 8], u64>();
    sort_key1::<[u32; 3], u64>();
    sort_key1::<[u32; 5], u64>();
    sort_key1::<[u8; 21], u64>();
    sort_key1::<[u64; 5], i64>();
    sort_key1::<[u64; 6], i64>();
    sort_key1::<[u64; 7], i64>();
    sort_key1::<[u64; 8], i64>();
    sort_key1::<[u32; 3], i64>();
    sort_key1::<[u32; 5], i64>();
    sort_key1::<[u8; 21], i64>();
    sort_key1::<[u64; 5], u32>();
    sort_key1::<[u64; 6], u32>();
    sort_key1::<[u64; 7], u32>();
    sort_key1::<[u64; 8], u32>();
    sort_key1::<[u32; 3], u32>();
    sort_key1::<[u32; 5], u32>();
    sort_key1::<[u8; 21], u32>();
    heap_ops::<u32>();
    heap_ops::<u64>();
    heap_ops::<i64>();
    heap_ops::<u128>();
    heap_ops::<(u64, u64)>();
    heap_ops::<(u64, u32)>();
    heap_ops::<(u64, [u64; 2])>();
    heap_ops::<(u64, [u64; 3])>();
    heap_ops::<(u64, [u64; 4])>();
    heap_ops::<Reverse<u64>>();
    heap_ops::<Reverse<(u64, u64)>>();
    heap_ops::<Reverse<(u64, [u64; 2])>>();
    heap_ops::<Reverse<(u64, [u64; 3])>>();
    heap_ops::<String>();
    vdq_std_clone::<String>();
    vdq_std_clone::<Vec<u8>>();
    vdq_std_clone::<(u64, String)>();
    vdq_std_clone::<(u64, Vec<u8>)>();
    vdq_std_clone::<(String, u64)>();
    vdq_std_clone::<(String, String)>();
    vdq_std_clone::<(u32, String)>();
    vdq_std_clone::<(u64, u64, String)>();
    vdq_std_clone::<(Box<u8>, u64)>();
    vdq_std_clone::<(Box<u8>, [u64; 2])>();
    vdq_std_clone::<(Box<u8>, [u64; 3])>();
    vdq_std_clone::<(Box<u8>, [u64; 4])>();
    vdq_std_clone::<(Box<u8>, [u64; 5])>();
    vdq_std_clone::<(Box<u8>, [u64; 6])>();
    vdq_std_clone::<(Box<u8>, [u64; 8])>();
    vdq_std_clone::<(Box<u8>, [u64; 10])>();
    vdq_std_clone::<(Box<u8>, [u64; 12])>();
    vdq_std_clone::<(String, [u64; 2])>();
    vdq_std_clone::<(String, [u64; 3])>();
    vdq_std_clone::<(String, [u64; 4])>();
    vdq_std_clone::<(String, [u64; 6])>();
    vdq_std_clone::<(String, [u64; 8])>();
}
