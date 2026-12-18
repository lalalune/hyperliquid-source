#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box;
use std::sync::Arc;
use std::collections::{LinkedList, VecDeque, BTreeMap};

#[repr(C)]
#[derive(Clone)]
struct Cell<T, const P: usize, const Q: usize>([u64; P], T, [u64; Q]);

fn retain<T>() {
    black_box(std::ptr::drop_in_place::<T> as unsafe fn(_));
}

fn copies<T: Clone>() {
    black_box(Vec::<T>::clone as fn(&Vec<T>) -> Vec<T>);
    #[cfg(extra)]
    black_box(Vec::<T>::clone_from as fn(&mut Vec<T>, &Vec<T>));
    #[cfg(arc)]
    black_box(Arc::make_mut as fn(&mut Arc<Vec<T>>) -> &mut Vec<T>);
}

fn by_key<const N: usize>(v: &mut [[u128; N]]) {
    v.sort_by_key(|a| a[0] as u64)
}

fn stable<const N: usize>() {
    black_box(by_key::<N> as fn(_));
    #[cfg(extra)]
    black_box(<[[u128; N]]>::sort as fn(_));
}

fn buffers<T>() {
    black_box(Vec::<T>::push as fn(_, _));
    black_box(Vec::<T>::reserve as fn(_, _));
    black_box(Vec::<T>::reserve_exact as fn(_, _));
    #[cfg(extra)]
    black_box(Vec::<T>::try_reserve as fn(_, _) -> _);
}

fn list<T>() {
    retain::<LinkedList<T>>();
    black_box(LinkedList::<T>::push_back as fn(_, _));
    #[cfg(extra)]
    black_box(LinkedList::<T>::push_front as fn(_, _));
}

fn complex<T>() {
    retain::<Arc<Cell<T, 0, 23>>>();
    retain::<VecDeque<Cell<T, 5, 4>>>();
    retain::<std::iter::Map<std::vec::IntoIter<Cell<T, 5, 4>>, fn(Cell<T, 5, 4>) -> ()>>();
    #[cfg(arc)]
    retain::<Arc<VecDeque<Cell<T, 5, 4>>>>();
}

fn main() {
    copies::<[u8; 32]>();
    copies::<[u64; 4]>();
    copies::<[u8; 4]>();
    copies::<u32>();
    copies::<Vec<u8>>();
    copies::<String>();
    copies::<Vec<[u8; 4]>>();
    stable::<22>();
    stable::<24>();
    #[cfg(extra)]
    stable::<36>();
    buffers::<[u64; 8]>();
    buffers::<[u64; 2]>();
    buffers::<[u8; 64]>();
    list::<Vec<[u8; 20]>>();
    list::<Vec<[u32; 5]>>();
    list::<Vec<Cell<Vec<[u64; 2]>, 3, 0>>>();
    list::<Vec<Cell<Vec<[u8; 16]>, 3, 0>>>();
    complex::<Vec<Vec<String>>>();
    complex::<Vec<Arc<String>>>();
    complex::<BTreeMap<String, String>>();
}
