#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(deque)] use std::collections::VecDeque;
#[cfg(arc)] use std::sync::Arc;
use std::hint::black_box;

#[repr(C)]
struct Cell<T, const P: usize, const Q: usize>([u64; P], T, [u64; Q]);

fn retain<T>() {
    black_box(std::ptr::drop_in_place::<T> as unsafe fn(_));
}
fn cell<T>() {
    retain::<Vec<T>>();
    #[cfg(arc)]
    retain::<Arc<Vec<T>>>();
    #[cfg(deque)]
    retain::<VecDeque<T>>();
    #[cfg(shared)]
    retain::<(Vec<T>, Vec<T>)>();
    #[cfg(shared)]
    black_box(std::mem::drop as fn(Vec<T>));
}

fn grid<const P: usize, const Q: usize>() {
    cell::<Cell<String, P, Q>>();
    cell::<Cell<Option<String>, P, Q>>();
    cell::<Cell<Vec<[u64; 9]>, P, Q>>();
    cell::<Cell<Option<Vec<[u64; 2]>>, P, Q>>();
    cell::<Cell<Vec<[u64; 3]>, P, Q>>();
}

fn main() {
    cell::<(String, Option<String>)>();
    cell::<(Option<String>, Option<String>)>();
    cell::<(String, String)>();
    cell::<(String, [u64; 2], Option<String>, u64)>();
    cell::<Cell<(String, Option<String>), 0, 3>>();
    cell::<(String, Cell<Option<String>, 2, 1>)>();
    grid::<0, 0>();
    grid::<0, 1>();
    grid::<0, 2>();
    grid::<0, 3>();
    grid::<0, 4>();
    grid::<0, 5>();
    grid::<0, 7>();
    grid::<0, 9>();
    grid::<0, 10>();
    grid::<0, 11>();
    grid::<1, 0>();
    grid::<1, 1>();
    grid::<1, 2>();
    grid::<1, 3>();
    grid::<1, 4>();
    grid::<1, 6>();
    grid::<1, 8>();
    grid::<1, 9>();
    grid::<1, 10>();
    grid::<2, 0>();
    grid::<2, 1>();
    grid::<2, 2>();
    grid::<2, 3>();
    grid::<2, 5>();
    grid::<2, 7>();
    grid::<2, 8>();
    grid::<2, 9>();
    grid::<2, 11>();
    grid::<3, 0>();
    grid::<3, 1>();
    grid::<3, 2>();
    grid::<3, 4>();
    grid::<3, 6>();
    grid::<3, 7>();
    grid::<3, 8>();
    grid::<3, 10>();
    grid::<3, 11>();
    grid::<4, 0>();
    grid::<4, 1>();
    grid::<4, 3>();
    grid::<4, 5>();
    grid::<4, 6>();
    grid::<4, 7>();
    grid::<4, 9>();
    grid::<4, 10>();
    grid::<4, 11>();
    grid::<5, 0>();
    grid::<5, 2>();
    grid::<5, 4>();
    grid::<5, 5>();
    grid::<5, 6>();
    grid::<5, 8>();
    grid::<5, 9>();
    grid::<5, 10>();
    grid::<11, 0>();
    grid::<11, 2>();
    grid::<11, 3>();
    grid::<11, 4>();
}
