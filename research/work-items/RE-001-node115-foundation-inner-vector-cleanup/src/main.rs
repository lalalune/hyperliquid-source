// SPDX-License-Identifier: MIT
// Layout probe adapted from RE-001-node115-foundation-vec-drop-variants.
#![forbid(unsafe_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::{hint::black_box, ptr::drop_in_place};
#[repr(C)]
struct Record<const N: usize> {
    meta: [u64; 2],
    payload: Payload<N>,
}
struct Payload<const N: usize>([u64; N]);
impl<const N: usize> Drop for Payload<N> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self).0[N - 1] == 7 {
            panic!("probe")
        }
    }
}
fn keep<T>() {
    black_box(drop_in_place::<Vec<T>> as *const ());
    black_box(std::mem::drop::<Vec<T>> as *const ());
    black_box(drop_in_place::<T> as *const ());
}
fn main() {
    keep::<([u64; 2], Vec<Record<39>>)>();
    keep::<([u8; 20], Vec<Record<42>>)>();
}
