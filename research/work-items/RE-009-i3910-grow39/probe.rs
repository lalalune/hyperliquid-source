#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::VecDeque;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod marker;
type Big = [u64; 125];
type Rows = Vec<([u8; 20], Vec<[u64; 2]>)>;

fn main() {
    black_box(VecDeque::<Big>::insert as fn(&mut _, usize, _));
    black_box(VecDeque::<u8>::insert as fn(&mut _, usize, _));
    black_box(VecDeque::<[u64; 124]>::insert as fn(&mut _, usize, _));
    black_box(VecDeque::<[u8; 1000]>::insert as fn(&mut _, usize, _));
    black_box(VecDeque::<[u16; 500]>::insert as fn(&mut _, usize, _));
    black_box(VecDeque::<[u32; 250]>::insert as fn(&mut _, usize, _));
    black_box(VecDeque::<[u128; 62]>::insert as fn(&mut _, usize, _));
    black_box(VecDeque::<[u16; 2048]>::insert as fn(&mut _, usize, _));
    black_box(VecDeque::<Big>::try_reserve as fn(&mut _, _) -> _);
    black_box(std::ptr::drop_in_place::<Rows> as *const ());
    black_box(<&marker::Marker as std::fmt::Debug>::fmt as *const ());
}
