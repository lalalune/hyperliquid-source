#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box;
use std::collections::btree_map::OccupiedEntry;

fn retain<K: Ord + 'static, V: 'static>() {
    black_box(OccupiedEntry::remove_entry as fn(OccupiedEntry<'static, K, V>) -> (K, V));
    #[cfg(extra)]
    black_box(OccupiedEntry::remove as fn(OccupiedEntry<'static, K, V>) -> V);
}

fn widths<const N: usize, const M: usize>() {
    retain::<[u64; N], (Vec<bytes::Bytes>,[u64; M])>();
    retain::<(Vec<bytes::Bytes>,[u64; M]),[u64; N]>();
}

#[repr(C)]
struct Holder<const N: usize, const M: usize>([u64; N], Vec<bytes::Bytes>, [u64; M]);

fn main() {
    retain::<(Vec<bytes::Bytes>, [u64; 31]), ()>();
    retain::<(), (Vec<bytes::Bytes>, [u64; 31])>();
    retain::<[u64; 4],Holder<0,8>>();
    retain::<[u64; 4],Holder<2,6>>();
    retain::<[u64; 4],Holder<6,2>>();
    retain::<[u64; 4],Holder<4,4>>();
    retain::<[u64; 4], Holder<8,0>>();
    retain::<[u64; 11], Holder<1,0>>();
    retain::<[u64; 11], Holder<0,1>>();
    widths::<8, 6>();
    widths::<9, 5>();
    widths::<4, 44>();
    widths::<47, 1>();
    widths::<4, 8>();
    widths::<11, 1>();
    widths::<4, 27>();
    widths::<16, 15>();
    widths::<2, 29>();
    widths::<18, 13>();
    widths::<12, 19>();
    widths::<10, 21>();
    retain::<[u64; 34], ()>();
    retain::<[u64; 17], [u64;17]>();
    retain::<u64, (Vec<bytes::Bytes>,[u64;30])>();
}
