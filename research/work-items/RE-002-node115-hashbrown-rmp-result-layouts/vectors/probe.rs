#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Failure = rmp_serde::decode::Error;

fn retain<T>() {
    std::hint::black_box(std::ptr::drop_in_place::<Result<T, Failure>> as unsafe fn(_));
}


use std::collections::VecDeque;

#[repr(C)]
struct Record<T, const N: usize> {
    attrs: [u64; N],
    items: Vec<T>,
}

fn vectors<T>() {
    retain::<Vec<T>>();
    retain::<VecDeque<T>>();
    retain::<Record<T, 0>>();
    retain::<Record<T, 1>>();
    retain::<Record<T, 2>>();
    retain::<Record<T, 3>>();
    retain::<Record<T, 4>>();
    retain::<Record<T, 5>>();
    retain::<Record<T, 6>>();
    retain::<Record<T, 7>>();
}

#[inline(never)]
fn erase<T: std::error::Error + 'static>(v: &T) -> &dyn std::error::Error { v }

fn main() {
    #[cfg(io)]
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(_));
    #[cfg(rmp)]
    std::hint::black_box(erase::<Failure> as fn(&Failure) -> &dyn std::error::Error);
    #[cfg(vec)]
    std::hint::black_box(std::mem::drop as fn(Vec<std::io::Error>));
    vectors::<[u64; 1]>();
    vectors::<[u64; 2]>();
    vectors::<[u64; 3]>();
    vectors::<[u64; 4]>();
    vectors::<[u64; 5]>();
    vectors::<[u64; 6]>();
    vectors::<[u64; 7]>();
    vectors::<[u64; 8]>();
    vectors::<[u64; 9]>();
    vectors::<[u64; 10]>();
    vectors::<[u64; 11]>();
    vectors::<[u64; 12]>();
    vectors::<[u64; 13]>();
    vectors::<[u64; 14]>();
    vectors::<[u64; 15]>();
    vectors::<[u64; 16]>();
    vectors::<[u64; 17]>();
    vectors::<[u64; 18]>();
    vectors::<[u64; 19]>();
    vectors::<[u64; 20]>();
    vectors::<[u64; 21]>();
    vectors::<u8>();
    vectors::<u16>();
    vectors::<u32>();
    vectors::<[u8; 20]>();
    vectors::<String>();
    retain::<String>();
    retain::<[String; 2]>();
    retain::<[VecDeque<u8>; 2]>();
    retain::<(String, VecDeque<u8>)>();
    retain::<(String, Vec<u8>)>();
    retain::<(String, Vec<u64>)>();
    retain::<(String, Vec<[u8; 20]>)>();
}

