#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box;

#[repr(C)]
struct Record<T, const N: usize>(T, u64, [u128; N]);

fn by_key<T, const N: usize>(v: &mut [Record<T, N>]) {
    v.sort_by_key(|a| a.1);
}

fn by_cmp<T, const N: usize>(v: &mut [Record<T, N>]) {
    v.sort_by(|a, b| a.1.cmp(&b.1));
}

fn by_arg<T, const N: usize>(v: &mut [Record<T, N>], key: u64) {
    v.sort_by_key(|a| a.1 ^ key);
}

fn stable<T, const N: usize>() {
    black_box(by_key::<T, N> as fn(_));
    #[cfg(extra)]
    black_box(by_cmp::<T, N> as fn(_));
    #[cfg(arg)]
    black_box(by_arg::<T, N> as fn(_, _));
}

fn push<T>(v: &mut Vec<T>, t: T) { v.push(t) }
fn vec<T>() {
    black_box(push::<T> as fn(_, _));
    black_box(Vec::<T>::reserve as fn(_, _));
    black_box(Vec::<T>::try_reserve as fn(_, _) -> _);
}

fn main() {
    stable::<std::collections::BTreeMap<String, String>, 20>();
    stable::<std::collections::BTreeMap<String, String>, 22>();
    stable::<Vec<std::sync::Arc<String>>, 20>();
    stable::<Vec<std::sync::Arc<String>>, 22>();
    stable::<std::sync::Mutex<Vec<bytes::Bytes>>, 19>();
    stable::<std::sync::Mutex<Vec<bytes::Bytes>>, 21>();
    stable::<bytes::Bytes, 19>();
    stable::<bytes::Bytes, 21>();
    stable::<String, 20>();
    stable::<String, 22>();
    stable::<[u64; 3], 20>();
    stable::<[u64; 3], 22>();
    #[cfg(extra)]
    stable::<Vec<String>, 20>();
    #[cfg(extra)]
    stable::<Vec<String>, 22>();
    #[cfg(extra)]
    stable::<[u64; 2], 24>();
    vec::<[u64; 8]>();
    vec::<(String, u64, [u64; 4])>();
    vec::<[u64; 2]>();
    vec::<[u64; 4]>();
}
