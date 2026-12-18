#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Failure = rmp_serde::decode::Error;

fn retain<T>() {
    std::hint::black_box(std::ptr::drop_in_place::<Result<T, Failure>> as unsafe fn(_));
}



#[repr(C)]
struct Row<T, const N: usize>([u64; N], T);

#[repr(u32)]
enum Pair<T, const N: usize> {
    First([u64; N], T),
    Second([u64; N], T),
}

fn series<T>() {
    retain::<Row<T, 0>>();
    retain::<Row<T, 1>>();
    retain::<Row<T, 2>>();
    retain::<Row<T, 3>>();
    retain::<Row<T, 4>>();
    retain::<Pair<T, 0>>();
    retain::<Pair<T, 1>>();
    retain::<Pair<T, 2>>();
    retain::<Pair<T, 3>>();
    retain::<Pair<T, 4>>();
}

fn widths<const N: usize>() {
    type Words<const K: usize> = [u64; K];
    retain::<(String, Words<N>)>();
    retain::<(Words<N>, (String, String))>();
    retain::<(String, Vec<Words<N>>)>();
    retain::<indexmap::IndexMap<u64, Words<N>>>();
    retain::<indexmap::IndexSet<Words<N>>>();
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
    retain::<bytes::Bytes>();
    retain::<(String, Option<String>)>();
    retain::<(String, Vec<[u64; 2]>)>();
    retain::<([u8; 20], (String, String))>();
    retain::<Option<serde::__private::de::Content<'static>>>();
    series::<serde::__private::de::Content<'static>>();
    series::<Vec<u64>>();
    series::<(Option<String>, Option<String>)>();
    series::<Vec<String>>();
    series::<std::collections::BTreeMap<String, String>>();
    series::<bytes::Bytes>();
    retain::<indexmap::IndexMap<u32,u64>>();
    retain::<indexmap::IndexMap<u32,u32>>();
    retain::<indexmap::IndexSet<u32>>();
    widths::<1>();
    widths::<2>();
    widths::<3>();
    widths::<4>();
    widths::<5>();
    widths::<6>();
    widths::<7>();
    widths::<8>();
    widths::<9>();
    widths::<10>();
    widths::<11>();
    widths::<12>();
    widths::<13>();
    widths::<14>();
    widths::<15>();
    widths::<16>();
    widths::<17>();
    widths::<18>();
    widths::<19>();
    widths::<20>();
}

