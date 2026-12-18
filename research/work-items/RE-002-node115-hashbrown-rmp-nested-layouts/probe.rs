#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Failure = rmp_serde::decode::Error;

fn retain<T>() {
    std::hint::black_box(std::ptr::drop_in_place::<Result<T, Failure>> as unsafe fn(_));
}

#[repr(C)]
struct Cell<T, const N: usize>(T, [u64; N]);

#[repr(C)]
struct Entry<const N: usize, const M: usize> {
    blocks: Vec<[u64; N]>,
    data: bytes::Bytes,
    meta: [u64; M],
}

fn entries<const N: usize, const M: usize>() {
    retain::<Vec<Cell<Vec<Entry<N,M>>, 2>>>();
}

fn widths<const N: usize>() {
    retain::<Vec<Cell<Vec<String>, N>>>();
    retain::<Vec<Cell<Vec<Vec<u8>>, N>>>();
    retain::<Vec<Cell<serde::__private::de::Content<'static>, N>>>();
    retain::<Vec<Cell<std::collections::BTreeMap<String, String>, N>>>();
    retain::<Vec<Cell<Vec<bytes::Bytes>, N>>>();
    retain::<indexmap::IndexMap<String, [u64; N]>>();
    retain::<indexmap::IndexMap<[u64; N], String>>();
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

    entries::<1, 3>();
    entries::<2, 3>();
    entries::<3, 3>();
    retain::<Vec<Cell<Vec<alloy_primitives::Log>, 2>>>();
    retain::<Vec<Cell<Vec<alloy_primitives::LogData>, 2>>>();
    entries::<5, 3>();
    entries::<6, 3>();
    entries::<7, 3>();
    entries::<4, 0>();
    entries::<4, 1>();
    entries::<4, 2>();
    entries::<4, 4>();
    entries::<4, 5>();
    retain::<Vec<serde::__private::de::Content<'static>>>();
    retain::<Vec<Vec<String>>>();
    widths::<0>();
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
}
