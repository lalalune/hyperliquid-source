#![allow(dead_code)]
use std::collections::BTreeMap;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
struct TextRow(String, String, Option<String>, Vec<String>, [u64; 2]);
#[repr(C)]
struct SeriesRow(
    Vec<[u64; 2]>,
    Vec<[u64; 2]>,
    Vec<[u64; 2]>,
    u64,
    Vec<String>,
);
#[inline(never)]
fn text_pairs(m: BTreeMap<u64, TextRow>) -> Vec<(u64, TextRow)> {
    m.into_iter().collect()
}
#[inline(never)]
fn series_pairs(m: BTreeMap<u64, SeriesRow>) -> Vec<(u64, SeriesRow)> {
    m.into_iter().collect()
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<TextRow> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<SeriesRow> as *const ());
    std::hint::black_box(text_pairs as *const ());
    std::hint::black_box(series_pairs as *const ());
}
