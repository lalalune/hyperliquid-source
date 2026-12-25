use ledger_delta::*;
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type W<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>>;
#[inline(never)]
fn write<'a, T: Serialize>(v: &T, w: W<'a>) -> Result<(), serde_json::Error> { v.serialize(w) }
#[inline(never)]
fn grow<T>(v: &mut Vec<T>, n: usize) { v.reserve(n) }
fn main() {
    black_box(write::<LedgerDelta> as *const ());
    black_box(write::<First> as *const ());
    black_box(write::<Second> as *const ());
    black_box(write::<Stamp> as *const ());
    black_box(grow::<u64> as *const ());
    black_box(grow::<[u32; 3]> as *const ());
    black_box(grow::<u8> as *const ());
}
