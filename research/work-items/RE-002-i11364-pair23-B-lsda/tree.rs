//! Compile-only BTreeMap cleanup. The 72-byte payload is an opaque layout
//! surrogate. Only its drop boundary, size, and alignment are under test.
use std::{collections::BTreeMap, hint::black_box};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct Payload([u64; 9]);

#[inline(never)]
fn finish(value: &mut [u64; 9]) {
    #[cfg(not(infallible))]
    if black_box(false) {
        panic!()
    }
    black_box(value);
}

impl Drop for Payload {
    fn drop(&mut self) {
        finish(&mut self.0);
    }
}

pub fn keep_map(value: BTreeMap<String, Payload>) {
    black_box(value);
}

pub fn keep_list(values: Vec<BTreeMap<String, Payload>>) {
    black_box(values);
}
