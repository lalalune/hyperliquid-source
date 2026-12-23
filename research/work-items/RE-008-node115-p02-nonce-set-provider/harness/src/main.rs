//! Downstream crate: instantiates the same decoder again.
use nonces::{decode_set, NonceSet};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let bytes = black_box(&[0x80u8][..]);
    let _ = black_box(decode_set(bytes));
    let _ = black_box(rmp_serde::from_slice::<NonceSet>(bytes));
}
