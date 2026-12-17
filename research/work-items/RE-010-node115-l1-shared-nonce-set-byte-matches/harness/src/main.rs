//! Downstream crate: instantiates the same decoder again.
use nonces::{decode_holder, decode_set, Holder, NonceSet};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let bytes = black_box(&[0x80u8][..]);
    let _ = black_box(decode_holder(bytes));
    let _ = black_box(decode_set(bytes));
    let _ = black_box(rmp_serde::from_slice::<Holder>(bytes));
    let _ = black_box(rmp_serde::from_slice::<NonceSet>(bytes));
}
