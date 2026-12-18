#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box;
use ruint::aliases::{U64,U256};
use alloy_primitives::{B256,Address};
#[inline(never)]
fn parse<T: serde::de::DeserializeOwned>(text: &str) {
    let _ = black_box(serde_json::from_str::<T>(text));
    let _ = black_box(serde_json::from_str::<Option<T>>(text));
    let _ = black_box(serde_json::from_str::<Vec<T>>(text));
}
fn main() {
    let text = black_box("0x00");
    parse::<U64>(text);
    parse::<U256>(text);
    parse::<B256>(text);
    parse::<Address>(text);
}

