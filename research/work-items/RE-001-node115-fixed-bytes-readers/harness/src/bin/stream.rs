//! JSON readers of fixed-size byte strings that share their sequence visitors.
use alloy_primitives::{Address, FixedBytes, B256};
use serde::de::DeserializeOwned;
use std::hint::black_box;

#[path = "../others.rs"]
mod others;

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[inline(never)]
fn text<T: DeserializeOwned>(json: &str) -> bool {
    serde_json::from_str::<T>(json).is_ok()
}

#[inline(never)]
fn slice<T: DeserializeOwned>(json: &[u8]) -> bool {
    serde_json::from_slice::<T>(json).is_ok()
}

#[inline(never)]
fn reader<T: DeserializeOwned>(json: &[u8]) -> bool {
    serde_json::from_reader::<_, T>(json).is_ok()
}

fn main() {
    others::read();
    macro_rules! readers {
        ($($t:ty),*) => {
            $(black_box((text::<$t> as fn(&str) -> bool, slice::<$t> as fn(&[u8]) -> bool));)*
        };
    }
    readers!(FixedBytes<8>, Address, B256, FixedBytes<256>);
    black_box(reader::<B256> as fn(&[u8]) -> bool);
}
