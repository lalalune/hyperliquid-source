//! MessagePack readers of a set of alloy addresses.
use alloy_primitives::Address;
use serde::de::DeserializeOwned;
use std::collections::BTreeSet;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Reads T from a slice and from a borrowed-slice deserializer.
#[inline(never)]
fn de<T: DeserializeOwned>(b: &[u8]) -> bool {
    let a = rmp_serde::from_slice::<T>(b).is_ok();
    let mut d = rmp_serde::Deserializer::from_read_ref(b);
    a & T::deserialize(&mut d).is_ok()
}

fn main() {
    let v: Vec<u8> = std::env::args().map(|a| a.len() as u8).collect();
    black_box(de::<BTreeSet<Address>>(&v));
    black_box(de::<Option<BTreeSet<Address>>>(&v));
    black_box(de::<Vec<Address>>(&v));
    black_box(de::<Address>(&v));
}
