//! MessagePack reader of the delayed-action broadcaster enum, with named newtype payloads.
use alloy_primitives::{Address, FixedBytes};
use serde::Deserialize;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Deserialize)]
pub struct EvmTxHash(pub FixedBytes<32>);

#[derive(Deserialize)]
pub struct Broadcaster(pub Address);

#[derive(Deserialize)]
pub enum DelayedActionBroadcaster {
    Evm(EvmTxHash),
    Broadcaster(Broadcaster),
}

/// Reads the enum from a borrowed-slice deserializer.
#[inline(never)]
pub fn decode(bytes: &[u8]) -> Result<DelayedActionBroadcaster, rmp_serde::decode::Error> {
    DelayedActionBroadcaster::deserialize(&mut rmp_serde::Deserializer::from_read_ref(bytes))
}

fn main() {
    let v: Vec<u8> = std::env::args().map(|a| a.len() as u8).collect();
    black_box(decode(&v).is_ok());
}
