//! The record at `0x40d4800` and the two matched records it shares readers with.
//! Names, field order and defaults are those of #115. `Read` fields are stand-ins.
use crate::stand_ins::*;
use serde::Deserialize;
use std::num::*;

#[derive(Deserialize)]
pub struct BucketGuard {
    pub last_bucket: u64,
    pub bucket_millis: NonZeroU64,
}

/// The second user of `New<BucketGuard>`, as in RE-002-node115-elf-json-struct-readers.
#[derive(Deserialize)]
pub struct GasAuction {
    pub bucket_guard: New<BucketGuard>,
    pub start_gas_wei: Read<u64, 0x434eb30>,
    pub end_gas_wei: Option<Read<u64, 0x434eb30>>,
    pub token: usize,
    pub initial_gas_to_last_auction_gas_ratio: NonZeroU64,
    pub min_gas: Read<u64, 0x434eb30>,
}

/// A second user of the reader of `Option<f64>`.
#[derive(Deserialize)]
pub struct Rate {
    pub r: f64,
    pub b: Option<f64>,
}

#[derive(Deserialize)]
pub struct MedianStreamTracker<V> {
    pub v: Read<InlineMap<[u8; 47]>, 0x3c9a360>,
    pub m: Option<V>,
    pub b: New<BucketGuard>,
}

crate::capture::readers! {
    BucketGuard;
    GasAuction;
    Rate;
    MedianStreamTracker<f64>;
}
