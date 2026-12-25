#![forbid(unsafe_code)]
//! Node #115 block_reader.rs point and range value decoding at 0x26985d0.
//! RE-009-node115-archive-block-reader binds the wire fields. Nested payload
//! codecs for the Reth115 variant are in the wire module.

use serde::{Deserialize, Serialize};
#[cfg(feature = "async-reader")]
pub mod async_reader;
pub mod checked;
#[cfg(feature = "archive-index")]
pub mod index;
#[cfg(feature = "native")]
pub mod reader;
#[cfg(feature = "native")]
pub mod stored;
#[cfg(feature = "archive-index")]
mod submit;
pub mod transaction;
pub mod wire;

/// The variant visitor at 0x22dc350 compares exactly seven bytes.
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum EvmBlockWire<B> {
    Reth115(B),
}

/// The sequence arm requires all five positions, including the last one
/// even when its value is nil. The map arm defaults the two collections
/// and permits omission of the optional address.
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(bound(
    deserialize = "B: Deserialize<'de>, R: Deserialize<'de>, S: Deserialize<'de>, C: Deserialize<'de> + Default, A: Deserialize<'de>"
))]
pub struct EvmArchiveBlock<B, R, S, C, A> {
    pub block: EvmBlockWire<B>,
    pub receipts: Vec<R>,
    #[serde(default)]
    pub system_txs: Vec<S>,
    #[serde(default)]
    pub read_precompile_calls: C,
    pub highest_precompile_address: Option<A>,
}

impl<B, R, S, C, A> EvmArchiveBlock<B, R, S, C, A> {
    /// Decode one MessagePack value. The caller at 0x269861d checks the
    /// result tag without requiring the read cursor to exhaust the slice.
    pub fn decode<'de>(input: &'de [u8]) -> Result<Self, rmp_serde::decode::Error>
    where
        Self: Deserialize<'de>,
    {
        let mut deserializer = rmp_serde::Deserializer::from_read_ref(input);
        deserializer.set_max_depth(32);
        Self::deserialize(&mut deserializer)
    }
}
