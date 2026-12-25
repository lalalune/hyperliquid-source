//! Reads a map from names to 20-byte contract addresses, as MessagePack or as JSON.
pub mod other;
pub mod short;
use serde::Deserialize;
pub use short::ShortString;
use std::collections::BTreeMap;

/// A 20-byte account address, written as hexadecimal text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub struct Address(pub primitive_types::H160);

/// The MessagePack branch of the document reader 0x1503330.
#[inline(never)]
pub fn overlay(b: &[u8]) -> Result<BTreeMap<ShortString, Address>, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}

/// The JSON branch of the same reader.
#[inline(never)]
pub fn overlay_json(b: &str) -> serde_json::Result<BTreeMap<ShortString, Address>> {
    serde_json::from_str(b)
}
