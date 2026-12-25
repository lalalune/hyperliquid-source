//! Stand-in for a node 115 l1 unit (MIT): Chain read from JSON, MessagePack and serde's buffered Content.
use global_constants::Chain;
use serde::Deserialize;
use std::collections::BTreeMap;

pub type ByChain = BTreeMap<Chain, String>;

/// Internally tagged: the field is read from an owned Content.
#[derive(Debug, Deserialize)]
#[serde(tag = "type")]
pub enum Tagged {
    A { chain: Chain, name: String },
    B { chain: Chain, n: u64 },
}
/// Untagged: the field is read from a borrowed Content.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum Untagged {
    A { chain: Chain, name: String },
    B { chain: Chain, n: u64 },
}

#[inline(never)]
pub fn json(s: &str) -> serde_json::Result<ByChain> {
    serde_json::from_str(s)
}
#[inline(never)]
pub fn msgpack(s: &[u8]) -> Result<ByChain, rmp_serde::decode::Error> {
    rmp_serde::from_slice(s)
}
#[inline(never)]
pub fn tagged_json(s: &str) -> serde_json::Result<Tagged> {
    serde_json::from_str(s)
}
#[inline(never)]
pub fn untagged_json(s: &str) -> serde_json::Result<Untagged> {
    serde_json::from_str(s)
}
#[inline(never)]
pub fn tagged_msgpack(s: &[u8]) -> Result<Tagged, rmp_serde::decode::Error> {
    rmp_serde::from_slice(s)
}
#[inline(never)]
pub fn untagged_msgpack(s: &[u8]) -> Result<Untagged, rmp_serde::decode::Error> {
    rmp_serde::from_slice(s)
}
