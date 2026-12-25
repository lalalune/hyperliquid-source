//! Indented JSON of a vote on global settings, outside the tagged action enum.
//! RE-008-node115-staking-link-enum-pretty adds the staking-link enum (0x5363ff0) below.
//!
//! #115 writes such votes from a struct with the keys N and Q (0x28992c0) and from a map (0x25641d0).
//! The other roots keep helpers shared: keyed() has integer keys and a second output type, displayed()
//! the string writer, and keys() a vector of items wider than a byte.
mod vote_action;
use node115_alt_trading_action_serialize::Keyed;
use serde::Serialize;
use std::hint::black_box;
use vote_action::VoteGlobalAction;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
struct Pending {
    #[serde(rename = "N")]
    number: u64,
    #[serde(rename = "Q")]
    action: VoteGlobalAction,
}
fn pretty(a: &Vec<Pending>) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(a)
}
fn map(a: &std::collections::BTreeMap<u64, VoteGlobalAction>) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(a)
}
fn keys(maps: &Keyed) -> Vec<u64> {
    maps.3.keys().map(|key| key.0).collect()
}
struct Displayed<'a>(&'a u64);
impl Serialize for Displayed<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self.0)
    }
}
fn displayed(value: &u64) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(&Displayed(value))
}
fn keyed(maps: &Keyed, file: std::fs::File) -> serde_json::Result<Vec<u8>> {
    serde_json::to_writer_pretty(std::io::BufWriter::new(file), maps)?;
    serde_json::to_vec_pretty(maps)
}
use node115_alt_trading_action_serialize::types::Address;
#[derive(Serialize)]
pub enum StakingLink {
    Requested { staking_user: Address },
    TradingUser { staking_user: Address },
    StakingUser { trading_user: Address },
}
fn links(a: &Vec<(Address, StakingLink)>) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(a)
}
fn links_map(a: &std::collections::BTreeMap<Address, StakingLink>) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(a)
}
fn main() {
    black_box(links as fn(&_) -> _);
    black_box(links_map as fn(&_) -> _);
    black_box(keyed as fn(&_, _) -> _);
    black_box(pretty as fn(&_) -> _);
    black_box(map as fn(&_) -> _);
    black_box(displayed as fn(&_) -> _);
    black_box(keys as fn(&_) -> _);
}
