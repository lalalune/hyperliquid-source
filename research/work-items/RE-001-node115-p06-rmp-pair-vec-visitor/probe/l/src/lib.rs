use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::Deserialize;

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    Ip(Ipv4Addr),
}

#[inline(never)]
pub fn parse(s: &str) -> Result<Vec<Ipv4Addr>, serde_json::Error> {
    serde_json::from_str(s)
}

#[inline(never)]
pub fn keys(s: &str) -> Result<Vec<Key>, serde_json::Error> {
    serde_json::from_str(s)
}

#[inline(never)]
pub fn map(s: &str) -> Result<BTreeMap<Key, usize>, serde_json::Error> {
    serde_json::from_str(s)
}

#[inline(never)]
pub fn rmp_ips(b: &[u8]) -> Result<Vec<Ipv4Addr>, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}

#[inline(never)]
pub fn rmp_pair(b: &[u8]) -> Result<(Ipv4Addr, Ipv4Addr), rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}

#[inline(never)]
pub fn rmp_arr(b: &[u8]) -> Result<[Ipv4Addr; 2], rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}

/// Layout stand-in for the node's DelayedAction (0x148 bytes, align 8). Only what the
/// compiled visit_seq depends on is modelled: the struct name in expecting(), the size,
/// a first 16 bytes without drop glue, and an element drop at +0x10 that may unwind
/// (here a recursive Action, so drop_in_place::<Action> is not provably nounwind).
/// The field names and payloads are not claims about the node's type.
#[derive(Deserialize)]
pub enum Action { Order(String), Multi(Box<Action>), Noop(u64) }
#[derive(Deserialize)]
pub struct DelayedAction { pub e: Option<u64>, pub action: Action, pub rest: [u64; 30], pub more: [u64; 6] }

#[inline(never)]
pub fn rmp_da(b: &[u8]) -> Result<Vec<DelayedAction>, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}

/// Layout stand-in for the element of the node vectors read at 0x58c5ec0 and 0x58c6ed0:
/// a 2-tuple (u64, V) of 0x68 bytes. V is 0x60 bytes: two 32-byte enums whose first variant is a
/// VecDeque of 96-byte elements without drop glue (capacity niche) and whose second variant is a
/// BTreeMap without element drop glue, then 32 bytes without drop glue. Only that layout, the
/// tuple expecting() text and the drop shape are claims; the names and payloads are not.
/// V sits in its own module so that drop_in_place::<V> lands in a unit of its own.
pub mod pair {
    use std::collections::BTreeMap;
    use serde::Deserialize;
    #[derive(Deserialize)]
    pub enum X { A(std::collections::VecDeque<[u64; 12]>), B(BTreeMap<u64, u64>) }
    #[derive(Deserialize)]
    pub struct V { pub a: X, pub b: X, pub rest: [u64; 4] }
}
pub use pair::{V, X};

#[inline(never)]
pub fn rmp_pairs(b: &[u8]) -> Result<Vec<(u64, V)>, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}

#[inline(never)]
pub fn rmp_v(b: &[u8]) -> Result<V, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}

#[inline(never)]
pub fn rmp_vmap(b: &[u8]) -> Result<BTreeMap<u64, V>, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
