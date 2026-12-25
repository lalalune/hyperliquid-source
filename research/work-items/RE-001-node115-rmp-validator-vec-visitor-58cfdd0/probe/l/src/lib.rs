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

/// The node row type as reconstructed in src/node115-risk-margin-table-serde (same fields and order;
/// the expecting() string at 0x4d9c6d0 is "struct MarginTierSerde").
#[derive(Deserialize)]
pub struct MarginTierSerde {
    pub lower_bound: std::cell::Cell<u64>,
    pub max_leverage: std::num::NonZeroU8,
    pub maintenance_deduction: std::cell::Cell<u64>,
}

#[inline(never)]
pub fn rmp_mt(b: &[u8]) -> Result<Vec<MarginTierSerde>, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
impl<'de> Deserialize<'de> for Address {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let b = <[u8; 20]>::deserialize(d)?;
        Ok(Address(b))
    }
}
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Validator(pub Address);

#[inline(never)]
pub fn rmp_val(b: &[u8]) -> Result<Vec<Validator>, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}

#[derive(Deserialize)]
pub struct ValidatorSet { pub validators: Vec<Validator>, pub n: u64 }
#[inline(never)]
pub fn rmp_vs(b: &[u8]) -> Result<ValidatorSet, rmp_serde::decode::Error> {
    rmp_serde::from_slice(b)
}
