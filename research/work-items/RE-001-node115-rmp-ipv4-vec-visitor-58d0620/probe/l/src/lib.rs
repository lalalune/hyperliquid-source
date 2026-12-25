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
