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
