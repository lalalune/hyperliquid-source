//! Node #115 reload specialization. RankMap models storage and drop only.
//! Its derived decoder and concrete key and rank types are unverified.
use serde::Deserialize;
use std::{
    collections::{BTreeMap, VecDeque},
    net::Ipv4Addr,
};
#[derive(Debug, Deserialize)]
pub enum RankMap {
    Small(VecDeque<(Ipv4Addr, u64)>),
    Large(BTreeMap<Ipv4Addr, u64>),
}
#[derive(Debug, Deserialize)]
pub struct NodeGossipPriorityConfig {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    ip_to_override_index: RankMap,
}
#[inline(never)]
pub fn load(path: &str) -> anyhow::Result<NodeGossipPriorityConfig> {
    model::read_from_file::<NodeGossipPriorityConfig>(path)
}
impl Default for RankMap {
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
}
