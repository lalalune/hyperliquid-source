//! Gossip priority IP overrides (node-runtime): the map is written as (NodeIp, usize) pairs.
use super::*;
#[derive(Ser, Default, PartialEq)] pub struct IpOverrides {
    #[serde(skip_serializing_if = "is_default")] pub enabled: bool,
    #[serde(skip_serializing_if = "is_default")] pub ip_to_override_index: L1Map<NodeIp, usize>,
}
#[derive(Ser, Default, PartialEq)] pub struct UsizeRows { pub rows: L1Map<u64, usize> }
pub fn run() { all::<IpOverrides>(); all::<UsizeRows>(); }
