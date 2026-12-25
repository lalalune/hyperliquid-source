//! MessagePack readers of three state maps, as a library crate. The map and the length-hint helper are crate `state_map_b`.
#![forbid(unsafe_code)]
use family_b::{exch::Spot, misc::Range, NodeIp};
use serde::Deserialize;
use state_map_b::L1Map;
use std::net::Ipv4Addr;

/// Name and flag of one allowed peer.
#[derive(Deserialize)]
pub struct FirewallEntry { pub name: String, pub allowed: bool }

fn read<'a, K: Deserialize<'a> + Ord, V: Deserialize<'a>>(bytes: &'a [u8]) {
    let _ = std::hint::black_box(rmp_serde::from_slice::<L1Map<K, V>>(bytes));
}

pub fn run(b: &[u8]) {
    read::<NodeIp, u64>(b);
    read::<Ipv4Addr, FirewallEntry>(b);
    read::<Spot, Option<Range>>(b);
    // Not compared: one more map construction, which only decides which code shares a codegen unit with the readers.
    let _ = std::hint::black_box(L1Map::from_unique_rows(vec![(b.len() as u32, [b.len(); 3]); b.len()]));
}
