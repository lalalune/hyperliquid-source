//! JSON readers of four `L1Map` values: `L1Map::deserialize` with `serde_json`'s `deserialize_any` inlined.
//! Adapted from RE-001-node115-l1map-json-readers; only the reader of the peer firewall rows is compared here.
#![allow(dead_code)]
use serde::Deserialize;
use state_map::L1Map;
use std::collections::BTreeSet;
use std::hint::black_box;
use std::net::Ipv4Addr;

mod fill;
mod types;
use types::*;

#[inline(never)]
fn read<'a, T: Deserialize<'a>>(text: &'a str) {
    let _ = black_box(serde_json::from_str::<T>(text));
}

pub fn run(t: &str) {
    read::<DeployerState>(t);
    read::<Vec<DeployerState>>(t);
    read::<Hip3Schema>(t);
    read::<Exchange>(t);
    read::<FirewallIps>(t);
    // build device: a second reader of each map
    read::<L1Map<OutcomeAction, BTreeSet<User>>>(t);
    read::<L1Map<Hip3Action, BTreeSet<User>>>(t);
    read::<L1Map<Spot, ReserveAccumulator>>(t);
    read::<L1Map<Ipv4Addr, FirewallEntry>>(t);
    fill::run(t.len() as u64);
}
