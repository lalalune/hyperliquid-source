//! Instantiations: layouts follow the result sizes read from the node.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Debug, Serialize, Deserialize)]
pub enum MapOrDeque {
    Small(VecDeque<(u64, u64)>),
    Large(BTreeMap<u64, u64>),
}

/// 56 bytes, first word is a capacity (error marker 0x8000000000000000).
#[derive(Debug, Serialize, Deserialize)]
pub struct NodeConfig {
    pub a: String,
    pub b: String,
    pub c: u64,
}

/// 40 bytes, first word holds a two-state niche (error marker 0x8000000000000001).
#[derive(Debug, Serialize, Deserialize)]
pub struct Tracked {
    pub map: MapOrDeque,
    pub c: u64,
}

/// 32 bytes, read through deserialize_newtype_struct("FirewallIps").
#[derive(Debug, Serialize, Deserialize)]
pub struct FirewallIps(pub MapOrDeque);

/// Stand-in for the boxed exchange state (only its size class matters to the reader).
#[derive(Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub exchange: BTreeMap<u64, u64>,
    pub height: u64,
    pub items: Vec<String>,
}

/// 8 bytes: "struct AbciStateDe with 1 element", single field "exchange" (0x1f3d760).
#[derive(Debug, Serialize, Deserialize)]
pub struct AbciStateDe {
    pub exchange: Box<Snapshot>,
}

#[inline(never)]
fn load_abci_state(p: &str) -> anyhow::Result<AbciStateDe> {
    fu::read_from_file(p)
}

#[inline(never)]
fn load_node_config(p: &str) -> anyhow::Result<NodeConfig> {
    fu::read_from_file(p)
}
#[inline(never)]
fn load_tracked(p: &str) -> anyhow::Result<Tracked> {
    fu::read_from_file(p)
}
#[inline(never)]
fn load_firewall(p: &str) -> anyhow::Result<FirewallIps> {
    fu::read_from_file(p)
}

fn main() {
    let p = std::env::args().nth(1).unwrap_or_default();
    println!("{:?}", load_node_config(black_box(&p)));
    println!("{:?}", load_tracked(black_box(&p)));
    println!("{:?}", load_firewall(black_box(&p)));
    println!("{:?}", load_abci_state(black_box(&p)));
}
