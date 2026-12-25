//! Context for node 115 0x3ddb0e0: Vec<(K, V)>::from_iter(btree_map::IntoIter<K, V>) for the staking epoch map
//! L1Map<BridgeEpoch, EpochState>. L1Map::insert demotes a small tree through this collect.
//! Types are layout stand-ins: a u64 key and a 48-byte value whose drop is a nested map (heavy enough that
//! drop_in_place::<EpochState> stays out of line, as in the node).
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod l1_map;
use l1_map::L1Map;
use std::hint::black_box;

pub struct ValidatorState { pub delegations: L1Map<[u8; 20], (Vec<u8>, L1Map<u64, Vec<u64>>)>, pub hot: [u8; 20], pub cold: [u8; 20] }
pub struct Time { pub d: i32, pub s: u32, pub f: u32 }
pub struct EpochState { pub validators: L1Map<[u8; 32], ValidatorState>, pub start: Time }

pub fn u64_epoch(map: &mut L1Map<u64, EpochState>, key: u64, value: EpochState) -> Option<EpochState> {
    map.insert(key, value)
}
pub fn drop_epoch_tree(t: std::collections::BTreeMap<u64, EpochState>) { drop(t) }
pub fn drop_epoch_map(t: L1Map<u64, EpochState>) { drop(t) }

fn main() {
    black_box(u64_epoch as *const ());
    black_box(drop_epoch_tree as *const ());
    black_box(drop_epoch_map as *const ());
}
