//! Readers of the staking state from MessagePack and JSON. Only the machine code is compared; no function here is run.
#![allow(dead_code)]
#![recursion_limit = "512"]
use std::collections::BTreeSet;
use std::hint::black_box as bb;
pub mod types;
use types::*;

fn read<'a, T: serde::Deserialize<'a>>(b: &'a [u8]) { let _ = bb(rmp_serde::from_slice::<T>(b)); }
fn read_json<'a, T: serde::Deserialize<'a>>(b: &'a [u8]) { let _ = bb(serde_json::from_str::<T>(std::str::from_utf8(b).unwrap_or(""))); }

/// Build device: takes a set of validators apart by value, as some code of the node does. `IntoIter::dying_next` then has a second
/// caller and stays a call in the drop of the set.
#[inline(never)] pub fn walk_set<K>(m: BTreeSet<K>) { for key in m { bb(key); } }

/// Reaches every compared function; never run.
pub fn readers(b: &[u8]) {
    read::<CStaking>(b);
    read_json::<CStaking>(b);
    // Build device: another record with a map from validators to stakes, as the value of a map.
    read::<L1Map<Hash32, ActionTracker>>(b);
    read_json::<L1Map<Hash32, ActionTracker>>(b);
    walk_set::<CValidator>(bb(Default::default()));
}
