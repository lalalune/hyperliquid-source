//! Stakes by validator. The key order and the map type are read from the node; the names are inferred.
use base::l1_map::L1Map;
use std::collections::BTreeSet;

pub type Address = [u8; 20];

/// 0x5b7fca0: the stakes whose validator is not in the set. Its search is 0x543ec80.
#[inline(never)]
pub fn unjailed(stakes: &L1Map<Address, u64>, jailed: &BTreeSet<Address>) -> Vec<(Address, u64)> {
    stakes.iter().map(|(user, stake)| (*user, *stake)).filter(|(user, _)| !jailed.contains(user)).collect()
}

/// Not compared: a second user of the map iterator, which keeps its step out of line.
#[inline(never)]
pub fn total(stakes: &L1Map<Address, u64>) -> u64 {
    stakes.iter().map(|(_, stake)| *stake).sum()
}
