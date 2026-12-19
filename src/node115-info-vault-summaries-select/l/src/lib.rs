// SPDX-License-Identifier: MIT
//! The read path of the info API vault-summary cache (RE-012-node115-vault-summaries-cache-read):
//! the cached records that pass the `leader` filter are cloned into a new vector.
//! Names and field order follow src/info-api/src/response/vault_summaries.rs; this crate
//! only adds the shape of the filter that #115 compiles (an `&Option<[u8; 20]>` copied by value).
use std::collections::BTreeSet;
use std::hint::black_box;

#[derive(Clone, Default)]
pub enum VaultRelationship {
    #[default]
    Normal,
    Child,
    Parent { child_addresses: BTreeSet<[u8; 20]> },
}

/// One cache record, 0x78 bytes. Declaration order decides the clone order that #115 shows:
/// the name first, then tvl and isClosed (kept across the relationship clone), then the rest.
#[derive(Clone)]
pub struct VaultSummary {
    pub name: String,
    pub vault_address: [u8; 20],
    pub leader: [u8; 20],
    pub tvl: f64,
    pub is_closed: bool,
    pub relationship: VaultRelationship,
    pub create_time_millis: u64,
}

/// With a leader, a record is kept when its leader equals it; without, when it was created at
/// or after the cutoff. Compared: `<Cloned<Filter<slice::Iter<VaultSummary>, _>>>::next` (0x294ef80).
#[inline(never)]
pub fn select_vault_summaries(summaries: &[VaultSummary], leader: &Option<[u8; 20]>, cutoff_millis: &u64) -> Vec<VaultSummary> {
    summaries
        .iter()
        .filter(|s| leader.map_or(s.create_time_millis >= *cutoff_millis, |l| s.leader == l))
        .cloned()
        .collect()
}

/// Company (build device): a second, never-inlined consumer of the child-address set.
#[inline(never)]
pub fn child_addresses(set: BTreeSet<[u8; 20]>) -> Vec<[u8; 20]> {
    set.into_iter().collect()
}

pub fn exercise(x: &[u8]) {
    let summaries: &[VaultSummary] = black_box(&[]);
    let leader: Option<[u8; 20]> = x.get(..20).map(|b| b.try_into().unwrap());
    black_box(select_vault_summaries(summaries, &leader, &(x.len() as u64)));
    black_box(child_addresses as fn(BTreeSet<[u8; 20]>) -> Vec<[u8; 20]>);
}
