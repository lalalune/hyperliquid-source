//! Instantiate the key search of a B-tree keyed by `ValidatorL1VoteAction`. Compiled, never run.
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use vote_ordering::action::{OutcomeSettlement, ValidatorL1VoteAction};

/// The node's map value has 128 bytes. Its fields play no part in the search.
type Votes = [u64; 16];
type Map = BTreeMap<ValidatorL1VoteAction, Votes>;

#[inline(never)]
fn entry(map: &mut Map, key: ValidatorL1VoteAction) -> Entry<'_, ValidatorL1VoteAction, Votes> {
    map.entry(key)
}

/// A second user of the search. Without it `find_key_index` is inlined into its only caller.
#[inline(never)]
fn split(map: &mut Map, key: &ValidatorL1VoteAction) -> Map {
    map.split_off(key)
}

/// A second user of `OutcomeSettlement::cmp`. Without it the comparison is inlined into the search.
#[cfg(not(feature = "control"))]
#[inline(never)]
fn settle(set: &mut BTreeSet<OutcomeSettlement>, row: OutcomeSettlement) -> bool {
    set.insert(row)
}

fn main() {
    black_box(entry as *const ());
    black_box(split as *const ());
    #[cfg(not(feature = "control"))]
    black_box(settle as *const ());
}
