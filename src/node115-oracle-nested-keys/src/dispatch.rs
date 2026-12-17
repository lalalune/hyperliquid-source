//! Successful two-phase visits at #115 0x5a164d0 and its three siblings.
use super::{
    Address, Map, Outer,
    native_filter::{Row, Value, Walk},
};
use std::{cmp::Reverse, collections::BinaryHeap, num::NonZeroI32};

/// Comparison fields in priority order, independent of physical packing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pending {
    pub stamp: (NonZeroI32, u32, u32),
    pub address: Address,
    pub key: u64,
}

pub struct State {
    pub pending: BinaryHeap<Reverse<Pending>>,
    /// Projects only the first word of each 104-byte value.
    pub live: Outer<u64>,
    pub filtered: Outer<Value>,
}

fn lookup<'a, K: Ord, V>(map: &'a Map<K, V>, key: &K) -> Option<&'a V> {
    match map {
        Map::Tree(tree) => tree.get(key),
        Map::Ring(ring) => ring
            .binary_search_by(|(k, _)| k.cmp(key))
            .ok()
            .map(|i| &ring[i].1),
    }
}

/// Both maps require unique keys and sorted logical ring order. The visitor
/// may change state, including the queue. Deferred entries stay invisible
/// until the first empty pop. Only the initial tag word is modeled.
pub fn dispatch(
    state: &mut State,
    wanted: u64,
    a: u64,
    b: u64,
    mut visit: impl FnMut(&mut State, Row, &mut u64, u64, u64),
) {
    let mut emit = |state: &mut State, row| {
        let mut tag = (1 << 63) + 1;
        visit(state, row, &mut tag, a, b);
    };
    let batch: Vec<_> = Walk::new(Some(&state.filtered), &wanted, None, None).collect();
    for row in batch {
        emit(state, row);
    }
    let mut deferred = Vec::new();
    while let Some(Reverse(entry)) = state.pending.pop() {
        let Pending { address, key, .. } = entry;
        if lookup(&state.live, &address).and_then(|inner| lookup(inner, &key)) == Some(&wanted) {
            emit(state, Row { address, key });
        } else {
            deferred.push(entry);
        }
    }
    for entry in deferred {
        state.pending.push(Reverse(entry));
    }
}
