//! Successful two-phase visits at #115 0x5a164d0 and its three siblings.
use super::{
    Address, Map, Outer,
    native_filter::{Value, Walk},
};
use std::{cmp::Reverse, collections::BinaryHeap, num::NonZeroI32};

/// Comparison fields in priority order, independent of physical packing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pending {
    pub stamp: (NonZeroI32, u32, u32),
    pub address: Address,
    pub key: u64,
}

#[repr(C)]
pub struct State {
    pub pending: BinaryHeap<Reverse<Pending>>,
    /// Only word zero is interpreted. Preserve the 104-byte value stride.
    pub live: Outer<[u64; 13]>,
    pub filtered: Outer<Value>,
}

fn lookup<K: Ord, V>(map: &Map<K, V>, key: K) -> Option<&V> {
    match map {
        Map::Tree(tree) => tree.get(&key),
        Map::Ring(ring) => ring
            .binary_search_by(|(k, _)| k.cmp(&key))
            .ok()
            .and_then(|i| ring.get(i))
            .map(|x| &x.1),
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
    mut visit: impl FnMut(&mut State, &Address, u64, &mut u64, u64, u64),
) {
    let mut emit = |state: &mut State, address: &Address, key: u64| {
        let mut tag = (1 << 63) + 1;
        visit(state, address, key, &mut tag, a, b);
    };
    let batch: Vec<_> = Walk::new(Some(&state.filtered), &wanted, None, None).collect();
    for row in &batch {
        emit(state, &row.address, row.key);
    }
    drop(batch);
    let mut deferred = Vec::new();
    while let Some(Reverse(entry)) = state.pending.pop() {
        let key = entry.key;
        if lookup(&state.live, entry.address)
            .and_then(|inner| lookup(inner, key))
            .map(|v| v[0])
            == Some(wanted)
        {
            emit(state, &entry.address, key);
        } else {
            deferred.push(entry);
        }
    }
    for entry in deferred {
        state.pending.push(Reverse(entry));
    }
}
