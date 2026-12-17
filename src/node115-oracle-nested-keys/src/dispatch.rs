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
    /// Word zero selects pending visits. Preserve the 104-byte value stride.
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
    let Ok(()) = try_dispatch(state, wanted, |s, address, key| {
        let mut tag = (1 << 63) + 1;
        visit(s, address, key, &mut tag, a, b);
        Ok::<_, std::convert::Infallible>(())
    });
}

pub(crate) fn try_dispatch<E>(
    state: &mut State,
    wanted: u64,
    mut emit: impl FnMut(&mut State, &Address, u64) -> Result<(), E>,
) -> Result<(), E> {
    let batch: Vec<_> = Walk::new(Some(&state.filtered), &wanted, None, None).collect();
    for row in &batch {
        emit(state, &row.address, row.key)?;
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
            emit(state, &entry.address, key)?;
        } else {
            deferred.push(entry);
        }
    }
    for entry in deferred {
        state.pending.push(Reverse(entry));
    }
    Ok(())
}

/// Switch a small tree back to sorted logical order. Allocation capacity
/// and the physical head of the resulting deque are outside this model.
fn compact<K, V>(map: &mut Map<K, V>) {
    if let Map::Tree(tree) = map {
        if tree.len() < 32 {
            *map = Map::Ring(std::mem::take(tree).into_iter().collect());
        }
    }
}

fn take_row<V>(rows: &mut Map<u64, V>, key: u64) -> Option<V> {
    let value = match rows {
        Map::Tree(tree) => tree.remove(&key),
        Map::Ring(ring) => ring
            .binary_search_by_key(&key, |pair| pair.0)
            .ok()
            .and_then(|index| ring.remove(index))
            .map(|pair| pair.1),
    };
    compact(rows);
    value
}

impl State {
    /// #115 0x5a11b80 and 0x5a11970, before consulting the live map.
    /// Keys must be unique and rings sorted. Byte 8 of a stored value is
    /// a valid variant (0 or 1). The native absence marker there is 2.
    /// An empty child is pruned even if its requested key was absent.
    pub fn take_filtered(&mut self, address: &Address, key: u64) -> Option<Value> {
        compact(&mut self.filtered);
        // A failed lookup can promote a large ring before returning absent.
        if let Map::Ring(ring) = &mut self.filtered {
            match ring.binary_search_by(|pair| pair.0.cmp(address)) {
                Ok(i) => {
                    let child = &mut ring[i].1;
                    let value = take_row(child, key);
                    if child.entries().len() == 0 {
                        ring.remove(i);
                    }
                    return value;
                }
                Err(_) if ring.len() >= 64 => {
                    self.filtered = Map::Tree(std::mem::take(ring).into_iter().collect());
                    return None;
                }
                Err(_) => return None,
            }
        }
        let Map::Tree(tree) = &mut self.filtered else {
            unreachable!()
        };
        let child = tree.get_mut(address)?;
        let value = take_row(child, key);
        if child.entries().len() == 0 {
            tree.remove(address);
        }
        value
    }
}

/// Successful payloads at #115 0x5a10250 and 0x5a10560, in tag order.
pub enum Taken {
    Filtered(Value),
    Live([u64; 13]),
}

impl State {
    /// Take one row in finish order. None corresponds to the 0xd4 error.
    /// Live byte 34 must be a valid variant (0 or 1). Unlike the filtered
    /// lookup, a live miss preserves even an already empty address.
    pub fn take(&mut self, address: &Address, key: u64) -> Option<Taken> {
        if let Some(v) = self.take_filtered(address, key) {
            return Some(Taken::Filtered(v));
        }
        let rows = match &mut self.live {
            Map::Tree(tree) => tree.get_mut(address)?,
            Map::Ring(ring) => {
                let index = ring.binary_search_by(|pair| pair.0.cmp(address)).ok()?;
                &mut ring[index].1
            }
        };
        let value = take_row(rows, key)?;
        if rows.entries().len() == 0 {
            match &mut self.live {
                Map::Tree(tree) => {
                    tree.remove(address);
                }
                Map::Ring(ring) => {
                    let i = ring.binary_search_by(|pair| pair.0.cmp(address)).unwrap();
                    ring.remove(i);
                }
            }
            compact(&mut self.live);
        }
        Some(Taken::Live(value))
    }
}

/// Builder destination. Spot uses the context at +0x90, perpetual uses
/// the selected 0x510-byte row in the caller's market table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Book {
    Spot,
    Market(u64),
}

#[derive(Clone, Copy)]
pub enum Venue {
    Spot,
    Perpetual { markets: u64 },
}

/// Only the established bytes of a dispatch event. The inactive reason
/// body (+136..152) and everything at +192 onward are omitted.
pub struct Event<S = [u8; 120]> {
    pub tag: u64,
    pub status: S,
    pub reason: u64,
    pub key: u64,
    pub moment: [u8; 12],
    pub address: Address,
}

/// A stop describes state at the boundary, without modeling unwind.
#[derive(Debug, PartialEq, Eq)]
pub enum Stop<E> {
    Missing,
    Market(u64),
    Append(E),
}

/// Join the four #115 dispatch/visitor pairs. A queued hit can take
/// a filtered row with a different selection. Use the removed payload
/// for the market check, before building any status. Early stops leave
/// deferred entries out of the heap and do not undo the take.
pub fn dispatch_events<E>(
    state: &mut State,
    wanted: u64,
    venue: Venue,
    moment: [u8; 12],
    mut build: impl FnMut(Book, &Taken) -> [u8; 120],
    mut append: impl FnMut(Event) -> Result<(), E>,
) -> Result<(), Stop<E>> {
    try_dispatch(state, wanted, |state, address, key| {
        let taken = state.take(address, key).ok_or(Stop::Missing)?;
        let book = match venue {
            Venue::Spot => Book::Spot,
            Venue::Perpetual { markets } => {
                let selection = match &taken {
                    Taken::Filtered(row) => row.selection,
                    Taken::Live(words) => words[0],
                };
                let index = selection / 10_000;
                if index >= markets {
                    return Err(Stop::Market(index));
                }
                Book::Market(index)
            }
        };
        append(Event {
            tag: 4,
            status: build(book, &taken),
            reason: (1 << 63) + 1,
            key,
            moment,
            address: *address,
        })
        .map_err(Stop::Append)
    })
}
