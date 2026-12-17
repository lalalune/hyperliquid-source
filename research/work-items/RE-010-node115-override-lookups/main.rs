#![forbid(unsafe_code)]
//! ABI probe for the #115 override resolver and its deque search.
//! The opaque data and input use Cell to model separate snapshots. This
//! makes no claim about mutability or field names in the original Rust.
use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};

type User = [u8; 20];

#[repr(C, align(8))]
pub struct Record {
    opaque: Cell<[u8; 0xa0]>,
    target: User,
}

pub enum Map {
    Ring(VecDeque<(User, Record)>),
    Tree(BTreeMap<User, Record>),
}

#[repr(C)]
pub struct Exchange {
    prefix: [u8; 0xa18],
    rows: Map,
}

impl Map {
    fn get(&self, key: &User) -> Option<&Record> {
        match self {
            Self::Ring(ring) => ring
                .binary_search_by(|(address, _)| address.cmp(key))
                .ok()
                .and_then(|index| ring.get(index))
                .map(|(_, record)| record),
            Self::Tree(tree) => tree.get(key),
        }
    }
}

pub fn resolve(exchange: &Exchange, user: &Cell<User>) -> Option<User> {
    let Some(record) = exchange.rows.get(&user.get()) else {
        return None;
    };
    let first = &record.target;
    let resolved = {
        let key = *first;
        let second = exchange.rows.get(&key);
        second.map_or(*first, |entry| entry.target)
    };
    Some(resolved)
}

fn main() {
    std::hint::black_box(resolve as *const ());
}

#[cfg(test)]
mod tests;
