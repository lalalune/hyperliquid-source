//! Token-ID vacant insertion, node #115 ELF VA 0x3f19f10..0x3f19f9d.
//!
//! The caller supplies a vacant position: either a sorted ring insertion index
//! and the 16-byte ID, or a BTreeMap vacant entry. Both paths store the supplied
//! u64 token index and return an occupied position. This module does not choose
//! the representation, derive IDs, or perform the caller's duplicate check.
//! Safe Rust reconstruction, not a stable native-memory ABI.
#![forbid(unsafe_code)]
use std::collections::{btree_map, VecDeque};

pub type Id = [u8; 16];
pub type Row = (Id, u64);

pub enum Vacant<'a> {
    /// Caller must establish key absence and the sorted insertion position.
    Ring { rows: &'a mut VecDeque<Row>, index: usize, key: Id },
    Tree(btree_map::VacantEntry<'a, Id, u64>),
}

pub enum Occupied<'a> {
    Ring { rows: &'a mut VecDeque<Row>, index: usize },
    Tree(btree_map::OccupiedEntry<'a, Id, u64>),
}

/// Consume the vacant position and store the index without narrowing it.
/// As in the ring callee, an index greater than length panics before insertion.
#[inline(never)]
pub fn insert(entry: Vacant<'_>, value: u64) -> Occupied<'_> {
    match entry {
        Vacant::Ring { rows, index, key } => {
            rows.insert(index, (key, value));
            Occupied::Ring { rows, index }
        }
        Vacant::Tree(entry) => Occupied::Tree(entry.insert_entry(value)),
    }
}

impl Occupied<'_> {
    /// The companion at 0x3f1a750 projects the stored value in either form.
    pub fn value(&self) -> &u64 {
        match self {
            Self::Ring { rows, index } => &rows[*index].1,
            Self::Tree(entry) => entry.get(),
        }
    }
}
