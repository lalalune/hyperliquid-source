//! Owned storage operation at node #115 0x2dbff30..0x2dc06d2.
//!
//! This is the storage helper, not display-name admission. Compact entries must
//! have unique keys in ascending byte order. Standard alloc containers own all
//! allocations; their native ABI and allocation-failure behavior are not claimed.
use crate::Address;
use alloc::{
    collections::{BTreeMap, VecDeque, btree_map::Entry},
    string::String,
};

#[derive(Debug)]
pub enum NameRows {
    Compact(VecDeque<(Address, String)>),
    Tree(BTreeMap<Address, String>),
}

impl Default for NameRows {
    fn default() -> Self {
        Self::Compact(VecDeque::new())
    }
}

impl NameRows {
    /// Transfer `name` into the map and return the previous owned value, if any.
    /// A tree with fewer than 32 rows is converted before lookup. A compact map
    /// converts at 64 rows only on a miss, before inserting the new key.
    pub fn upsert(&mut self, key: Address, name: String) -> Option<String> {
        if let Self::Tree(tree) = self {
            if tree.len() < 32 {
                *self = Self::Compact(core::mem::take(tree).into_iter().collect());
            }
        }
        if let Self::Compact(rows) = self {
            match rows.binary_search_by(|(stored, _)| stored.cmp(&key)) {
                Ok(index) => return Some(core::mem::replace(&mut rows[index].1, name)),
                Err(index) if rows.len() < 64 => {
                    rows.insert(index, (key, name));
                    return None;
                }
                Err(_) => {
                    *self = Self::Tree(core::mem::take(rows).into_iter().collect());
                }
            }
        }
        match self {
            Self::Tree(tree) => match tree.entry(key) {
                Entry::Occupied(entry) => Some(core::mem::replace(entry.into_mut(), name)),
                Entry::Vacant(entry) => {
                    entry.insert(name);
                    None
                }
            },
            Self::Compact(_) => unreachable!(),
        }
    }
}
