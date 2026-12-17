//! Membership at exchange state +0x1588. Values are never read by admission.
use std::collections::{BTreeSet, VecDeque};

pub type Identity = [u8; 20];

#[repr(C, align(8))]
pub struct UserRow {
    pub identity: Identity,
    pub opaque: [u8; 188],
}

pub enum Users {
    /// Unique keys sorted in logical deque order, including across the split.
    Ring(VecDeque<UserRow>),
    /// Key projection of the tree selected by the signed minimum sentinel.
    Tree(BTreeSet<Identity>),
}

#[inline(never)]
pub fn locate(rows: &VecDeque<UserRow>, key: &Identity) -> Result<usize, usize> {
    rows.binary_search_by(|row| row.identity.cmp(key))
}

impl Users {
    pub fn contains(&self, key: &Identity) -> bool {
        match self {
            Self::Ring(rows) => locate(rows, key).is_ok(),
            Self::Tree(keys) => keys.contains(key),
        }
    }
}
