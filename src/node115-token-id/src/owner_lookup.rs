//! Canonical-owner lookup at #115 0x3cc6780 and ring search 0x4558a10.
//! Keys are token names alone: decimals are not part of this lookup. This is
//! independently authored Rust, not a decoder for captured native memory.
use std::collections::{BTreeMap, VecDeque};

pub type Owner = [u8; 20];
pub type OwnerEntry = (String, Owner);

/// Result indices are logical VecDeque indices, including the insertion index
/// on a miss. Input names must be unique and sorted in byte-lexicographic order.
#[inline(never)]
pub fn search_owner(rows: &VecDeque<OwnerEntry>, name: &String) -> Result<usize, usize> {
    rows.binary_search_by(|row| row.0.cmp(name))
}

/// The two storage forms read by the native helper. This API does not infer
/// construction, mutation or conversion thresholds. Ring entries must be sorted
/// and unique; native metadata is assumed valid. Owners are exactly 20 bytes.
pub enum OwnerLookup {
    Ring(VecDeque<OwnerEntry>),
    Tree(BTreeMap<String, Owner>),
}

impl OwnerLookup {
    /// The caller passes the address of TokenSpec, whose first field is its
    /// String. This helper reads only that String; its result is null or a
    /// pointer to the full owner value. Here that result is a safe borrow.
    #[inline(never)]
    pub fn get(&self, name: &String) -> Option<&Owner> {
        match self {
            Self::Ring(rows) => search_owner(rows, name).ok()
                .and_then(|index| rows.get(index)).map(|row| &row.1),
            Self::Tree(rows) => rows.get(name),
        }
    }
}
