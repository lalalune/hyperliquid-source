//! Canonical token-name owner consumption, node #115 0x3ce6720..0x3ce6a33.
//! Called after ID insertion at 0x3c49014. Native allocation/unwind behavior
//! and ABI are outside this safe, independently authored reconstruction.
use crate::owner_lookup::{search_owner, Owner, OwnerLookup};

impl OwnerLookup {
    /// Remove by name, returning all 20 owner bytes. The tree is converted to
    /// sorted ring storage whenever its POST-operation length is below 32,
    /// including a missing-key removal. Ring misses return without mutation.
    /// As for lookup, ring names must be unique and byte-lexicographically sorted.
    #[inline(never)]
    pub fn remove_owner(&mut self, name: &String) -> Option<Owner> {
        let result = match self {
            Self::Ring(rows) => {
                let index = search_owner(rows, name).ok()?;
                rows.remove(index).map(|(_, owner)| owner)
            }
            Self::Tree(rows) => rows.remove(name),
        };
        if let Self::Tree(rows) = self {
            if rows.len() < 32 {
                // Target consumes the ordered tree into a Vec, then uses its
                // capacity, pointer and length as a ring with head zero.
                let entries: Vec<_> = std::mem::take(rows).into_iter().collect();
                *self = Self::Ring(entries.into());
            }
        }
        result
    }
}
