//! Owned single-vote path in 0x3f0e920. See acquire for storage invariants.
use super::acquire::{Epoch, Epochs};
use crate::profiles::{
    submit::{submit_epoch, Cleanup},
    vote::{update_vote, Votes},
};

impl<V: Votes + Default> Epochs<V> {
    /// Default must produce two empty voter sets. The membership callback
    /// checks the active epoch. Only the submitted epoch owns the mutation.
    /// A malformed clone returns None after any preceding state changes.
    pub fn submit(
        &mut self,
        submitted: u64,
        active: u64,
        payload: &[u8; 33],
        member: impl FnOnce(u64, &[u8; 32]) -> bool,
        contains_first: impl Fn(&V, &[u8; 32]) -> bool,
        finish: impl FnMut(Cleanup),
    ) -> Option<u64> {
        let records = update_vote(payload, active, |key| {
            if !member(active, key) {
                return None;
            }
            let current = match self {
                Self::Ring(rows) => rows
                    .binary_search_by_key(&submitted, |r| r.0)
                    .ok()
                    .map(|i| &rows[i].1),
                Self::Tree(rows) => rows.get(&submitted),
            };
            if current.is_none_or(|row| row.pair.is_none()) {
                let matches = |row: &&Epoch<V>| {
                    row.pending && row.pair.as_ref().is_some_and(|v| contains_first(v, key))
                };
                let capped = match self {
                    Self::Ring(rows) => rows
                        .iter()
                        .map(|r| &r.1)
                        .filter(matches)
                        .nth(2199)
                        .is_some(),
                    Self::Tree(rows) => rows.values().filter(matches).nth(2199).is_some(),
                };
                if capped {
                    return None;
                }
            }
            Some(self.acquire(submitted))
        })?;
        Some(submit_epoch(submitted, payload, |_, _, _| records, finish))
    }
}
