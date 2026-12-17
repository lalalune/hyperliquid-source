// SPDX-License-Identifier: MIT
//! Complete normal-return unregister state transition with storage hysteresis.
//! Target #115 parent 0x3c3d480; only its unregister arm is represented.
//! Valid sorted unique owned maps, successful allocation and normally returning
//! diagnostics are premises. No native layout, allocation or unwind ABI claim.
extern crate alloc;
use crate::retirement_transition;
use crate::{Address, BlockingRecord, Status, Validator};
use alloc::collections::{BTreeMap, VecDeque};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rows<V> {
    Compact(VecDeque<(Address, V)>),
    Tree(BTreeMap<Address, V>),
}
impl<V> Rows<V> {
    fn get(&self, key: &Address) -> Option<&V> {
        match self {
            Self::Compact(rows) => rows
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .map(|i| &rows[i].1),
            Self::Tree(rows) => rows.get(key),
        }
    }
    /// Demotion is based on the count AFTER removal, including a tree miss.
    #[inline(never)]
    pub fn remove(&mut self, key: &Address) -> Option<V> {
        let result = match self {
            Self::Compact(rows) => rows
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|i| rows.remove(i))
                .map(|(_, v)| v),
            Self::Tree(rows) => rows.remove(key),
        };
        if let Self::Tree(rows) = self {
            if rows.len() < 32 {
                *self = Self::Compact(core::mem::take(rows).into_iter().collect());
            }
        }
        result
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub blocking: Rows<BlockingRecord>,
    pub validators: Rows<Validator>,
    pub auxiliary: Rows<[u64; 2]>,
    pub timestamps: Rows<[u64; 3]>,
    pub retirement: retirement_transition::State,
}
impl State {
    /// Reject without changing ANY representation. On acceptance remove the
    /// owner's three entries, then record retirement using the captured signer.
    #[inline(never)]
    pub fn unregister(&mut self, owner: Address) -> Status {
        if self.blocking.get(&owner).is_some_and(|v| v.words[4] != 0) {
            return Status::Blocked;
        }
        let Some(validator) = self.validators.get(&owner) else {
            return Status::MissingValidator;
        };
        let signer = validator.related_key;
        self.auxiliary.remove(&owner);
        self.validators.remove(&owner);
        self.timestamps.remove(&owner);
        self.retirement.record_retirement(&owner, &signer);
        Status::Accepted
    }
}
